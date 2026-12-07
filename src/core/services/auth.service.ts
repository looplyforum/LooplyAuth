import {
  ForbiddenError,
  UnauthorizedError,
} from "@/core/errors/domain-errors";
import {
  assertIdentityActive,
  evaluateAppAccess,
} from "@/core/policies/access.policy";
import { validateRedirectUri } from "@/core/policies/redirect.policy";
import {
  authzService,
  type AuthzService,
} from "@/core/services/authz.service";
import {
  sessionService,
  type SessionService,
} from "@/core/services/session.service";
import {
  authAuditLogRepository,
  type AuthAuditLogRepository,
} from "@/data/repositories/auth-audit-log.repository";
import {
  identityRepository,
  normalizeEmail,
  type IdentityRecord,
  type IdentityRepository,
} from "@/data/repositories/identity.repository";
import {
  userAppAccessRepository,
  type UserAppAccessRepository,
} from "@/data/repositories/user-app-access.repository";
import {
  cognitoAdapter,
  type CognitoGateway,
  type CognitoTokens,
} from "@/infra/cognito/cognito.adapter";
import { verifyLegacyBcryptPassword } from "@/infra/crypto/token-cipher";
import { verifyLooplyJwt } from "@/infra/jwt/looply-jwt.service";

export interface AuthServiceDeps {
  identityRepo: IdentityRepository;
  userAppAccessRepo: UserAppAccessRepository;
  auditRepo: AuthAuditLogRepository;
  authz: AuthzService;
  sessions: SessionService;
  cognito: CognitoGateway;
  verifyJwt: typeof verifyLooplyJwt;
  verifyBcrypt: typeof verifyLegacyBcryptPassword;
}

export type LoginResult =
  | {
      status: "SUCCESS";
      sid: string;
      looplyToken: string;
      redirectTo: string;
      identityId: string;
    }
  | {
      status: "CHALLENGE";
      challengeName: string;
      challengeSession: string;
      challengeParameters: Record<string, string>;
    };

export interface VerifyAccessResult {
  authenticated: true;
  authorized: true;
  refreshedLooplyToken?: string;
  user: {
    id: string;
    cognitoSub?: string;
    email: string;
    name: string;
    roles: string[];
    permissions: string[];
    legacyId?: string;
  };
}

function cognitoErrorName(err: unknown): string {
  return (err as { name?: string })?.name ?? "";
}

export function createAuthService(deps: AuthServiceDeps) {
  async function ensureEnrollmentIfRequested(params: {
    identity: IdentityRecord;
    appSlug: string;
    enroll?: boolean;
    ip?: string;
  }): Promise<void> {
    const app = await deps.authz.getApplicationBySlug(params.appSlug);
    const existing = await deps.userAppAccessRepo.findByIdentityAndApp(
      params.identity.id,
      app.slug,
    );
    if (existing) return;

    if (params.enroll && app.defaultAccessPolicy === "SELF_SIGNUP") {
      await deps.userAppAccessRepo.upsert({
        identityId: params.identity.id,
        appSlug: app.slug,
        status: "ALLOWED",
        roles: app.defaultRoles,
        grantedBy: "SELF_SIGNUP",
      });
      await deps.authz.invalidateIdentityAuthz(params.identity.id);
      await deps.auditRepo.create({
        actorIdentityId: params.identity.id,
        targetIdentityId: params.identity.id,
        appSlug: app.slug,
        action: "APP_ACCESS_GRANTED",
        ip: params.ip,
        metadata: { via: "sso_enroll" },
      });
    }
  }

  async function finalizeLoginSuccess(params: {
    identity: IdentityRecord;
    cognitoSub: string;
    tokens: CognitoTokens;
    appSlug: string;
    redirectTo: string;
    enroll?: boolean;
    ip?: string;
    userAgent?: string;
  }): Promise<LoginResult> {
    let identity = params.identity;
    if (!identity.cognitoSub && params.cognitoSub) {
      const updated = await deps.identityRepo.updateById(identity.id, {
        cognitoSub: params.cognitoSub,
      });
      if (updated) identity = updated;
    }

    assertIdentityActive(identity.status);
    await ensureEnrollmentIfRequested({
      identity,
      appSlug: params.appSlug,
      enroll: params.enroll,
      ip: params.ip,
    });

    const app = await deps.authz.getApplicationBySlug(params.appSlug);
    const snapshot = await deps.authz.getAuthzSnapshot(identity.id);
    const accessRow = await deps.userAppAccessRepo.findByIdentityAndApp(
      identity.id,
      app.slug,
    );

    evaluateAppAccess({
      identityStatus: snapshot.status,
      appSlug: app.slug,
      appIsActive: app.isActive,
      appAccess: snapshot.apps[app.slug],
      expiresAt: accessRow?.expiresAt,
    });

    await deps.identityRepo.updateById(identity.id, {
      lastLoginAt: new Date(),
    });

    const session = await deps.sessions.createSession({
      identity,
      tokens: params.tokens,
      ip: params.ip,
      userAgent: params.userAgent,
    });

    await deps.auditRepo.create({
      actorIdentityId: identity.id,
      targetIdentityId: identity.id,
      appSlug: app.slug,
      action: "LOGIN_SUCCESS",
      ip: params.ip,
    });

    return {
      status: "SUCCESS",
      sid: session.sid,
      looplyToken: session.looplyToken,
      redirectTo: params.redirectTo,
      identityId: identity.id,
    };
  }

  return {
    async login(params: {
      email: string;
      password: string;
      appSlug: string;
      redirectUri?: string;
      enroll?: boolean;
      ip?: string;
      userAgent?: string;
    }): Promise<LoginResult> {
      const emailNorm = normalizeEmail(params.email);
      const app = await deps.authz.getApplicationBySlug(params.appSlug);
      const redirectTo = validateRedirectUri(params.redirectUri, app);

      let identity = await deps.identityRepo.findByEmail(emailNorm);
      if (!identity) {
        await deps.auditRepo.create({
          appSlug: app.slug,
          action: "LOGIN_FAILED",
          ip: params.ip,
          metadata: { email: emailNorm, reason: "identity_not_found" },
        });
        throw new UnauthorizedError(
          "Invalid email or password",
          "INVALID_CREDENTIALS",
        );
      }

      if (identity.status !== "ACTIVE") {
        assertIdentityActive(identity.status);
      }

      let outcome;
      try {
        outcome = await deps.cognito.initiatePasswordAuth(
          emailNorm,
          params.password,
        );
      } catch (err) {
        const errName = cognitoErrorName(err);

        // Lazy migration for legacy non-Cognito accounts (Admin, Employee, pre-Cognito User/Mentor)
        if (
          errName === "UserNotFoundException" &&
          identity.passwordMigrationPending &&
          identity.legacyPasswordHash
        ) {
          const passwordValid = await deps.verifyBcrypt(
            params.password,
            identity.legacyPasswordHash,
          );
          if (!passwordValid) {
            await deps.auditRepo.create({
              targetIdentityId: identity.id,
              appSlug: app.slug,
              action: "LOGIN_FAILED",
              ip: params.ip,
              metadata: { reason: "invalid_legacy_password" },
            });
            throw new UnauthorizedError(
              "Invalid email or password",
              "INVALID_CREDENTIALS",
            );
          }

          const provisioned = await deps.cognito.adminCreateUser({
            email: emailNorm,
            name: identity.displayName,
            permanentPassword: params.password,
            suppressEmail: true,
          });

          const migrated = await deps.identityRepo.updateById(identity.id, {
            cognitoSub: provisioned.cognitoSub || undefined,
            passwordMigrationPending: false,
            legacyPasswordHash: null,
          });
          if (migrated) identity = migrated;

          outcome = await deps.cognito.initiatePasswordAuth(
            emailNorm,
            params.password,
          );
        } else if (
          errName === "NotAuthorizedException" ||
          errName === "UserNotFoundException"
        ) {
          await deps.auditRepo.create({
            targetIdentityId: identity.id,
            appSlug: app.slug,
            action: "LOGIN_FAILED",
            ip: params.ip,
            metadata: { reason: errName },
          });
          throw new UnauthorizedError(
            "Invalid email or password",
            "INVALID_CREDENTIALS",
          );
        } else if (errName === "UserNotConfirmedException") {
          throw new ForbiddenError(
            "Please verify your email address before signing in.",
            "ACCOUNT_PENDING_VERIFICATION",
          );
        } else {
          throw err;
        }
      }

      if (outcome.status === "CHALLENGE") {
        return {
          status: "CHALLENGE",
          challengeName: outcome.challengeName,
          challengeSession: outcome.challengeSession,
          challengeParameters: outcome.challengeParameters,
        };
      }

      return finalizeLoginSuccess({
        identity,
        cognitoSub: outcome.cognitoSub,
        tokens: outcome.tokens,
        appSlug: app.slug,
        redirectTo,
        enroll: params.enroll,
        ip: params.ip,
        userAgent: params.userAgent,
      });
    },

    async respondToChallenge(params: {
      email: string;
      challengeName: string;
      challengeSession: string;
      answer: string;
      newPassword?: string;
      appSlug: string;
      redirectUri?: string;
      enroll?: boolean;
      ip?: string;
      userAgent?: string;
    }): Promise<LoginResult> {
      const emailNorm = normalizeEmail(params.email);
      const app = await deps.authz.getApplicationBySlug(params.appSlug);
      const redirectTo = validateRedirectUri(params.redirectUri, app);

      const identity = await deps.identityRepo.findByEmail(emailNorm);
      if (!identity) {
        throw new UnauthorizedError("Identity not found", "INVALID_CREDENTIALS");
      }

      let outcome;
      try {
        outcome = await deps.cognito.respondToAuthChallenge({
          email: emailNorm,
          challengeName: params.challengeName,
          session: params.challengeSession,
          answer: params.answer,
          newPassword: params.newPassword,
        });
      } catch (err) {
        const errName = cognitoErrorName(err);
        if (
          errName === "NotAuthorizedException" ||
          errName === "CodeMismatchException" ||
          errName === "ExpiredCodeException"
        ) {
          throw new UnauthorizedError(
            "Invalid or expired challenge response",
            errName,
          );
        }
        throw err;
      }

      if (outcome.status === "CHALLENGE") {
        return {
          status: "CHALLENGE",
          challengeName: outcome.challengeName,
          challengeSession: outcome.challengeSession,
          challengeParameters: outcome.challengeParameters,
        };
      }

      return finalizeLoginSuccess({
        identity,
        cognitoSub: outcome.cognitoSub,
        tokens: outcome.tokens,
        appSlug: app.slug,
        redirectTo,
        enroll: params.enroll,
        ip: params.ip,
        userAgent: params.userAgent,
      });
    },

    async ssoContinue(params: {
      looplyToken?: string;
      looplySid?: string;
      appSlug: string;
      redirectUri?: string;
      enroll?: boolean;
      ip?: string;
    }): Promise<{
      redirectTo: string;
      refreshedLooplyToken?: string;
    }> {
      const app = await deps.authz.getApplicationBySlug(params.appSlug);
      const redirectTo = validateRedirectUri(params.redirectUri, app);

      let identityId: string | undefined;
      let refreshedLooplyToken: string | undefined;

      if (params.looplyToken) {
        try {
          const claims = await deps.verifyJwt(params.looplyToken);
          const minVer = await deps.authz.getMinTokenVersion(claims.sub);
          if (claims.ver >= minVer) {
            identityId = claims.sub;
          }
        } catch {
          // Will attempt silent refresh from looply_sid below
        }
      }

      if (!identityId && params.looplySid) {
        const refreshed = await deps.sessions.refreshLooplySession(
          params.looplySid,
        );
        identityId = refreshed.identityId;
        refreshedLooplyToken = refreshed.looplyToken;
      }

      if (!identityId) {
        throw new UnauthorizedError("No valid SSO session", "UNAUTHORIZED");
      }

      const identity = await deps.identityRepo.findById(identityId);
      if (!identity) {
        throw new UnauthorizedError("Identity not found", "UNAUTHORIZED");
      }

      await ensureEnrollmentIfRequested({
        identity,
        appSlug: app.slug,
        enroll: params.enroll,
        ip: params.ip,
      });

      const snapshot = await deps.authz.getAuthzSnapshot(identity.id);
      const accessRow = await deps.userAppAccessRepo.findByIdentityAndApp(
        identity.id,
        app.slug,
      );

      evaluateAppAccess({
        identityStatus: snapshot.status,
        appSlug: app.slug,
        appIsActive: app.isActive,
        appAccess: snapshot.apps[app.slug],
        expiresAt: accessRow?.expiresAt,
      });

      // If enrollment just added a new app claim, mint an updated looply_token
      if (params.looplySid && !refreshedLooplyToken) {
        const refreshed = await deps.sessions.refreshLooplySession(
          params.looplySid,
        );
        refreshedLooplyToken = refreshed.looplyToken;
      }

      return { redirectTo, refreshedLooplyToken };
    },

    async verifyAccess(params: {
      looplyToken?: string;
      looplySid?: string;
      appSlug: string;
      requiredRoles?: string[];
      requiredPermissions?: string[];
    }): Promise<VerifyAccessResult> {
      const app = await deps.authz.getApplicationBySlug(params.appSlug);

      let identityId: string | undefined;
      let tokenVer: number | undefined;
      let refreshedLooplyToken: string | undefined;

      if (params.looplyToken) {
        try {
          const claims = await deps.verifyJwt(params.looplyToken);
          identityId = claims.sub;
          tokenVer = claims.ver;
        } catch {
          // Expired or invalid token — try silent refresh via looply_sid
        }
      }

      if (!identityId && params.looplySid) {
        const refreshed = await deps.sessions.refreshLooplySession(
          params.looplySid,
        );
        identityId = refreshed.identityId;
        refreshedLooplyToken = refreshed.looplyToken;
      }

      if (!identityId) {
        throw new UnauthorizedError("Authentication required", "TOKEN_EXPIRED");
      }

      const minVer = await deps.authz.getMinTokenVersion(identityId);
      if (tokenVer !== undefined && tokenVer < minVer) {
        throw new UnauthorizedError(
          "Token has been revoked",
          "TOKEN_REVOKED",
        );
      }

      const snapshot = await deps.authz.getAuthzSnapshot(identityId);
      if (tokenVer !== undefined && tokenVer < snapshot.tokenVersion) {
        throw new UnauthorizedError(
          "Token has been revoked",
          "TOKEN_REVOKED",
        );
      }

      const accessRow = await deps.userAppAccessRepo.findByIdentityAndApp(
        identityId,
        app.slug,
      );

      const evaluated = evaluateAppAccess({
        identityStatus: snapshot.status,
        appSlug: app.slug,
        appIsActive: app.isActive,
        appAccess: snapshot.apps[app.slug],
        expiresAt: accessRow?.expiresAt,
        requiredRoles: params.requiredRoles,
        requiredPermissions: params.requiredPermissions,
      });

      return {
        authenticated: true,
        authorized: true,
        ...(refreshedLooplyToken ? { refreshedLooplyToken } : {}),
        user: {
          id: snapshot.identityId,
          cognitoSub: snapshot.cognitoSub,
          email: snapshot.email,
          name: snapshot.displayName,
          roles: evaluated.roles,
          permissions: evaluated.permissions,
          ...(evaluated.legacyId ? { legacyId: evaluated.legacyId } : {}),
        },
      };
    },

    async forgotPassword(email: string): Promise<void> {
      const emailNorm = normalizeEmail(email);
      const identity = await deps.identityRepo.findByEmail(emailNorm);
      if (!identity) {
        // Avoid user enumeration
        return;
      }
      if (!identity.cognitoSub && identity.passwordMigrationPending) {
        // Provision into Cognito before sending forgot-password code
        const provisioned = await deps.cognito.adminCreateUser({
          email: emailNorm,
          name: identity.displayName,
          suppressEmail: true,
        });
        await deps.identityRepo.updateById(identity.id, {
          cognitoSub: provisioned.cognitoSub || undefined,
        });
      }
      await deps.cognito.forgotPassword(emailNorm);
    },

    async confirmForgotPassword(params: {
      email: string;
      code: string;
      newPassword: string;
    }): Promise<void> {
      const emailNorm = normalizeEmail(params.email);
      await deps.cognito.confirmForgotPassword(
        emailNorm,
        params.code,
        params.newPassword,
      );
      const identity = await deps.identityRepo.findByEmail(emailNorm);
      if (identity) {
        await deps.identityRepo.updateById(identity.id, {
          passwordMigrationPending: false,
          legacyPasswordHash: null,
        });
        await deps.sessions.revokeAllSessions(
          identity.id,
          identity.cognitoSub || identity.emailNormalized,
        );
      }
    },
  };
}

export const authService = createAuthService({
  identityRepo: identityRepository,
  userAppAccessRepo: userAppAccessRepository,
  auditRepo: authAuditLogRepository,
  authz: authzService,
  sessions: sessionService,
  cognito: cognitoAdapter,
  verifyJwt: verifyLooplyJwt,
  verifyBcrypt: verifyLegacyBcryptPassword,
});

export type AuthService = ReturnType<typeof createAuthService>;
