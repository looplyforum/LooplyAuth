import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/core/errors/domain-errors";
import { validateRedirectUri } from "@/core/policies/redirect.policy";
import {
  authzService,
  type AuthzService,
} from "@/core/services/authz.service";
import {
  authAuditLogRepository,
  type AuthAuditLogRepository,
} from "@/data/repositories/auth-audit-log.repository";
import {
  identityRepository,
  normalizeEmail,
  type IdentityRepository,
} from "@/data/repositories/identity.repository";
import {
  userAppAccessRepository,
  type UserAppAccessRepository,
} from "@/data/repositories/user-app-access.repository";
import {
  cognitoAdapter,
  type CognitoGateway,
} from "@/infra/cognito/cognito.adapter";
import { getEnvConfig } from "@/infra/config/env";

export interface RegistrationServiceDeps {
  identityRepo: IdentityRepository;
  userAppAccessRepo: UserAppAccessRepository;
  auditRepo: AuthAuditLogRepository;
  authz: AuthzService;
  cognito: CognitoGateway;
}

export function createRegistrationService(deps: RegistrationServiceDeps) {
  function buildExistingAccountSigninUrl(
    appSlug: string,
    redirectUri?: string,
  ): string {
    const config = getEnvConfig();
    const url = new URL(`${config.authPublicUrl}/signin`);
    url.searchParams.set("app", appSlug);
    url.searchParams.set("enroll", "1");
    if (redirectUri) {
      url.searchParams.set("redirect_uri", redirectUri);
    }
    return url.toString();
  }

  return {
    async registerForApp(params: {
      appSlug: string;
      email: string;
      password: string;
      name: string;
      phone?: string;
      externalProfileId?: string;
      redirectUri?: string;
      ip?: string;
    }): Promise<{
      authUserId: string;
      cognitoSub: string;
      confirmationRequired: boolean;
      codeDeliveryDetails?: {
        destination?: string;
        deliveryMedium?: string;
        attributeName?: string;
      };
    }> {
      const app = await deps.authz.getApplicationBySlug(params.appSlug);
      if (!app.isActive) {
        throw new ForbiddenError(
          `Application '${app.slug}' is disabled`,
          "APP_DISABLED",
        );
      }

      if (app.defaultAccessPolicy !== "SELF_SIGNUP") {
        throw new ForbiddenError(
          `Self-signup is disabled for '${app.slug}' (invite-only)`,
          "APP_INVITE_ONLY",
        );
      }

      const validatedRedirect = params.redirectUri
        ? validateRedirectUri(params.redirectUri, app)
        : undefined;

      const emailNorm = normalizeEmail(params.email);
      const existing = await deps.identityRepo.findByEmail(emailNorm);

      if (existing) {
        const signinUrl = buildExistingAccountSigninUrl(
          app.slug,
          validatedRedirect,
        );
        throw new ConflictError(
          "An account with this email already exists. Please sign in with your Looply password to link this application.",
          "ACCOUNT_EXISTS_SIGNIN_REQUIRED",
          { signinUrl },
        );
      }

      let cognitoRes;
      try {
        cognitoRes = await deps.cognito.signUp({
          email: emailNorm,
          password: params.password,
          name: params.name.trim(),
        });
      } catch (err) {
        if ((err as { name?: string })?.name === "UsernameExistsException") {
          const signinUrl = buildExistingAccountSigninUrl(
            app.slug,
            validatedRedirect,
          );
          throw new ConflictError(
            "An account with this email already exists. Please sign in with your Looply password.",
            "ACCOUNT_EXISTS_SIGNIN_REQUIRED",
            { signinUrl },
          );
        }
        throw err;
      }

      const identity = await deps.identityRepo.create({
        cognitoSub: cognitoRes.cognitoSub || undefined,
        email: emailNorm,
        displayName: params.name.trim(),
        phone: params.phone?.trim() || undefined,
        status: cognitoRes.userConfirmed ? "ACTIVE" : "PENDING_VERIFICATION",
      });

      await deps.userAppAccessRepo.upsert({
        identityId: identity.id,
        appSlug: app.slug,
        status: "ALLOWED",
        roles: app.defaultRoles,
        externalProfileId: params.externalProfileId,
        grantedBy: "SELF_SIGNUP",
      });

      await Promise.all([
        deps.auditRepo.create({
          actorIdentityId: identity.id,
          targetIdentityId: identity.id,
          appSlug: app.slug,
          action: "REGISTER",
          ip: params.ip,
        }),
        deps.auditRepo.create({
          actorIdentityId: identity.id,
          targetIdentityId: identity.id,
          appSlug: app.slug,
          action: "APP_ACCESS_GRANTED",
          ip: params.ip,
          metadata: { roles: app.defaultRoles, via: "register" },
        }),
      ]);

      return {
        authUserId: identity.id,
        cognitoSub: cognitoRes.cognitoSub,
        confirmationRequired: !cognitoRes.userConfirmed,
        codeDeliveryDetails: cognitoRes.codeDeliveryDetails,
      };
    },

    async confirmSignUp(params: {
      appSlug: string;
      email: string;
      code: string;
    }): Promise<{ confirmed: true; authUserId?: string }> {
      await deps.authz.getApplicationBySlug(params.appSlug);
      const emailNorm = normalizeEmail(params.email);

      await deps.cognito.confirmSignUp(emailNorm, params.code);

      const identity = await deps.identityRepo.findByEmail(emailNorm);
      if (identity && identity.status === "PENDING_VERIFICATION") {
        await deps.identityRepo.updateById(identity.id, { status: "ACTIVE" });
        await deps.authz.invalidateIdentityAuthz(identity.id);
      }

      return { confirmed: true, authUserId: identity?.id };
    },

    async resendConfirmationCode(params: {
      appSlug: string;
      email: string;
    }): Promise<void> {
      await deps.authz.getApplicationBySlug(params.appSlug);
      const emailNorm = normalizeEmail(params.email);
      const identity = await deps.identityRepo.findByEmail(emailNorm);
      if (!identity) {
        throw new NotFoundError("Account not found", "IDENTITY_NOT_FOUND");
      }
      await deps.cognito.resendConfirmationCode(emailNorm);
    },
  };
}

export const registrationService = createRegistrationService({
  identityRepo: identityRepository,
  userAppAccessRepo: userAppAccessRepository,
  auditRepo: authAuditLogRepository,
  authz: authzService,
  cognito: cognitoAdapter,
});

export type RegistrationService = ReturnType<typeof createRegistrationService>;
