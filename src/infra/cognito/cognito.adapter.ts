import { createHmac } from "node:crypto";
import {
  AdminConfirmSignUpCommand,
  AdminCreateUserCommand,
  AdminDisableUserCommand,
  AdminEnableUserCommand,
  AdminGetUserCommand,
  AdminSetUserPasswordCommand,
  AdminUserGlobalSignOutCommand,
  CognitoIdentityProviderClient,
  ConfirmForgotPasswordCommand,
  ConfirmSignUpCommand,
  ForgotPasswordCommand,
  InitiateAuthCommand,
  ListUsersCommand,
  ResendConfirmationCodeCommand,
  RespondToAuthChallengeCommand,
  RevokeTokenCommand,
  SignUpCommand,
  type AuthenticationResultType,
  type UserType,
} from "@aws-sdk/client-cognito-identity-provider";
import { decodeJwt } from "jose";
import { getEnvConfig } from "@/infra/config/env";

export interface CognitoTokens {
  accessToken: string;
  idToken: string;
  refreshToken?: string;
  expiresIn: number;
}

export type CognitoAuthOutcome =
  | {
      status: "SUCCESS";
      tokens: CognitoTokens;
      cognitoSub: string;
    }
  | {
      status: "CHALLENGE";
      challengeName: string;
      challengeSession: string;
      challengeParameters: Record<string, string>;
    };

export interface CognitoSignUpOutcome {
  cognitoSub: string;
  userConfirmed: boolean;
  codeDeliveryDetails?: {
    destination?: string;
    deliveryMedium?: string;
    attributeName?: string;
  };
}

export interface CognitoListedUser {
  cognitoSub: string;
  username: string;
  emailNormalized: string;
  enabled: boolean;
  userStatus: string;
}

declare global {
  var __looplyCognitoClient: CognitoIdentityProviderClient | undefined;
  var __looplyCognitoClientKey: string | undefined;
}

function getCognitoClient(): CognitoIdentityProviderClient {
  const config = getEnvConfig();
  const key = JSON.stringify([
    config.awsRegion,
    config.cognitoEndpointUrl ?? "aws",
    config.awsAccessKeyId ?? "",
  ]);

  if (!globalThis.__looplyCognitoClient || globalThis.__looplyCognitoClientKey !== key) {
    const credentials =
      config.awsAccessKeyId && config.awsSecretAccessKey
        ? {
            accessKeyId: config.awsAccessKeyId,
            secretAccessKey: config.awsSecretAccessKey,
          }
        : config.cognitoEndpointUrl
          ? { accessKeyId: "test", secretAccessKey: "test" }
          : undefined;

    globalThis.__looplyCognitoClient = new CognitoIdentityProviderClient({
      region: config.awsRegion,
      ...(config.cognitoEndpointUrl ? { endpoint: config.cognitoEndpointUrl } : {}),
      ...(credentials ? { credentials } : {}),
    });
    globalThis.__looplyCognitoClientKey = key;
  }

  return globalThis.__looplyCognitoClient;
}

function computeSecretHash(username: string): string | undefined {
  const config = getEnvConfig();
  if (!config.cognitoAppClientSecret) return undefined;
  return createHmac("sha256", config.cognitoAppClientSecret)
    .update(`${username}${config.cognitoAppClientId}`)
    .digest("base64");
}

function mapAuthResult(authResult: AuthenticationResultType | undefined): {
  tokens: CognitoTokens;
  cognitoSub: string;
} {
  if (!authResult?.AccessToken || !authResult?.IdToken) {
    throw new Error("Cognito returned incomplete authentication tokens");
  }
  const sub = extractSubFromJwt(authResult.IdToken) ?? extractSubFromJwt(authResult.AccessToken);
  if (!sub) {
    throw new Error("Unable to determine Cognito sub from issued tokens");
  }
  return {
    tokens: {
      accessToken: authResult.AccessToken,
      idToken: authResult.IdToken,
      refreshToken: authResult.RefreshToken,
      expiresIn: authResult.ExpiresIn ?? 3600,
    },
    cognitoSub: sub,
  };
}

export function extractSubFromJwt(jwt: string): string | undefined {
  try {
    const claims = decodeJwt(jwt);
    return typeof claims.sub === "string" ? claims.sub : undefined;
  } catch {
    return undefined;
  }
}

export interface CognitoGateway {
  initiatePasswordAuth(email: string, password: string): Promise<CognitoAuthOutcome>;
  respondToAuthChallenge(params: {
    email: string;
    challengeName: string;
    session: string;
    answer: string;
    newPassword?: string;
  }): Promise<CognitoAuthOutcome>;
  refreshTokens(refreshToken: string, usernameForSecretHash?: string): Promise<CognitoTokens>;
  signUp(params: { email: string; password: string; name: string }): Promise<CognitoSignUpOutcome>;
  confirmSignUp(email: string, code: string): Promise<void>;
  resendConfirmationCode(email: string): Promise<void>;
  forgotPassword(email: string): Promise<void>;
  confirmForgotPassword(email: string, code: string, newPassword: string): Promise<void>;
  revokeToken(refreshToken: string): Promise<void>;
  adminGlobalSignOut(username: string): Promise<void>;
  adminDisableUser(username: string): Promise<void>;
  adminEnableUser(username: string): Promise<void>;
  adminCreateUser(params: {
    email: string;
    name: string;
    temporaryPassword?: string;
    permanentPassword?: string;
    suppressEmail?: boolean;
  }): Promise<{ cognitoSub: string; username: string }>;
  adminSetUserPassword(username: string, password: string, permanent?: boolean): Promise<void>;
  adminConfirmSignUp(username: string): Promise<void>;
  listAllUsers(): Promise<CognitoListedUser[]>;
}

function attrValue(user: UserType, name: string): string | undefined {
  return user.Attributes?.find((a) => a.Name === name)?.Value;
}

export const cognitoAdapter: CognitoGateway = {
  async initiatePasswordAuth(email: string, password: string): Promise<CognitoAuthOutcome> {
    const config = getEnvConfig();
    const secretHash = computeSecretHash(email);
    const res = await getCognitoClient().send(
      new InitiateAuthCommand({
        AuthFlow: "USER_PASSWORD_AUTH",
        ClientId: config.cognitoAppClientId,
        AuthParameters: {
          USERNAME: email,
          PASSWORD: password,
          ...(secretHash ? { SECRET_HASH: secretHash } : {}),
        },
      }),
    );

    if (res.ChallengeName && res.Session) {
      return {
        status: "CHALLENGE",
        challengeName: res.ChallengeName,
        challengeSession: res.Session,
        challengeParameters: res.ChallengeParameters ?? {},
      };
    }

    const { tokens, cognitoSub } = mapAuthResult(res.AuthenticationResult);
    return { status: "SUCCESS", tokens, cognitoSub };
  },

  async respondToAuthChallenge(params): Promise<CognitoAuthOutcome> {
    const config = getEnvConfig();
    const secretHash = computeSecretHash(params.email);
    const challengeResponses: Record<string, string> = {
      USERNAME: params.email,
      ...(secretHash ? { SECRET_HASH: secretHash } : {}),
    };

    switch (params.challengeName) {
      case "SMS_MFA":
        challengeResponses.SMS_MFA_CODE = params.answer;
        break;
      case "SOFTWARE_TOKEN_MFA":
        challengeResponses.SOFTWARE_TOKEN_MFA_CODE = params.answer;
        break;
      case "EMAIL_OTP":
        challengeResponses.EMAIL_OTP_CODE = params.answer;
        break;
      case "NEW_PASSWORD_REQUIRED":
        challengeResponses.NEW_PASSWORD = params.newPassword || params.answer;
        break;
      default:
        challengeResponses.ANSWER = params.answer;
        break;
    }

    const res = await getCognitoClient().send(
      new RespondToAuthChallengeCommand({
        ClientId: config.cognitoAppClientId,
        ChallengeName: params.challengeName as never,
        Session: params.session,
        ChallengeResponses: challengeResponses,
      }),
    );

    if (res.ChallengeName && res.Session) {
      return {
        status: "CHALLENGE",
        challengeName: res.ChallengeName,
        challengeSession: res.Session,
        challengeParameters: res.ChallengeParameters ?? {},
      };
    }

    const { tokens, cognitoSub } = mapAuthResult(res.AuthenticationResult);
    return { status: "SUCCESS", tokens, cognitoSub };
  },

  async refreshTokens(refreshToken: string, usernameForSecretHash?: string): Promise<CognitoTokens> {
    const config = getEnvConfig();
    const secretHash = usernameForSecretHash
      ? computeSecretHash(usernameForSecretHash)
      : undefined;

    const res = await getCognitoClient().send(
      new InitiateAuthCommand({
        AuthFlow: "REFRESH_TOKEN_AUTH",
        ClientId: config.cognitoAppClientId,
        AuthParameters: {
          REFRESH_TOKEN: refreshToken,
          ...(secretHash ? { SECRET_HASH: secretHash } : {}),
        },
      }),
    );

    const { tokens } = mapAuthResult(res.AuthenticationResult);
    return tokens;
  },

  async signUp(params): Promise<CognitoSignUpOutcome> {
    const config = getEnvConfig();
    const secretHash = computeSecretHash(params.email);
    const res = await getCognitoClient().send(
      new SignUpCommand({
        ClientId: config.cognitoAppClientId,
        Username: params.email,
        Password: params.password,
        ...(secretHash ? { SecretHash: secretHash } : {}),
        UserAttributes: [
          { Name: "email", Value: params.email },
          { Name: "name", Value: params.name },
        ],
      }),
    );

    return {
      cognitoSub: res.UserSub ?? "",
      userConfirmed: Boolean(res.UserConfirmed),
      codeDeliveryDetails: res.CodeDeliveryDetails
        ? {
            destination: res.CodeDeliveryDetails.Destination,
            deliveryMedium: res.CodeDeliveryDetails.DeliveryMedium,
            attributeName: res.CodeDeliveryDetails.AttributeName,
          }
        : undefined,
    };
  },

  async confirmSignUp(email: string, code: string): Promise<void> {
    const config = getEnvConfig();
    const secretHash = computeSecretHash(email);
    await getCognitoClient().send(
      new ConfirmSignUpCommand({
        ClientId: config.cognitoAppClientId,
        Username: email,
        ConfirmationCode: code,
        ...(secretHash ? { SecretHash: secretHash } : {}),
      }),
    );
  },

  async resendConfirmationCode(email: string): Promise<void> {
    const config = getEnvConfig();
    const secretHash = computeSecretHash(email);
    await getCognitoClient().send(
      new ResendConfirmationCodeCommand({
        ClientId: config.cognitoAppClientId,
        Username: email,
        ...(secretHash ? { SecretHash: secretHash } : {}),
      }),
    );
  },

  async forgotPassword(email: string): Promise<void> {
    const config = getEnvConfig();
    const secretHash = computeSecretHash(email);
    await getCognitoClient().send(
      new ForgotPasswordCommand({
        ClientId: config.cognitoAppClientId,
        Username: email,
        ...(secretHash ? { SecretHash: secretHash } : {}),
      }),
    );
  },

  async confirmForgotPassword(
    email: string,
    code: string,
    newPassword: string,
  ): Promise<void> {
    const config = getEnvConfig();
    const secretHash = computeSecretHash(email);
    await getCognitoClient().send(
      new ConfirmForgotPasswordCommand({
        ClientId: config.cognitoAppClientId,
        Username: email,
        ConfirmationCode: code,
        Password: newPassword,
        ...(secretHash ? { SecretHash: secretHash } : {}),
      }),
    );
  },

  async revokeToken(refreshToken: string): Promise<void> {
    const config = getEnvConfig();
    try {
      await getCognitoClient().send(
        new RevokeTokenCommand({
          ClientId: config.cognitoAppClientId,
          ...(config.cognitoAppClientSecret
            ? { ClientSecret: config.cognitoAppClientSecret }
            : {}),
          Token: refreshToken,
        }),
      );
    } catch {
      // Floci or already-revoked tokens may not implement RevokeToken; session is still revoked locally
    }
  },

  async adminGlobalSignOut(username: string): Promise<void> {
    const config = getEnvConfig();
    try {
      await getCognitoClient().send(
        new AdminUserGlobalSignOutCommand({
          UserPoolId: config.cognitoUserPoolId,
          Username: username,
        }),
      );
    } catch (err: unknown) {
      if ((err as { name?: string })?.name === "UserNotFoundException") return;
      throw err;
    }
  },

  async adminDisableUser(username: string): Promise<void> {
    const config = getEnvConfig();
    try {
      await getCognitoClient().send(
        new AdminDisableUserCommand({
          UserPoolId: config.cognitoUserPoolId,
          Username: username,
        }),
      );
    } catch (err: unknown) {
      if ((err as { name?: string })?.name === "UserNotFoundException") return;
      throw err;
    }
  },

  async adminEnableUser(username: string): Promise<void> {
    const config = getEnvConfig();
    try {
      await getCognitoClient().send(
        new AdminEnableUserCommand({
          UserPoolId: config.cognitoUserPoolId,
          Username: username,
        }),
      );
    } catch (err: unknown) {
      if ((err as { name?: string })?.name === "UserNotFoundException") return;
      throw err;
    }
  },

  async adminCreateUser(params): Promise<{ cognitoSub: string; username: string }> {
    const config = getEnvConfig();
    const client = getCognitoClient();

    try {
      const created = await client.send(
        new AdminCreateUserCommand({
          UserPoolId: config.cognitoUserPoolId,
          Username: params.email,
          ...(params.suppressEmail !== false ? { MessageAction: "SUPPRESS" } : {}),
          ...(params.temporaryPassword
            ? { TemporaryPassword: params.temporaryPassword }
            : {}),
          UserAttributes: [
            { Name: "email", Value: params.email },
            { Name: "email_verified", Value: "true" },
            { Name: "name", Value: params.name },
          ],
        }),
      );

      if (params.permanentPassword) {
        await client.send(
          new AdminSetUserPasswordCommand({
            UserPoolId: config.cognitoUserPoolId,
            Username: params.email,
            Password: params.permanentPassword,
            Permanent: true,
          }),
        );
      }

      const sub =
        created.User?.Attributes?.find((a) => a.Name === "sub")?.Value ??
        created.User?.Username ??
        "";
      return { cognitoSub: sub, username: created.User?.Username ?? params.email };
    } catch (err: unknown) {
      if ((err as { name?: string })?.name === "UsernameExistsException") {
        const existing = await client.send(
          new AdminGetUserCommand({
            UserPoolId: config.cognitoUserPoolId,
            Username: params.email,
          }),
        );
        if (params.permanentPassword) {
          await client.send(
            new AdminSetUserPasswordCommand({
              UserPoolId: config.cognitoUserPoolId,
              Username: params.email,
              Password: params.permanentPassword,
              Permanent: true,
            }),
          );
        }
        const sub =
          existing.UserAttributes?.find((a) => a.Name === "sub")?.Value ??
          existing.Username ??
          "";
        return { cognitoSub: sub, username: existing.Username ?? params.email };
      }
      throw err;
    }
  },

  async adminSetUserPassword(
    username: string,
    password: string,
    permanent = true,
  ): Promise<void> {
    const config = getEnvConfig();
    await getCognitoClient().send(
      new AdminSetUserPasswordCommand({
        UserPoolId: config.cognitoUserPoolId,
        Username: username,
        Password: password,
        Permanent: permanent,
      }),
    );
  },

  async adminConfirmSignUp(username: string): Promise<void> {
    const config = getEnvConfig();
    await getCognitoClient().send(
      new AdminConfirmSignUpCommand({
        UserPoolId: config.cognitoUserPoolId,
        Username: username,
      }),
    );
  },

  async listAllUsers(): Promise<CognitoListedUser[]> {
    const config = getEnvConfig();
    const client = getCognitoClient();
    const results: CognitoListedUser[] = [];
    let paginationToken: string | undefined;

    do {
      const res = await client.send(
        new ListUsersCommand({
          UserPoolId: config.cognitoUserPoolId,
          Limit: 60,
          ...(paginationToken ? { PaginationToken: paginationToken } : {}),
        }),
      );

      for (const user of res.Users ?? []) {
        const email = attrValue(user, "email")?.trim().toLowerCase();
        const sub = attrValue(user, "sub") ?? user.Username ?? "";
        if (!email || !sub) continue;
        results.push({
          cognitoSub: sub,
          username: user.Username ?? email,
          emailNormalized: email,
          enabled: user.Enabled ?? true,
          userStatus: user.UserStatus ?? "UNKNOWN",
        });
      }

      paginationToken = res.PaginationToken;
    } while (paginationToken);

    return results;
  },
};
