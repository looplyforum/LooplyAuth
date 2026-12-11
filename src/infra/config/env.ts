export interface AppConfig {
  nodeEnv: string;
  isProduction: boolean;
  authPublicUrl: string;
  authIssuer: string;
  authAudience: string;
  cookieDomain: string | undefined;
  cookieSecure: boolean;
  databaseUrl: string;
  databasePoolSize: number;
  databaseSsl: boolean;
  rdsTlsCaFile: string | undefined;
  redisUrl: string;
  awsRegion: string;
  cognitoEndpointUrl: string | undefined;
  cognitoJwtIssuer: string | undefined;
  awsAccessKeyId: string | undefined;
  awsSecretAccessKey: string | undefined;
  cognitoUserPoolId: string;
  cognitoAppClientId: string;
  cognitoAppClientSecret: string | undefined;
  jwtAlg: "RS256" | "EdDSA";
  jwtKid: string;
  jwtPrivateKey: string | undefined;
  jwtPublicKey: string | undefined;
  jwtKeysJson: string | undefined;
  jwtTtlSeconds: number;
  sessionTtlSeconds: number;
  tokenEncryptionKey: string | undefined;
  serviceSecretPepper: string;
}

function parseIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function getEnvConfig(): AppConfig {
  const nodeEnv = process.env.NODE_ENV || "development";
  const isProduction = nodeEnv === "production";
  const authPublicUrl = (
    process.env.AUTH_PUBLIC_URL || "http://localhost:3005"
  ).replace(/\/$/, "");
  const authIssuer = (process.env.AUTH_ISSUER || authPublicUrl).replace(
    /\/$/,
    "",
  );
  const cookieDomainRaw = process.env.COOKIE_DOMAIN?.trim();
  const cookieSecureRaw = process.env.COOKIE_SECURE?.trim();
  const cookieSecure =
    cookieSecureRaw !== undefined
      ? cookieSecureRaw === "true"
      : authPublicUrl.startsWith("https://");

  const rawAlg = process.env.LOOPLY_JWT_ALG?.trim();
  const jwtAlg: "RS256" | "EdDSA" = rawAlg === "EdDSA" ? "EdDSA" : "RS256";

  const cognitoEndpointRaw =
    process.env.COGNITO_ENDPOINT_URL?.trim() ||
    process.env.AWS_ENDPOINT_URL?.trim();
  const cognitoEndpointUrl =
    cognitoEndpointRaw && !cognitoEndpointRaw.includes("amazonaws.com")
      ? cognitoEndpointRaw.replace(/\/$/, "")
      : undefined;

  const databaseUrl =
    process.env.DATABASE_URL ||
    "postgresql://postgres:postgres@localhost:5432/looply_auth";
  const rdsTlsCaFile = process.env.RDS_TLS_CA_FILE?.trim() || undefined;
  const databaseSsl =
    process.env.DATABASE_SSL === "true" || Boolean(rdsTlsCaFile);

  return {
    nodeEnv,
    isProduction,
    authPublicUrl,
    authIssuer,
    authAudience: process.env.AUTH_AUDIENCE || "looply-ecosystem",
    cookieDomain: cookieDomainRaw || undefined,
    cookieSecure,
    databaseUrl,
    databasePoolSize: parseIntEnv("DATABASE_POOL_SIZE", 20),
    databaseSsl,
    rdsTlsCaFile,
    redisUrl: process.env.REDIS_URL || "redis://localhost:6379",
    awsRegion: process.env.AWS_REGION || "us-east-1",
    cognitoEndpointUrl,
    cognitoJwtIssuer:
      process.env.COGNITO_JWT_ISSUER?.trim().replace(/\/$/, "") || undefined,
    awsAccessKeyId: process.env.AWS_ACCESS_KEY_ID?.trim() || undefined,
    awsSecretAccessKey: process.env.AWS_SECRET_ACCESS_KEY?.trim() || undefined,
    cognitoUserPoolId:
      process.env.COGNITO_USER_POOL_ID || "us-east-1_55bc63ba3",
    cognitoAppClientId:
      process.env.COGNITO_APP_CLIENT_ID || "looply-app-client",
    cognitoAppClientSecret:
      process.env.COGNITO_APP_CLIENT_SECRET?.trim() || undefined,
    jwtAlg,
    jwtKid: process.env.LOOPLY_JWT_KID || "looply-auth-k1",
    jwtPrivateKey: process.env.LOOPLY_JWT_PRIVATE_KEY?.trim() || undefined,
    jwtPublicKey: process.env.LOOPLY_JWT_PUBLIC_KEY?.trim() || undefined,
    jwtKeysJson: process.env.LOOPLY_JWT_KEYS_JSON?.trim() || undefined,
    jwtTtlSeconds: parseIntEnv("LOOPLY_JWT_TTL_SECONDS", 900),
    sessionTtlSeconds: parseIntEnv("SESSION_TTL_SECONDS", 2_592_000),
    tokenEncryptionKey: process.env.TOKEN_ENCRYPTION_KEY?.trim() || undefined,
    serviceSecretPepper:
      process.env.SERVICE_SECRET_PEPPER ||
      (isProduction
        ? (() => {
            throw new Error(
              "SERVICE_SECRET_PEPPER must be set in production",
            );
          })()
        : "dev-service-secret-pepper"),
  };
}
