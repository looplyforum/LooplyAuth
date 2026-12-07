import {
  exportJWK,
  generateKeyPair,
  importPKCS8,
  importSPKI,
  jwtVerify,
  SignJWT,
  type JWK,
} from "jose";
import { getEnvConfig } from "@/infra/config/env";
import { REDIS_KEYS, REDIS_TTLS, redisCache } from "@/infra/cache/redis-client";

export interface LooplyAppClaim {
  roles: string[];
  perms?: string[];
  legacyId?: string;
}

export interface LooplyJwtClaims {
  iss: string;
  aud: string;
  sub: string;
  cognitoSub?: string;
  sid: string;
  ver: number;
  email: string;
  name: string;
  apps: Record<string, LooplyAppClaim>;
  iat?: number;
  exp?: number;
}

interface LoadedKeyEntry {
  kid: string;
  alg: "RS256" | "EdDSA";
  privateKey?: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: JWK;
}

interface RawKeyConfig {
  kid: string;
  alg: "RS256" | "EdDSA";
  privateKey?: string;
  publicKey: string;
}

declare global {
  var __looplyJwtKeyringPromise: Promise<LoadedKeyEntry[]> | undefined;
  var __looplyJwtKeyringCacheKey: string | undefined;
}

function decodePem(input: string): string {
  const trimmed = input.trim();
  if (trimmed.includes("-----BEGIN ")) {
    return trimmed.replace(/\\n/g, "\n");
  }
  const decoded = Buffer.from(trimmed, "base64").toString("utf8");
  if (decoded.includes("-----BEGIN ")) {
    return decoded;
  }
  return trimmed.replace(/\\n/g, "\n");
}

async function loadKeyEntry(raw: RawKeyConfig): Promise<LoadedKeyEntry> {
  const publicKeyPem = decodePem(raw.publicKey);
  const publicKey = await importSPKI(publicKeyPem, raw.alg);
  const privateKey = raw.privateKey
    ? await importPKCS8(decodePem(raw.privateKey), raw.alg)
    : undefined;
  const exported = await exportJWK(publicKey);
  const publicJwk: JWK = {
    ...exported,
    kid: raw.kid,
    use: "sig",
    alg: raw.alg,
  };
  return {
    kid: raw.kid,
    alg: raw.alg,
    privateKey,
    publicKey,
    publicJwk,
  };
}

async function loadKeyring(): Promise<LoadedKeyEntry[]> {
  const config = getEnvConfig();
  const cacheKey = JSON.stringify([
    config.jwtAlg,
    config.jwtKid,
    config.jwtPrivateKey ?? "",
    config.jwtPublicKey ?? "",
    config.jwtKeysJson ?? "",
  ]);

  if (
    globalThis.__looplyJwtKeyringPromise &&
    globalThis.__looplyJwtKeyringCacheKey === cacheKey
  ) {
    return globalThis.__looplyJwtKeyringPromise;
  }

  globalThis.__looplyJwtKeyringCacheKey = cacheKey;
  globalThis.__looplyJwtKeyringPromise = (async () => {
    if (config.jwtKeysJson) {
      const parsed = JSON.parse(config.jwtKeysJson) as RawKeyConfig[];
      if (!Array.isArray(parsed) || parsed.length === 0) {
        throw new Error("LOOPLY_JWT_KEYS_JSON must be a non-empty array");
      }
      return Promise.all(parsed.map(loadKeyEntry));
    }

    if (config.jwtPrivateKey && config.jwtPublicKey) {
      return [
        await loadKeyEntry({
          kid: config.jwtKid,
          alg: config.jwtAlg,
          privateKey: config.jwtPrivateKey,
          publicKey: config.jwtPublicKey,
        }),
      ];
    }

    if (config.isProduction) {
      throw new Error(
        "LOOPLY_JWT_PRIVATE_KEY and LOOPLY_JWT_PUBLIC_KEY (or LOOPLY_JWT_KEYS_JSON) must be configured in production",
      );
    }

    const pair = await generateKeyPair(config.jwtAlg, {
      modulusLength: config.jwtAlg === "RS256" ? 2048 : undefined,
      extractable: true,
    });
    const exported = await exportJWK(pair.publicKey);
    const publicJwk: JWK = {
      ...exported,
      kid: config.jwtKid,
      use: "sig",
      alg: config.jwtAlg,
    };
    return [
      {
        kid: config.jwtKid,
        alg: config.jwtAlg,
        privateKey: pair.privateKey,
        publicKey: pair.publicKey,
        publicJwk,
      },
    ];
  })();

  return globalThis.__looplyJwtKeyringPromise;
}

export async function signLooplyJwt(
  claims: Omit<LooplyJwtClaims, "iss" | "aud" | "iat" | "exp">,
  ttlSeconds?: number,
): Promise<string> {
  const config = getEnvConfig();
  const keyring = await loadKeyring();
  const signingKey = keyring.find((k) => Boolean(k.privateKey));
  if (!signingKey?.privateKey) {
    throw new Error("No private signing key available in Looply JWT keyring");
  }

  const now = Math.floor(Date.now() / 1000);
  const expSeconds = ttlSeconds ?? config.jwtTtlSeconds;

  return new SignJWT({
    ...(claims.cognitoSub ? { cognitoSub: claims.cognitoSub } : {}),
    sid: claims.sid,
    ver: claims.ver,
    email: claims.email,
    name: claims.name,
    apps: claims.apps,
  })
    .setProtectedHeader({ alg: signingKey.alg, kid: signingKey.kid, typ: "JWT" })
    .setIssuer(config.authIssuer)
    .setAudience(config.authAudience)
    .setSubject(claims.sub)
    .setIssuedAt(now)
    .setExpirationTime(now + expSeconds)
    .sign(signingKey.privateKey);
}

export async function verifyLooplyJwt(token: string): Promise<LooplyJwtClaims> {
  const config = getEnvConfig();
  const keyring = await loadKeyring();

  const { payload } = await jwtVerify(
    token,
    async (header) => {
      const match = header.kid
        ? keyring.find((k) => k.kid === header.kid)
        : keyring[0];
      if (!match) {
        throw new Error(`Unknown JWT kid: ${header.kid ?? "none"}`);
      }
      return match.publicKey;
    },
    {
      issuer: config.authIssuer,
      audience: config.authAudience,
    },
  );

  if (
    typeof payload.sub !== "string" ||
    typeof payload.sid !== "string" ||
    typeof payload.ver !== "number" ||
    typeof payload.email !== "string" ||
    typeof payload.name !== "string"
  ) {
    throw new Error("Malformed Looply JWT claims");
  }

  return {
    iss: String(payload.iss),
    aud: String(payload.aud),
    sub: payload.sub,
    cognitoSub:
      typeof payload.cognitoSub === "string" ? payload.cognitoSub : undefined,
    sid: payload.sid,
    ver: payload.ver,
    email: payload.email,
    name: payload.name,
    apps: (payload.apps as Record<string, LooplyAppClaim>) ?? {},
    iat: payload.iat,
    exp: payload.exp,
  };
}

export async function getPublicJwks(): Promise<{ keys: JWK[] }> {
  const cached = await redisCache.getJson<{ keys: JWK[] }>(REDIS_KEYS.jwks());
  const keyring = await loadKeyring();
  const currentKids = new Set(keyring.map((k) => k.kid));

  if (
    cached &&
    Array.isArray(cached.keys) &&
    cached.keys.length === keyring.length &&
    cached.keys.every((k) => k.kid && currentKids.has(k.kid))
  ) {
    return cached;
  }

  const jwks = { keys: keyring.map((k) => k.publicJwk) };
  await redisCache.setJson(REDIS_KEYS.jwks(), jwks, REDIS_TTLS.jwksSeconds);
  return jwks;
}
