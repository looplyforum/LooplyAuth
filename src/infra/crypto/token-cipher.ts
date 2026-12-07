import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import bcrypt from "bcryptjs";
import { getEnvConfig } from "@/infra/config/env";

const CIPHER_ALG = "aes-256-gcm";
const IV_LENGTH = 12;
const VERSION_PREFIX = "v1";

function resolveAesKey(explicitKey?: string): Buffer {
  const config = getEnvConfig();
  const raw = explicitKey ?? config.tokenEncryptionKey;

  if (!raw) {
    if (config.isProduction) {
      throw new Error("TOKEN_ENCRYPTION_KEY must be set in production");
    }
    return createHash("sha256")
      .update("looply-auth-dev-token-encryption-key")
      .digest();
  }

  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }

  const b64 = Buffer.from(raw, "base64");
  if (b64.length === 32) {
    return b64;
  }

  return createHash("sha256").update(raw, "utf8").digest();
}

export function encryptToken(plaintext: string, explicitKey?: string): string {
  const key = resolveAesKey(explicitKey);
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(CIPHER_ALG, key, iv);
  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return [
    VERSION_PREFIX,
    iv.toString("base64url"),
    tag.toString("base64url"),
    encrypted.toString("base64url"),
  ].join(":");
}

export function decryptToken(payload: string, explicitKey?: string): string {
  const parts = payload.split(":");
  if (parts.length !== 4 || parts[0] !== VERSION_PREFIX) {
    throw new Error("Invalid encrypted token format");
  }
  const [, ivB64, tagB64, cipherB64] = parts;
  const key = resolveAesKey(explicitKey);
  const iv = Buffer.from(ivB64, "base64url");
  const tag = Buffer.from(tagB64, "base64url");
  const encrypted = Buffer.from(cipherB64, "base64url");

  const decipher = createDecipheriv(CIPHER_ALG, key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

export function generateSessionId(): string {
  return `sess_${randomBytes(32).toString("base64url")}`;
}

export function hashServiceSecret(secret: string, pepper?: string): string {
  const effectivePepper = pepper ?? getEnvConfig().serviceSecretPepper;
  return createHmac("sha256", effectivePepper).update(secret).digest("hex");
}

export function verifyServiceSecret(
  plainSecret: string,
  storedHash: string,
  pepper?: string,
): boolean {
  const computed = hashServiceSecret(plainSecret, pepper);
  const a = Buffer.from(computed, "hex");
  const b = Buffer.from(storedHash, "hex");
  if (a.length === 0 || a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export async function verifyLegacyBcryptPassword(
  plainPassword: string,
  bcryptHash: string,
): Promise<boolean> {
  if (!plainPassword || !bcryptHash) return false;
  return bcrypt.compare(plainPassword, bcryptHash);
}
