import { describe, expect, it } from "vitest";
import {
  decryptToken,
  encryptToken,
  generateSessionId,
  hashServiceSecret,
  verifyServiceSecret,
} from "@/infra/crypto/token-cipher";
import {
  getPublicJwks,
  signLooplyJwt,
  verifyLooplyJwt,
} from "@/infra/jwt/looply-jwt.service";

describe("token-cipher", () => {
  it("encrypts and decrypts Cognito refresh tokens with AES-256-GCM", () => {
    const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const original = "eyJraWQiOiIxMjMiLCJhIjoiYmNkIn0.refresh-token-value";
    const encrypted = encryptToken(original, key);

    expect(encrypted.startsWith("v1:")).toBe(true);
    expect(encrypted).not.toContain(original);
    expect(decryptToken(encrypted, key)).toBe(original);

    const tampered = `${encrypted.slice(0, -2)}aa`;
    expect(() => decryptToken(tampered, key)).toThrow();
  });

  it("hashes and verifies service secrets in constant time", () => {
    const hash = hashServiceSecret("super-secret-value", "pepper-1");
    expect(verifyServiceSecret("super-secret-value", hash, "pepper-1")).toBe(true);
    expect(verifyServiceSecret("wrong-secret", hash, "pepper-1")).toBe(false);
    expect(verifyServiceSecret("super-secret-value", hash, "wrong-pepper")).toBe(
      false,
    );
  });

  it("generates high-entropy session ids with sess_ prefix", () => {
    const sid = generateSessionId();
    expect(sid.startsWith("sess_")).toBe(true);
    expect(sid.length).toBeGreaterThan(40);
  });
});

describe("looply-jwt.service", () => {
  it("signs, verifies, and exposes public keys via JWKS", async () => {
    const jwt = await signLooplyJwt({
      sub: "6751a9c2e4b01f0012a4b890",
      cognitoSub: "94c8f412-1091-70a3-xxxx",
      sid: "sess_test123",
      ver: 2,
      email: "student@college.edu",
      name: "Aarav Sharma",
      apps: {
        forum: { roles: ["USER", "MENTOR"], legacyId: "cm2x8abc" },
      },
    });

    const verified = await verifyLooplyJwt(jwt);
    expect(verified.sub).toBe("6751a9c2e4b01f0012a4b890");
    expect(verified.ver).toBe(2);
    expect(verified.apps.forum.roles).toEqual(["USER", "MENTOR"]);
    expect(verified.apps.forum.legacyId).toBe("cm2x8abc");

    const jwks = await getPublicJwks();
    expect(jwks.keys.length).toBeGreaterThan(0);
    expect(jwks.keys[0].kid).toBeTruthy();
  });
});
