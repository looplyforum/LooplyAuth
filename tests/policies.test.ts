import { describe, expect, it } from "vitest";
import { validateRedirectUri, defaultRedirectForApp } from "@/core/policies/redirect.policy";
import { evaluateAppAccess, resolveEffectivePermissions } from "@/core/policies/access.policy";
import { assertAdminAccess } from "@/core/policies/admin-rbac.policy";
import { ForbiddenError, ValidationError } from "@/core/errors/domain-errors";

describe("redirect.policy", () => {
  const app = {
    slug: "marketplace",
    allowedRedirectOrigins: ["https://marketplace.looply.in", "http://localhost:3004"],
  };

  it("allows redirect URIs whose origin is in the allowlist", () => {
    expect(
      validateRedirectUri("https://marketplace.looply.in/dashboard?tab=orders", app),
    ).toBe("https://marketplace.looply.in/dashboard?tab=orders");
  });

  it("returns default origin root when redirectUri is omitted", () => {
    expect(defaultRedirectForApp(app)).toBe("https://marketplace.looply.in/");
    expect(validateRedirectUri(undefined, app)).toBe("https://marketplace.looply.in/");
  });

  it("rejects open redirect origins and non-http protocols", () => {
    expect(() =>
      validateRedirectUri("https://evil.example.com/steal", app),
    ).toThrow(ValidationError);

    expect(() =>
      validateRedirectUri("javascript:alert(1)", app),
    ).toThrow(ValidationError);

    expect(() =>
      validateRedirectUri("https://user:pass@marketplace.looply.in/", app),
    ).toThrow(ValidationError);
  });
});

describe("access.policy", () => {
  it("expands role definitions with custom permissions", () => {
    const perms = resolveEffectivePermissions(
      ["BUYER", "SELLER"],
      ["custom:export"],
      [
        { key: "BUYER", permissions: ["order:read"] },
        { key: "SELLER", permissions: ["order:read", "listing:create"] },
      ],
    );

    expect(perms).toEqual(["custom:export", "order:read", "listing:create"]);
  });

  it("rejects blocked identities and missing app entitlements", () => {
    expect(() =>
      evaluateAppAccess({
        identityStatus: "BLOCKED",
        appSlug: "forum",
        appIsActive: true,
        appAccess: { status: "ALLOWED", roles: ["USER"], perms: [] },
      }),
    ).toThrow(ForbiddenError);

    expect(() =>
      evaluateAppAccess({
        identityStatus: "ACTIVE",
        appSlug: "marketplace",
        appIsActive: true,
        appAccess: undefined,
      }),
    ).toThrow(ForbiddenError);
  });

  it("enforces requiredRoles and requiredPermissions", () => {
    expect(() =>
      evaluateAppAccess({
        identityStatus: "ACTIVE",
        appSlug: "marketplace",
        appIsActive: true,
        appAccess: {
          status: "ALLOWED",
          roles: ["BUYER"],
          perms: ["order:read"],
        },
        requiredRoles: ["SELLER"],
      }),
    ).toThrow(ForbiddenError);

    const ok = evaluateAppAccess({
      identityStatus: "ACTIVE",
      appSlug: "marketplace",
      appIsActive: true,
      appAccess: {
        status: "ALLOWED",
        roles: ["SELLER"],
        perms: ["order:read", "listing:create"],
        legacyId: "cm2x123",
      },
      requiredRoles: ["SELLER"],
      requiredPermissions: ["listing:create"],
    });

    expect(ok.roles).toEqual(["SELLER"]);
    expect(ok.legacyId).toBe("cm2x123");
  });
});

describe("admin-rbac.policy", () => {
  it("allows SUPERUSER unconditionally and checks EMPLOYEE permissions", () => {
    expect(() =>
      assertAdminAccess({ roles: ["SUPERUSER"], perms: [] }, "USER_MANAGEMENT"),
    ).not.toThrow();

    expect(() =>
      assertAdminAccess(
        { roles: ["EMPLOYEE"], perms: ["USER_MANAGEMENT"] },
        "USER_MANAGEMENT",
      ),
    ).not.toThrow();

    expect(() =>
      assertAdminAccess(
        { roles: ["EMPLOYEE"], perms: ["SUPPORT_MANAGEMENT"] },
        "USER_MANAGEMENT",
      ),
    ).toThrow(ForbiddenError);
  });
});
