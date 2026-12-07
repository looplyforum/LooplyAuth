import { ValidationError } from "@/core/errors/domain-errors";
import type { ApplicationRecord } from "@/data/repositories/application.repository";

function normalizeOrigin(origin: string): string {
  return new URL(origin).origin.toLowerCase();
}

export function validateRedirectUri(
  redirectUri: string | undefined,
  app: Pick<ApplicationRecord, "slug" | "allowedRedirectOrigins">,
): string {
  if (!redirectUri || redirectUri.trim().length === 0) {
    return defaultRedirectForApp(app);
  }

  let parsed: URL;
  try {
    parsed = new URL(redirectUri);
  } catch {
    throw new ValidationError("Invalid redirect_uri URL", "INVALID_REDIRECT_URI");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new ValidationError(
      "redirect_uri must use http or https protocol",
      "INVALID_REDIRECT_URI",
    );
  }

  if (parsed.username || parsed.password) {
    throw new ValidationError(
      "redirect_uri must not contain embedded credentials",
      "INVALID_REDIRECT_URI",
    );
  }

  const allowed = app.allowedRedirectOrigins
    .map((o) => {
      try {
        return normalizeOrigin(o);
      } catch {
        return "";
      }
    })
    .filter(Boolean);

  if (!allowed.includes(parsed.origin.toLowerCase())) {
    throw new ValidationError(
      `redirect_uri origin '${parsed.origin}' is not allowed for app '${app.slug}'`,
      "DISALLOWED_REDIRECT_ORIGIN",
    );
  }

  return parsed.toString();
}

export function defaultRedirectForApp(
  app: Pick<ApplicationRecord, "slug" | "allowedRedirectOrigins">,
): string {
  const firstOrigin = app.allowedRedirectOrigins[0];
  if (!firstOrigin) {
    throw new ValidationError(
      `No allowedRedirectOrigins configured for app '${app.slug}'`,
      "MISSING_REDIRECT_ORIGIN",
    );
  }
  return new URL("/", firstOrigin).toString();
}
