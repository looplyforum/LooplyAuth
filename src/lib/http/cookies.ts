import type { NextRequest, NextResponse } from "next/server";
import { getEnvConfig } from "@/infra/config/env";

export const LOOPLY_SID_COOKIE = "looply_sid";
export const LOOPLY_TOKEN_COOKIE = "looply_token";

export function setAuthCookies(
  res: NextResponse,
  tokens: { sid?: string; looplyToken?: string },
): void {
  const config = getEnvConfig();
  const baseOptions = {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: "lax" as const,
    path: "/",
    ...(config.cookieDomain ? { domain: config.cookieDomain } : {}),
  };

  if (tokens.sid) {
    res.cookies.set(LOOPLY_SID_COOKIE, tokens.sid, {
      ...baseOptions,
      maxAge: config.sessionTtlSeconds,
    });
  }

  if (tokens.looplyToken) {
    res.cookies.set(LOOPLY_TOKEN_COOKIE, tokens.looplyToken, {
      ...baseOptions,
      maxAge: config.jwtTtlSeconds,
    });
  }
}

export function clearAuthCookies(res: NextResponse): void {
  const config = getEnvConfig();
  const clearOptions = {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: "lax" as const,
    path: "/",
    maxAge: 0,
    ...(config.cookieDomain ? { domain: config.cookieDomain } : {}),
  };

  res.cookies.set(LOOPLY_SID_COOKIE, "", clearOptions);
  res.cookies.set(LOOPLY_TOKEN_COOKIE, "", clearOptions);
}

export function extractBearerOrCookieToken(req: NextRequest): {
  looplyToken?: string;
  looplySid?: string;
} {
  const authHeader = req.headers.get("authorization");
  let looplyToken: string | undefined;

  if (authHeader && authHeader.startsWith("Bearer ")) {
    const candidate = authHeader.slice(7).trim();
    if (candidate && candidate !== "null" && candidate !== "undefined") {
      looplyToken = candidate;
    }
  }

  if (!looplyToken) {
    const cookieToken = req.cookies.get(LOOPLY_TOKEN_COOKIE)?.value;
    if (cookieToken && cookieToken !== "null" && cookieToken !== "undefined") {
      looplyToken = cookieToken;
    }
  }

  const sid = req.cookies.get(LOOPLY_SID_COOKIE)?.value;
  return {
    looplyToken,
    looplySid: sid && sid !== "null" && sid !== "undefined" ? sid : undefined,
  };
}
