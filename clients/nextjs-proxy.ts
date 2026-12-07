import { NextResponse, type NextRequest } from "next/server";
import { createRemoteJWKSet, jwtVerify } from "jose";

export interface DownstreamAuthUser {
  id: string;
  cognitoSub?: string;
  email: string;
  name: string;
  roles: string[];
  permissions: string[];
  legacyId?: string;
}

export interface LooplyProxyOptions {
  appSlug: string;
  appSecret: string;
  authServiceInternalUrl: string;
  authPublicUrl: string;
  requiredRoles?: string[];
  requiredPermissions?: string[];
}

function redirectToSignIn(req: NextRequest, opts: LooplyProxyOptions) {
  const signinUrl = new URL(`${opts.authPublicUrl.replace(/\/$/, "")}/signin`);
  signinUrl.searchParams.set("app", opts.appSlug);
  signinUrl.searchParams.set("redirect_uri", req.nextUrl.toString());
  return NextResponse.redirect(signinUrl);
}

/**
 * Standard Next.js proxy middleware for downstream Looply apps
 * (looply-forum, looply-marketplace, apps/admin).
 */
export async function looplyAuthProxy(
  req: NextRequest,
  opts: LooplyProxyOptions,
): Promise<NextResponse> {
  const looplyToken = req.cookies.get("looply_token")?.value;
  const looplySid = req.cookies.get("looply_sid")?.value;

  if (!looplyToken && !looplySid) {
    return redirectToSignIn(req, opts);
  }

  const verifyRes = await fetch(
    `${opts.authServiceInternalUrl.replace(/\/$/, "")}/api/v1/auth/verify`,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-app-slug": opts.appSlug,
        "x-app-secret": opts.appSecret,
        ...(looplyToken ? { authorization: `Bearer ${looplyToken}` } : {}),
        ...(looplySid ? { cookie: `looply_sid=${looplySid}` } : {}),
      },
      body: JSON.stringify({
        ...(opts.requiredRoles ? { requiredRoles: opts.requiredRoles } : {}),
        ...(opts.requiredPermissions
          ? { requiredPermissions: opts.requiredPermissions }
          : {}),
      }),
      cache: "no-store",
    },
  );

  if (verifyRes.status === 401) {
    return redirectToSignIn(req, opts);
  }

  if (verifyRes.status === 403) {
    const deniedUrl = new URL(
      `${opts.authPublicUrl.replace(/\/$/, "")}/access-denied`,
    );
    deniedUrl.searchParams.set("app", opts.appSlug);
    return NextResponse.redirect(deniedUrl);
  }

  if (!verifyRes.ok) {
    return NextResponse.json(
      { success: false, message: "Auth verification unavailable" },
      { status: 503 },
    );
  }

  const data = (await verifyRes.json()) as { user: DownstreamAuthUser };
  const headers = new Headers(req.headers);
  headers.set("x-looply-user-id", data.user.id);
  headers.set("x-looply-user-email", data.user.email);
  headers.set("x-looply-roles", JSON.stringify(data.user.roles));
  headers.set("x-looply-permissions", JSON.stringify(data.user.permissions));
  if (data.user.legacyId) {
    headers.set("x-looply-legacy-id", data.user.legacyId);
  }

  const nextResponse = NextResponse.next({ request: { headers } });
  const setCookie = verifyRes.headers.get("set-cookie");
  if (setCookie) {
    nextResponse.headers.set("set-cookie", setCookie);
  }
  return nextResponse;
}

/**
 * Optional local JWT verifier using cached /.well-known/jwks.json
 * for high-traffic read routes.
 */
export function createLocalJwksVerifier(params: {
  authPublicUrl: string;
  issuer: string;
  audience?: string;
}) {
  const jwks = createRemoteJWKSet(
    new URL(`${params.authPublicUrl.replace(/\/$/, "")}/.well-known/jwks.json`),
  );

  return async (token: string) => {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: params.issuer,
      audience: params.audience ?? "looply-ecosystem",
    });
    return payload;
  };
}
