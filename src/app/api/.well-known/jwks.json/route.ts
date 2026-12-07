import { NextResponse } from "next/server";
import { getPublicJwks } from "@/infra/jwt/looply-jwt.service";
import { toErrorResponse } from "@/lib/http/api-handler";

export async function GET() {
  try {
    const jwks = await getPublicJwks();
    return NextResponse.json(jwks, {
      headers: {
        "Cache-Control": "public, max-age=300, stale-while-revalidate=600",
      },
    });
  } catch (err) {
    return toErrorResponse(err);
  }
}
