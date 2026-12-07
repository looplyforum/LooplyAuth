import { NextRequest, NextResponse } from "next/server";
import type { ZodType } from "zod";
import { DomainError, ValidationError } from "@/core/errors/domain-errors";

export function getClientIp(req: NextRequest): string | undefined {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    return forwarded.split(",")[0]?.trim() || undefined;
  }
  return req.headers.get("x-real-ip") || undefined;
}

export function getUserAgent(req: NextRequest): string | undefined {
  return req.headers.get("user-agent") || undefined;
}

export async function parseJsonBody<T>(
  req: NextRequest,
  schema: ZodType<T>,
): Promise<T> {
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON", "INVALID_JSON");
  }

  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    throw new ValidationError("Invalid request payload", "VALIDATION_ERROR", {
      fieldErrors: parsed.error.flatten().fieldErrors,
    });
  }
  return parsed.data;
}

export function toErrorResponse(err: unknown): NextResponse {
  if (err instanceof DomainError) {
    return NextResponse.json(
      {
        success: false,
        code: err.code,
        message: err.message,
        ...(err.details ? err.details : {}),
      },
      { status: err.statusCode },
    );
  }

  console.error("[LooplyAuth API Error]", err);
  return NextResponse.json(
    {
      success: false,
      code: "INTERNAL_SERVER_ERROR",
      message: "An unexpected error occurred",
    },
    { status: 500 },
  );
}

export function handleApi<TContext = unknown>(
  handler: (req: NextRequest, context: TContext) => Promise<NextResponse>,
) {
  return async (req: NextRequest, context: TContext): Promise<NextResponse> => {
    try {
      return await handler(req, context);
    } catch (err) {
      return toErrorResponse(err);
    }
  };
}
