export class DomainError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly details?: Record<string, unknown>;

  constructor(
    message: string,
    statusCode: number,
    code: string,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = new.target.name;
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export class ValidationError extends DomainError {
  constructor(message: string, code = "VALIDATION_ERROR", details?: Record<string, unknown>) {
    super(message, 400, code, details);
  }
}

export class UnauthorizedError extends DomainError {
  constructor(message = "Authentication required", code = "UNAUTHORIZED", details?: Record<string, unknown>) {
    super(message, 401, code, details);
  }
}

export class ForbiddenError extends DomainError {
  constructor(message = "Access denied", code = "FORBIDDEN", details?: Record<string, unknown>) {
    super(message, 403, code, details);
  }
}

export class NotFoundError extends DomainError {
  constructor(message = "Resource not found", code = "NOT_FOUND", details?: Record<string, unknown>) {
    super(message, 404, code, details);
  }
}

export class ConflictError extends DomainError {
  constructor(message: string, code = "CONFLICT", details?: Record<string, unknown>) {
    super(message, 409, code, details);
  }
}

export class RateLimitedError extends DomainError {
  constructor(message = "Too many requests", retryAfterSeconds?: number) {
    super(message, 429, "RATE_LIMITED", {
      retryAfterSeconds: retryAfterSeconds ?? 60,
    });
  }
}
