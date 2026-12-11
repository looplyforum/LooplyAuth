export type IdentityStatus =
  | "ACTIVE"
  | "BLOCKED"
  | "SUSPENDED"
  | "PENDING_VERIFICATION";

export interface LegacyRefs {
  forumUserId?: string;
  forumMentorId?: string;
  adminId?: string;
  employeeId?: string;
}

export type DefaultAccessPolicy = "SELF_SIGNUP" | "INVITE_ONLY";

export interface RoleDefinition {
  key: string;
  permissions: string[];
}

export type UserAppAccessStatus = "ALLOWED" | "REVOKED" | "PENDING_APPROVAL";

export type AuthAuditAction =
  | "LOGIN_SUCCESS"
  | "LOGIN_FAILED"
  | "REGISTER"
  | "APP_ACCESS_GRANTED"
  | "APP_ACCESS_REVOKED"
  | "ROLES_UPDATED"
  | "USER_BLOCKED"
  | "USER_UNBLOCKED"
  | "SESSIONS_REVOKED";
