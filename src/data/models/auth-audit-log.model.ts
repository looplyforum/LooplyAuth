import mongoose, { Schema, type Model, type Types } from "mongoose";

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

export interface AuthAuditLogDocument {
  _id: Types.ObjectId;
  actorIdentityId?: Types.ObjectId;
  targetIdentityId?: Types.ObjectId;
  appSlug?: string;
  action: AuthAuditAction;
  ip?: string;
  metadata?: Record<string, unknown>;
  createdAt: Date;
}

const AuthAuditLogSchema = new Schema<AuthAuditLogDocument>(
  {
    actorIdentityId: { type: Schema.Types.ObjectId, ref: "Identity" },
    targetIdentityId: { type: Schema.Types.ObjectId, ref: "Identity" },
    appSlug: { type: String },
    action: {
      type: String,
      enum: [
        "LOGIN_SUCCESS",
        "LOGIN_FAILED",
        "REGISTER",
        "APP_ACCESS_GRANTED",
        "APP_ACCESS_REVOKED",
        "ROLES_UPDATED",
        "USER_BLOCKED",
        "USER_UNBLOCKED",
        "SESSIONS_REVOKED",
      ],
      required: true,
    },
    ip: { type: String },
    metadata: { type: Schema.Types.Mixed },
    createdAt: { type: Date, default: () => new Date(), required: true },
  },
  {
    collection: "auth_audit_logs",
    timestamps: false,
  },
);

AuthAuditLogSchema.index({ targetIdentityId: 1, createdAt: -1 });
AuthAuditLogSchema.index({ actorIdentityId: 1, createdAt: -1 });
AuthAuditLogSchema.index({ createdAt: -1 });

export const AuthAuditLogModel: Model<AuthAuditLogDocument> =
  (mongoose.models.AuthAuditLog as Model<AuthAuditLogDocument>) ||
  mongoose.model<AuthAuditLogDocument>("AuthAuditLog", AuthAuditLogSchema);
