import mongoose, { Schema, type Model, type Types } from "mongoose";

export type UserAppAccessStatus = "ALLOWED" | "REVOKED" | "PENDING_APPROVAL";

export interface UserAppAccessDocument {
  _id: Types.ObjectId;
  identityId: Types.ObjectId;
  appSlug: string;
  status: UserAppAccessStatus;
  roles: string[];
  customPermissions: string[];
  externalProfileId?: string;
  grantedBy?: string;
  grantedAt: Date;
  revokedAt?: Date;
  expiresAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

const UserAppAccessSchema = new Schema<UserAppAccessDocument>(
  {
    identityId: { type: Schema.Types.ObjectId, ref: "Identity", required: true },
    appSlug: { type: String, required: true },
    status: {
      type: String,
      enum: ["ALLOWED", "REVOKED", "PENDING_APPROVAL"],
      default: "ALLOWED",
      required: true,
    },
    roles: { type: [String], default: [] },
    customPermissions: { type: [String], default: [] },
    externalProfileId: { type: String },
    grantedBy: { type: String },
    grantedAt: { type: Date, default: () => new Date(), required: true },
    revokedAt: { type: Date },
    expiresAt: { type: Date },
  },
  {
    collection: "user_app_access",
    timestamps: true,
  },
);

UserAppAccessSchema.index({ identityId: 1, appSlug: 1 }, { unique: true });
UserAppAccessSchema.index({ appSlug: 1, status: 1 });

export const UserAppAccessModel: Model<UserAppAccessDocument> =
  (mongoose.models.UserAppAccess as Model<UserAppAccessDocument>) ||
  mongoose.model<UserAppAccessDocument>("UserAppAccess", UserAppAccessSchema);
