import mongoose, { Schema, type Model, type Types } from "mongoose";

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

export interface IdentityDocument {
  _id: Types.ObjectId;
  cognitoSub?: string;
  email: string;
  emailNormalized: string;
  displayName: string;
  phone?: string;
  avatarUrl?: string;
  status: IdentityStatus;
  tokenVersion: number;
  legacyRefs?: LegacyRefs;
  passwordMigrationPending?: boolean;
  legacyPasswordHash?: string;
  lastLoginAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

const LegacyRefsSchema = new Schema<LegacyRefs>(
  {
    forumUserId: { type: String },
    forumMentorId: { type: String },
    adminId: { type: String },
    employeeId: { type: String },
  },
  { _id: false },
);

const IdentitySchema = new Schema<IdentityDocument>(
  {
    cognitoSub: { type: String },
    email: { type: String, required: true },
    emailNormalized: { type: String, required: true },
    displayName: { type: String, required: true },
    phone: { type: String },
    avatarUrl: { type: String },
    status: {
      type: String,
      enum: ["ACTIVE", "BLOCKED", "SUSPENDED", "PENDING_VERIFICATION"],
      default: "PENDING_VERIFICATION",
      required: true,
    },
    tokenVersion: { type: Number, default: 1, required: true },
    legacyRefs: { type: LegacyRefsSchema, default: undefined },
    passwordMigrationPending: { type: Boolean, default: false },
    legacyPasswordHash: { type: String },
    lastLoginAt: { type: Date },
  },
  {
    collection: "identities",
    timestamps: true,
  },
);

IdentitySchema.index({ emailNormalized: 1 }, { unique: true });
IdentitySchema.index({ cognitoSub: 1 }, { unique: true, sparse: true });
IdentitySchema.index({ status: 1 });
IdentitySchema.index({ "legacyRefs.forumUserId": 1 }, { sparse: true });

export const IdentityModel: Model<IdentityDocument> =
  (mongoose.models.Identity as Model<IdentityDocument>) ||
  mongoose.model<IdentityDocument>("Identity", IdentitySchema);
