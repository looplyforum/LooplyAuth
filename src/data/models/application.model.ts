import mongoose, { Schema, type Model, type Types } from "mongoose";

export type DefaultAccessPolicy = "SELF_SIGNUP" | "INVITE_ONLY";

export interface RoleDefinition {
  key: string;
  permissions: string[];
}

export interface ApplicationDocument {
  _id: Types.ObjectId;
  slug: string;
  name: string;
  isActive: boolean;
  defaultAccessPolicy: DefaultAccessPolicy;
  defaultRoles: string[];
  allowedRedirectOrigins: string[];
  serviceClientId: string;
  serviceSecretHash: string;
  roleDefinitions: RoleDefinition[];
  createdAt: Date;
  updatedAt: Date;
}

const RoleDefinitionSchema = new Schema<RoleDefinition>(
  {
    key: { type: String, required: true },
    permissions: { type: [String], default: [] },
  },
  { _id: false },
);

const ApplicationSchema = new Schema<ApplicationDocument>(
  {
    slug: { type: String, required: true },
    name: { type: String, required: true },
    isActive: { type: Boolean, default: true, required: true },
    defaultAccessPolicy: {
      type: String,
      enum: ["SELF_SIGNUP", "INVITE_ONLY"],
      default: "SELF_SIGNUP",
      required: true,
    },
    defaultRoles: { type: [String], default: [] },
    allowedRedirectOrigins: { type: [String], default: [] },
    serviceClientId: { type: String, required: true },
    serviceSecretHash: { type: String, required: true },
    roleDefinitions: { type: [RoleDefinitionSchema], default: [] },
  },
  {
    collection: "applications",
    timestamps: true,
  },
);

ApplicationSchema.index({ slug: 1 }, { unique: true });
ApplicationSchema.index({ serviceClientId: 1 }, { unique: true });

export const ApplicationModel: Model<ApplicationDocument> =
  (mongoose.models.Application as Model<ApplicationDocument>) ||
  mongoose.model<ApplicationDocument>("Application", ApplicationSchema);
