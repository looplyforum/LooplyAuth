import mongoose, { Schema, type Model, type Types } from "mongoose";

export interface SessionDocument {
  _id: Types.ObjectId;
  sid: string;
  identityId: Types.ObjectId;
  cognitoAccessToken: string;
  cognitoIdToken: string;
  cognitoRefreshTokenEnc: string;
  cognitoExpiresAt: Date;
  userAgent?: string;
  ip?: string;
  revokedAt?: Date;
  expiresAt: Date;
  createdAt: Date;
}

const SessionSchema = new Schema<SessionDocument>(
  {
    sid: { type: String, required: true },
    identityId: { type: Schema.Types.ObjectId, ref: "Identity", required: true },
    cognitoAccessToken: { type: String, required: true },
    cognitoIdToken: { type: String, required: true },
    cognitoRefreshTokenEnc: { type: String, required: true },
    cognitoExpiresAt: { type: Date, required: true },
    userAgent: { type: String },
    ip: { type: String },
    revokedAt: { type: Date },
    expiresAt: { type: Date, required: true },
    createdAt: { type: Date, default: () => new Date(), required: true },
  },
  {
    collection: "sessions",
    timestamps: false,
  },
);

SessionSchema.index({ sid: 1 }, { unique: true });
SessionSchema.index({ identityId: 1, revokedAt: 1 });
SessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const SessionModel: Model<SessionDocument> =
  (mongoose.models.Session as Model<SessionDocument>) ||
  mongoose.model<SessionDocument>("Session", SessionSchema);
