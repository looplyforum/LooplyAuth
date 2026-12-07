import { Types } from "mongoose";
import { connectToDatabase } from "@/infra/db/mongo-client";
import {
  SessionModel,
  type SessionDocument,
} from "@/data/models/session.model";

export interface SessionRecord {
  id: string;
  sid: string;
  identityId: string;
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

export interface CreateSessionInput {
  sid: string;
  identityId: string;
  cognitoAccessToken: string;
  cognitoIdToken: string;
  cognitoRefreshTokenEnc: string;
  cognitoExpiresAt: Date;
  userAgent?: string;
  ip?: string;
  expiresAt: Date;
}

function toRecord(doc: SessionDocument): SessionRecord {
  return {
    id: doc._id.toString(),
    sid: doc.sid,
    identityId: doc.identityId.toString(),
    cognitoAccessToken: doc.cognitoAccessToken,
    cognitoIdToken: doc.cognitoIdToken,
    cognitoRefreshTokenEnc: doc.cognitoRefreshTokenEnc,
    cognitoExpiresAt: doc.cognitoExpiresAt,
    userAgent: doc.userAgent,
    ip: doc.ip,
    revokedAt: doc.revokedAt,
    expiresAt: doc.expiresAt,
    createdAt: doc.createdAt,
  };
}

export interface SessionRepository {
  create(input: CreateSessionInput): Promise<SessionRecord>;
  findActiveBySid(sid: string): Promise<SessionRecord | null>;
  findActiveByIdentityId(identityId: string): Promise<SessionRecord[]>;
  updateTokens(
    sid: string,
    patch: {
      cognitoAccessToken: string;
      cognitoIdToken: string;
      cognitoRefreshTokenEnc?: string;
      cognitoExpiresAt: Date;
    },
  ): Promise<SessionRecord | null>;
  revokeBySid(sid: string): Promise<void>;
  revokeAllByIdentityId(identityId: string): Promise<string[]>;
}

export const sessionRepository: SessionRepository = {
  async create(input: CreateSessionInput): Promise<SessionRecord> {
    await connectToDatabase();
    const doc = await SessionModel.create({
      ...input,
      identityId: new Types.ObjectId(input.identityId),
    });
    return toRecord(doc.toObject());
  },

  async findActiveBySid(sid: string): Promise<SessionRecord | null> {
    await connectToDatabase();
    const now = new Date();
    const doc = await SessionModel.findOne({
      sid,
      revokedAt: { $exists: false },
      expiresAt: { $gt: now },
    })
      .lean<SessionDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async findActiveByIdentityId(identityId: string): Promise<SessionRecord[]> {
    if (!Types.ObjectId.isValid(identityId)) return [];
    await connectToDatabase();
    const now = new Date();
    const docs = await SessionModel.find({
      identityId: new Types.ObjectId(identityId),
      revokedAt: { $exists: false },
      expiresAt: { $gt: now },
    })
      .sort({ createdAt: -1 })
      .lean<SessionDocument[]>()
      .exec();
    return docs.map(toRecord);
  },

  async updateTokens(sid, patch): Promise<SessionRecord | null> {
    await connectToDatabase();
    const doc = await SessionModel.findOneAndUpdate(
      { sid, revokedAt: { $exists: false } },
      { $set: patch },
      { new: true },
    )
      .lean<SessionDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async revokeBySid(sid: string): Promise<void> {
    await connectToDatabase();
    await SessionModel.updateOne(
      { sid, revokedAt: { $exists: false } },
      { $set: { revokedAt: new Date() } },
    ).exec();
  },

  async revokeAllByIdentityId(identityId: string): Promise<string[]> {
    if (!Types.ObjectId.isValid(identityId)) return [];
    await connectToDatabase();
    const active = await SessionModel.find(
      {
        identityId: new Types.ObjectId(identityId),
        revokedAt: { $exists: false },
      },
      { sid: 1 },
    )
      .lean<Array<{ sid: string }>>()
      .exec();

    const sids = active.map((s) => s.sid);
    if (sids.length > 0) {
      await SessionModel.updateMany(
        {
          identityId: new Types.ObjectId(identityId),
          revokedAt: { $exists: false },
        },
        { $set: { revokedAt: new Date() } },
      ).exec();
    }
    return sids;
  },
};
