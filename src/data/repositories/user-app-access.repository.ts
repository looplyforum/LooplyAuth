import { Types } from "mongoose";
import { connectToDatabase } from "@/infra/db/mongo-client";
import {
  UserAppAccessModel,
  type UserAppAccessDocument,
  type UserAppAccessStatus,
} from "@/data/models/user-app-access.model";

export interface UserAppAccessRecord {
  id: string;
  identityId: string;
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

export interface UpsertUserAppAccessInput {
  identityId: string;
  appSlug: string;
  status: UserAppAccessStatus;
  roles: string[];
  customPermissions?: string[];
  externalProfileId?: string;
  grantedBy?: string;
  expiresAt?: Date;
}

function toRecord(doc: UserAppAccessDocument): UserAppAccessRecord {
  return {
    id: doc._id.toString(),
    identityId: doc.identityId.toString(),
    appSlug: doc.appSlug,
    status: doc.status,
    roles: doc.roles ?? [],
    customPermissions: doc.customPermissions ?? [],
    externalProfileId: doc.externalProfileId,
    grantedBy: doc.grantedBy,
    grantedAt: doc.grantedAt,
    revokedAt: doc.revokedAt,
    expiresAt: doc.expiresAt,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

export interface UserAppAccessRepository {
  findByIdentityId(identityId: string): Promise<UserAppAccessRecord[]>;
  findByIdentityAndApp(
    identityId: string,
    appSlug: string,
  ): Promise<UserAppAccessRecord | null>;
  findIdentityIdsByApp(
    appSlug: string,
    status?: UserAppAccessStatus,
  ): Promise<string[]>;
  upsert(input: UpsertUserAppAccessInput): Promise<UserAppAccessRecord>;
}

export const userAppAccessRepository: UserAppAccessRepository = {
  async findByIdentityId(identityId: string): Promise<UserAppAccessRecord[]> {
    if (!Types.ObjectId.isValid(identityId)) return [];
    await connectToDatabase();
    const docs = await UserAppAccessModel.find({
      identityId: new Types.ObjectId(identityId),
    })
      .lean<UserAppAccessDocument[]>()
      .exec();
    return docs.map(toRecord);
  },

  async findByIdentityAndApp(
    identityId: string,
    appSlug: string,
  ): Promise<UserAppAccessRecord | null> {
    if (!Types.ObjectId.isValid(identityId)) return null;
    await connectToDatabase();
    const doc = await UserAppAccessModel.findOne({
      identityId: new Types.ObjectId(identityId),
      appSlug: appSlug.trim().toLowerCase(),
    })
      .lean<UserAppAccessDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async findIdentityIdsByApp(
    appSlug: string,
    status?: UserAppAccessStatus,
  ): Promise<string[]> {
    await connectToDatabase();
    const filter: Record<string, unknown> = {
      appSlug: appSlug.trim().toLowerCase(),
    };
    if (status) filter.status = status;

    const docs = await UserAppAccessModel.find(filter, { identityId: 1 })
      .lean<Array<{ identityId: Types.ObjectId }>>()
      .exec();
    return docs.map((d) => d.identityId.toString());
  },

  async upsert(input: UpsertUserAppAccessInput): Promise<UserAppAccessRecord> {
    await connectToDatabase();
    const now = new Date();
    const normalizedSlug = input.appSlug.trim().toLowerCase();
    const setFields: Record<string, unknown> = {
      status: input.status,
      roles: input.roles,
      customPermissions: input.customPermissions ?? [],
      ...(input.externalProfileId !== undefined
        ? { externalProfileId: input.externalProfileId }
        : {}),
      ...(input.grantedBy !== undefined ? { grantedBy: input.grantedBy } : {}),
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      ...(input.status === "REVOKED"
        ? { revokedAt: now }
        : { grantedAt: now }),
    };

    const unsetFields: Record<string, 1> = {};
    if (input.status !== "REVOKED") {
      unsetFields.revokedAt = 1;
    }

    const doc = await UserAppAccessModel.findOneAndUpdate(
      {
        identityId: new Types.ObjectId(input.identityId),
        appSlug: normalizedSlug,
      },
      {
        $set: setFields,
        ...(Object.keys(unsetFields).length > 0 ? { $unset: unsetFields } : {}),
        $setOnInsert: {
          identityId: new Types.ObjectId(input.identityId),
          appSlug: normalizedSlug,
        },
      },
      { upsert: true, new: true },
    )
      .lean<UserAppAccessDocument>()
      .exec();

    if (!doc) {
      throw new Error("Failed to upsert UserAppAccess");
    }
    return toRecord(doc);
  },
};
