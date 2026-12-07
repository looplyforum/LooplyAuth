import { Types } from "mongoose";
import { connectToDatabase } from "@/infra/db/mongo-client";
import {
  IdentityModel,
  type IdentityDocument,
  type IdentityStatus,
  type LegacyRefs,
} from "@/data/models/identity.model";

export interface IdentityRecord {
  id: string;
  cognitoSub?: string;
  email: string;
  emailNormalized: string;
  displayName: string;
  phone?: string;
  avatarUrl?: string;
  status: IdentityStatus;
  tokenVersion: number;
  legacyRefs?: LegacyRefs;
  passwordMigrationPending: boolean;
  legacyPasswordHash?: string;
  lastLoginAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

export interface CreateIdentityInput {
  cognitoSub?: string;
  email: string;
  displayName: string;
  phone?: string;
  avatarUrl?: string;
  status: IdentityStatus;
  tokenVersion?: number;
  legacyRefs?: LegacyRefs;
  passwordMigrationPending?: boolean;
  legacyPasswordHash?: string;
}

export interface ListIdentitiesQuery {
  q?: string;
  status?: IdentityStatus;
  identityIds?: string[];
  page: number;
  limit: number;
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function toRecord(doc: IdentityDocument): IdentityRecord {
  return {
    id: doc._id.toString(),
    cognitoSub: doc.cognitoSub,
    email: doc.email,
    emailNormalized: doc.emailNormalized,
    displayName: doc.displayName,
    phone: doc.phone,
    avatarUrl: doc.avatarUrl,
    status: doc.status,
    tokenVersion: doc.tokenVersion,
    legacyRefs: doc.legacyRefs,
    passwordMigrationPending: Boolean(doc.passwordMigrationPending),
    legacyPasswordHash: doc.legacyPasswordHash,
    lastLoginAt: doc.lastLoginAt,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

export interface IdentityRepository {
  findById(id: string): Promise<IdentityRecord | null>;
  findByEmail(email: string): Promise<IdentityRecord | null>;
  findByCognitoSub(cognitoSub: string): Promise<IdentityRecord | null>;
  create(input: CreateIdentityInput): Promise<IdentityRecord>;
  updateById(
    id: string,
    patch: Partial<{
      cognitoSub: string;
      displayName: string;
      phone: string;
      avatarUrl: string;
      status: IdentityStatus;
      legacyRefs: LegacyRefs;
      passwordMigrationPending: boolean;
      legacyPasswordHash: string | null;
      lastLoginAt: Date;
    }>,
  ): Promise<IdentityRecord | null>;
  incrementTokenVersion(id: string): Promise<IdentityRecord | null>;
  list(query: ListIdentitiesQuery): Promise<{ items: IdentityRecord[]; total: number }>;
}

export const identityRepository: IdentityRepository = {
  async findById(id: string): Promise<IdentityRecord | null> {
    if (!Types.ObjectId.isValid(id)) return null;
    await connectToDatabase();
    const doc = await IdentityModel.findById(id).lean<IdentityDocument>().exec();
    return doc ? toRecord(doc) : null;
  },

  async findByEmail(email: string): Promise<IdentityRecord | null> {
    await connectToDatabase();
    const emailNormalized = normalizeEmail(email);
    const doc = await IdentityModel.findOne({ emailNormalized })
      .lean<IdentityDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async findByCognitoSub(cognitoSub: string): Promise<IdentityRecord | null> {
    await connectToDatabase();
    const doc = await IdentityModel.findOne({ cognitoSub })
      .lean<IdentityDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async create(input: CreateIdentityInput): Promise<IdentityRecord> {
    await connectToDatabase();
    const emailNormalized = normalizeEmail(input.email);
    const created = await IdentityModel.create({
      ...input,
      email: input.email.trim(),
      emailNormalized,
      tokenVersion: input.tokenVersion ?? 1,
      passwordMigrationPending: Boolean(input.passwordMigrationPending),
    });
    return toRecord(created.toObject());
  },

  async updateById(id, patch): Promise<IdentityRecord | null> {
    if (!Types.ObjectId.isValid(id)) return null;
    await connectToDatabase();

    const setFields: Record<string, unknown> = {};
    const unsetFields: Record<string, 1> = {};

    for (const [key, value] of Object.entries(patch)) {
      if (value === null) {
        unsetFields[key] = 1;
      } else if (value !== undefined) {
        setFields[key] = value;
      }
    }

    const updateDoc: Record<string, unknown> = {};
    if (Object.keys(setFields).length > 0) updateDoc.$set = setFields;
    if (Object.keys(unsetFields).length > 0) updateDoc.$unset = unsetFields;
    if (Object.keys(updateDoc).length === 0) {
      return this.findById(id);
    }

    const doc = await IdentityModel.findByIdAndUpdate(id, updateDoc, {
      new: true,
    })
      .lean<IdentityDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async incrementTokenVersion(id: string): Promise<IdentityRecord | null> {
    if (!Types.ObjectId.isValid(id)) return null;
    await connectToDatabase();
    const doc = await IdentityModel.findByIdAndUpdate(
      id,
      { $inc: { tokenVersion: 1 } },
      { new: true },
    )
      .lean<IdentityDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async list(
    query: ListIdentitiesQuery,
  ): Promise<{ items: IdentityRecord[]; total: number }> {
    await connectToDatabase();
    const filter: Record<string, unknown> = {};

    if (query.status) {
      filter.status = query.status;
    }

    if (query.identityIds) {
      const validIds = query.identityIds
        .filter((id) => Types.ObjectId.isValid(id))
        .map((id) => new Types.ObjectId(id));
      filter._id = { $in: validIds };
    }

    if (query.q && query.q.trim().length > 0) {
      const escaped = escapeRegex(query.q.trim());
      filter.$or = [
        { emailNormalized: { $regex: escaped.toLowerCase() } },
        { displayName: { $regex: escaped, $options: "i" } },
      ];
    }

    const skip = Math.max(0, (query.page - 1) * query.limit);
    const [docs, total] = await Promise.all([
      IdentityModel.find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(query.limit)
        .lean<IdentityDocument[]>()
        .exec(),
      IdentityModel.countDocuments(filter).exec(),
    ]);

    return {
      items: docs.map(toRecord),
      total,
    };
  },
};
