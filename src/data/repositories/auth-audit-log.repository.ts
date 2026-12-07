import { Types } from "mongoose";
import { connectToDatabase } from "@/infra/db/mongo-client";
import {
  AuthAuditLogModel,
  type AuthAuditAction,
  type AuthAuditLogDocument,
} from "@/data/models/auth-audit-log.model";

export interface AuthAuditLogRecord {
  id: string;
  actorIdentityId?: string;
  targetIdentityId?: string;
  appSlug?: string;
  action: AuthAuditAction;
  ip?: string;
  metadata?: Record<string, unknown>;
  createdAt: Date;
}

export interface CreateAuditLogInput {
  actorIdentityId?: string;
  targetIdentityId?: string;
  appSlug?: string;
  action: AuthAuditAction;
  ip?: string;
  metadata?: Record<string, unknown>;
}

export interface ListAuditLogsQuery {
  targetIdentityId?: string;
  actorIdentityId?: string;
  appSlug?: string;
  action?: AuthAuditAction;
  page: number;
  limit: number;
}

function toRecord(doc: AuthAuditLogDocument): AuthAuditLogRecord {
  return {
    id: doc._id.toString(),
    actorIdentityId: doc.actorIdentityId?.toString(),
    targetIdentityId: doc.targetIdentityId?.toString(),
    appSlug: doc.appSlug,
    action: doc.action,
    ip: doc.ip,
    metadata: doc.metadata,
    createdAt: doc.createdAt,
  };
}

export interface AuthAuditLogRepository {
  create(input: CreateAuditLogInput): Promise<AuthAuditLogRecord>;
  list(
    query: ListAuditLogsQuery,
  ): Promise<{ items: AuthAuditLogRecord[]; total: number }>;
}

export const authAuditLogRepository: AuthAuditLogRepository = {
  async create(input: CreateAuditLogInput): Promise<AuthAuditLogRecord> {
    await connectToDatabase();
    const doc = await AuthAuditLogModel.create({
      ...(input.actorIdentityId && Types.ObjectId.isValid(input.actorIdentityId)
        ? { actorIdentityId: new Types.ObjectId(input.actorIdentityId) }
        : {}),
      ...(input.targetIdentityId &&
      Types.ObjectId.isValid(input.targetIdentityId)
        ? { targetIdentityId: new Types.ObjectId(input.targetIdentityId) }
        : {}),
      appSlug: input.appSlug,
      action: input.action,
      ip: input.ip,
      metadata: input.metadata,
      createdAt: new Date(),
    });
    return toRecord(doc.toObject());
  },

  async list(
    query: ListAuditLogsQuery,
  ): Promise<{ items: AuthAuditLogRecord[]; total: number }> {
    await connectToDatabase();
    const filter: Record<string, unknown> = {};

    if (
      query.targetIdentityId &&
      Types.ObjectId.isValid(query.targetIdentityId)
    ) {
      filter.targetIdentityId = new Types.ObjectId(query.targetIdentityId);
    }
    if (query.actorIdentityId && Types.ObjectId.isValid(query.actorIdentityId)) {
      filter.actorIdentityId = new Types.ObjectId(query.actorIdentityId);
    }
    if (query.appSlug) {
      filter.appSlug = query.appSlug.trim().toLowerCase();
    }
    if (query.action) {
      filter.action = query.action;
    }

    const skip = Math.max(0, (query.page - 1) * query.limit);
    const [docs, total] = await Promise.all([
      AuthAuditLogModel.find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(query.limit)
        .lean<AuthAuditLogDocument[]>()
        .exec(),
      AuthAuditLogModel.countDocuments(filter).exec(),
    ]);

    return {
      items: docs.map(toRecord),
      total,
    };
  },
};
