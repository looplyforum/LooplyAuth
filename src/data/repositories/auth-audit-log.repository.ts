import type { AuthAuditLog, Prisma } from "@prisma/client";
import type { AuthAuditAction } from "@/data/types";
import { prisma } from "@/infra/db/postgres-client";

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

function toRecord(row: AuthAuditLog): AuthAuditLogRecord {
  return {
    id: row.id,
    actorIdentityId: row.actorIdentityId ?? undefined,
    targetIdentityId: row.targetIdentityId ?? undefined,
    appSlug: row.appSlug ?? undefined,
    action: row.action as AuthAuditAction,
    ip: row.ip ?? undefined,
    metadata: (row.metadata as Record<string, unknown> | null) ?? undefined,
    createdAt: row.createdAt,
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
    const row = await prisma.authAuditLog.create({
      data: {
        actorIdentityId: input.actorIdentityId,
        targetIdentityId: input.targetIdentityId,
        appSlug: input.appSlug,
        action: input.action,
        ip: input.ip,
        metadata: input.metadata as Prisma.InputJsonValue | undefined,
      },
    });
    return toRecord(row);
  },

  async list(
    query: ListAuditLogsQuery,
  ): Promise<{ items: AuthAuditLogRecord[]; total: number }> {
    const where: Prisma.AuthAuditLogWhereInput = {};
    if (query.targetIdentityId) where.targetIdentityId = query.targetIdentityId;
    if (query.actorIdentityId) where.actorIdentityId = query.actorIdentityId;
    if (query.appSlug) where.appSlug = query.appSlug.trim().toLowerCase();
    if (query.action) where.action = query.action;

    const skip = Math.max(0, (query.page - 1) * query.limit);
    const [rows, total] = await Promise.all([
      prisma.authAuditLog.findMany({
        where,
        orderBy: { createdAt: "desc" },
        skip,
        take: query.limit,
      }),
      prisma.authAuditLog.count({ where }),
    ]);

    return {
      items: rows.map(toRecord),
      total,
    };
  },
};
