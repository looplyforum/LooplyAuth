import type { Identity, Prisma } from "@prisma/client";
import type { IdentityStatus, LegacyRefs } from "@/data/types";
import { prisma } from "@/infra/db/postgres-client";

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

function isRecordNotFoundError(err: unknown): boolean {
  return (err as { code?: string })?.code === "P2025";
}

function toRecord(row: Identity): IdentityRecord {
  return {
    id: row.id,
    cognitoSub: row.cognitoSub ?? undefined,
    email: row.email,
    emailNormalized: row.emailNormalized,
    displayName: row.displayName,
    phone: row.phone ?? undefined,
    avatarUrl: row.avatarUrl ?? undefined,
    status: row.status as IdentityStatus,
    tokenVersion: row.tokenVersion,
    legacyRefs: (row.legacyRefs as LegacyRefs | null) ?? undefined,
    passwordMigrationPending: row.passwordMigrationPending,
    legacyPasswordHash: row.legacyPasswordHash ?? undefined,
    lastLoginAt: row.lastLoginAt ?? undefined,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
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
    const row = await prisma.identity.findUnique({ where: { id } });
    return row ? toRecord(row) : null;
  },

  async findByEmail(email: string): Promise<IdentityRecord | null> {
    const emailNormalized = normalizeEmail(email);
    const row = await prisma.identity.findUnique({ where: { emailNormalized } });
    return row ? toRecord(row) : null;
  },

  async findByCognitoSub(cognitoSub: string): Promise<IdentityRecord | null> {
    const row = await prisma.identity.findUnique({ where: { cognitoSub } });
    return row ? toRecord(row) : null;
  },

  async create(input: CreateIdentityInput): Promise<IdentityRecord> {
    const emailNormalized = normalizeEmail(input.email);
    const row = await prisma.identity.create({
      data: {
        cognitoSub: input.cognitoSub,
        email: input.email.trim(),
        emailNormalized,
        displayName: input.displayName,
        phone: input.phone,
        avatarUrl: input.avatarUrl,
        status: input.status,
        tokenVersion: input.tokenVersion ?? 1,
        legacyRefs: input.legacyRefs as Prisma.InputJsonValue | undefined,
        passwordMigrationPending: Boolean(input.passwordMigrationPending),
        legacyPasswordHash: input.legacyPasswordHash,
      },
    });
    return toRecord(row);
  },

  async updateById(id, patch): Promise<IdentityRecord | null> {
    const data: Prisma.IdentityUpdateInput = {};

    if (patch.cognitoSub !== undefined) data.cognitoSub = patch.cognitoSub;
    if (patch.displayName !== undefined) data.displayName = patch.displayName;
    if (patch.phone !== undefined) data.phone = patch.phone;
    if (patch.avatarUrl !== undefined) data.avatarUrl = patch.avatarUrl;
    if (patch.status !== undefined) data.status = patch.status;
    if (patch.legacyRefs !== undefined) {
      data.legacyRefs = patch.legacyRefs as Prisma.InputJsonValue;
    }
    if (patch.passwordMigrationPending !== undefined) {
      data.passwordMigrationPending = patch.passwordMigrationPending;
    }
    if (patch.legacyPasswordHash !== undefined) {
      data.legacyPasswordHash = patch.legacyPasswordHash;
    }
    if (patch.lastLoginAt !== undefined) data.lastLoginAt = patch.lastLoginAt;

    if (Object.keys(data).length === 0) {
      return this.findById(id);
    }

    try {
      const row = await prisma.identity.update({ where: { id }, data });
      return toRecord(row);
    } catch (err) {
      if (isRecordNotFoundError(err)) return null;
      throw err;
    }
  },

  async incrementTokenVersion(id: string): Promise<IdentityRecord | null> {
    try {
      const row = await prisma.identity.update({
        where: { id },
        data: { tokenVersion: { increment: 1 } },
      });
      return toRecord(row);
    } catch (err) {
      if (isRecordNotFoundError(err)) return null;
      throw err;
    }
  },

  async list(
    query: ListIdentitiesQuery,
  ): Promise<{ items: IdentityRecord[]; total: number }> {
    const where: Prisma.IdentityWhereInput = {};

    if (query.status) {
      where.status = query.status;
    }

    if (query.identityIds) {
      where.id = { in: query.identityIds };
    }

    if (query.q && query.q.trim().length > 0) {
      const term = query.q.trim();
      where.OR = [
        { emailNormalized: { contains: term.toLowerCase() } },
        { displayName: { contains: term, mode: "insensitive" } },
      ];
    }

    const skip = Math.max(0, (query.page - 1) * query.limit);
    const [rows, total] = await Promise.all([
      prisma.identity.findMany({
        where,
        orderBy: { createdAt: "desc" },
        skip,
        take: query.limit,
      }),
      prisma.identity.count({ where }),
    ]);

    return {
      items: rows.map(toRecord),
      total,
    };
  },
};
