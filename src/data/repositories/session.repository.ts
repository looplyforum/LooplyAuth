import type { Session } from "@prisma/client";
import { prisma } from "@/infra/db/postgres-client";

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

function toRecord(row: Session): SessionRecord {
  return {
    id: row.id,
    sid: row.sid,
    identityId: row.identityId,
    cognitoAccessToken: row.cognitoAccessToken,
    cognitoIdToken: row.cognitoIdToken,
    cognitoRefreshTokenEnc: row.cognitoRefreshTokenEnc,
    cognitoExpiresAt: row.cognitoExpiresAt,
    userAgent: row.userAgent ?? undefined,
    ip: row.ip ?? undefined,
    revokedAt: row.revokedAt ?? undefined,
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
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
    const row = await prisma.session.create({
      data: {
        sid: input.sid,
        identityId: input.identityId,
        cognitoAccessToken: input.cognitoAccessToken,
        cognitoIdToken: input.cognitoIdToken,
        cognitoRefreshTokenEnc: input.cognitoRefreshTokenEnc,
        cognitoExpiresAt: input.cognitoExpiresAt,
        userAgent: input.userAgent,
        ip: input.ip,
        expiresAt: input.expiresAt,
      },
    });
    return toRecord(row);
  },

  async findActiveBySid(sid: string): Promise<SessionRecord | null> {
    const row = await prisma.session.findFirst({
      where: {
        sid,
        revokedAt: null,
        expiresAt: { gt: new Date() },
      },
    });
    return row ? toRecord(row) : null;
  },

  async findActiveByIdentityId(identityId: string): Promise<SessionRecord[]> {
    const rows = await prisma.session.findMany({
      where: {
        identityId,
        revokedAt: null,
        expiresAt: { gt: new Date() },
      },
      orderBy: { createdAt: "desc" },
    });
    return rows.map(toRecord);
  },

  async updateTokens(sid, patch): Promise<SessionRecord | null> {
    const existing = await prisma.session.findFirst({
      where: { sid, revokedAt: null },
    });
    if (!existing) return null;

    const updated = await prisma.session.update({
      where: { id: existing.id },
      data: {
        cognitoAccessToken: patch.cognitoAccessToken,
        cognitoIdToken: patch.cognitoIdToken,
        ...(patch.cognitoRefreshTokenEnc !== undefined
          ? { cognitoRefreshTokenEnc: patch.cognitoRefreshTokenEnc }
          : {}),
        cognitoExpiresAt: patch.cognitoExpiresAt,
      },
    });
    return toRecord(updated);
  },

  async revokeBySid(sid: string): Promise<void> {
    await prisma.session.updateMany({
      where: { sid, revokedAt: null },
      data: { revokedAt: new Date() },
    });
  },

  async revokeAllByIdentityId(identityId: string): Promise<string[]> {
    return prisma.$transaction(async (tx) => {
      const active = await tx.session.findMany({
        where: { identityId, revokedAt: null },
        select: { sid: true },
      });
      const sids = active.map((s) => s.sid);
      if (sids.length > 0) {
        await tx.session.updateMany({
          where: { identityId, revokedAt: null },
          data: { revokedAt: new Date() },
        });
      }
      return sids;
    });
  },
};
