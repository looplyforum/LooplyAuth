import type { UserAppAccess } from "@prisma/client";
import type { UserAppAccessStatus } from "@/data/types";
import { prisma } from "@/infra/db/postgres-client";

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

function toRecord(row: UserAppAccess): UserAppAccessRecord {
  return {
    id: row.id,
    identityId: row.identityId,
    appSlug: row.appSlug,
    status: row.status as UserAppAccessStatus,
    roles: row.roles ?? [],
    customPermissions: row.customPermissions ?? [],
    externalProfileId: row.externalProfileId ?? undefined,
    grantedBy: row.grantedBy ?? undefined,
    grantedAt: row.grantedAt,
    revokedAt: row.revokedAt ?? undefined,
    expiresAt: row.expiresAt ?? undefined,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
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
    const rows = await prisma.userAppAccess.findMany({
      where: { identityId },
    });
    return rows.map(toRecord);
  },

  async findByIdentityAndApp(
    identityId: string,
    appSlug: string,
  ): Promise<UserAppAccessRecord | null> {
    const row = await prisma.userAppAccess.findUnique({
      where: {
        identityId_appSlug: {
          identityId,
          appSlug: appSlug.trim().toLowerCase(),
        },
      },
    });
    return row ? toRecord(row) : null;
  },

  async findIdentityIdsByApp(
    appSlug: string,
    status?: UserAppAccessStatus,
  ): Promise<string[]> {
    const rows = await prisma.userAppAccess.findMany({
      where: {
        appSlug: appSlug.trim().toLowerCase(),
        ...(status ? { status } : {}),
      },
      select: { identityId: true },
    });
    return rows.map((r) => r.identityId);
  },

  async upsert(input: UpsertUserAppAccessInput): Promise<UserAppAccessRecord> {
    const now = new Date();
    const normalizedSlug = input.appSlug.trim().toLowerCase();
    const row = await prisma.userAppAccess.upsert({
      where: {
        identityId_appSlug: {
          identityId: input.identityId,
          appSlug: normalizedSlug,
        },
      },
      create: {
        identityId: input.identityId,
        appSlug: normalizedSlug,
        status: input.status,
        roles: input.roles,
        customPermissions: input.customPermissions ?? [],
        externalProfileId: input.externalProfileId,
        grantedBy: input.grantedBy,
        grantedAt: now,
        revokedAt: input.status === "REVOKED" ? now : null,
        expiresAt: input.expiresAt,
      },
      update: {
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
          : { grantedAt: now, revokedAt: null }),
      },
    });
    return toRecord(row);
  },
};
