import type { Application, Prisma } from "@prisma/client";
import type { DefaultAccessPolicy, RoleDefinition } from "@/data/types";
import { prisma } from "@/infra/db/postgres-client";

export interface ApplicationRecord {
  id: string;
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

export interface CreateApplicationInput {
  slug: string;
  name: string;
  isActive?: boolean;
  defaultAccessPolicy: DefaultAccessPolicy;
  defaultRoles: string[];
  allowedRedirectOrigins: string[];
  serviceClientId: string;
  serviceSecretHash: string;
  roleDefinitions: RoleDefinition[];
}

function isRecordNotFoundError(err: unknown): boolean {
  return (err as { code?: string })?.code === "P2025";
}

function toRecord(row: Application): ApplicationRecord {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    isActive: row.isActive,
    defaultAccessPolicy: row.defaultAccessPolicy as DefaultAccessPolicy,
    defaultRoles: row.defaultRoles ?? [],
    allowedRedirectOrigins: row.allowedRedirectOrigins ?? [],
    serviceClientId: row.serviceClientId,
    serviceSecretHash: row.serviceSecretHash,
    roleDefinitions: (row.roleDefinitions as unknown as RoleDefinition[]) ?? [],
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export interface ApplicationRepository {
  findBySlug(slug: string): Promise<ApplicationRecord | null>;
  findAll(): Promise<ApplicationRecord[]>;
  create(input: CreateApplicationInput): Promise<ApplicationRecord>;
  updateBySlug(
    slug: string,
    patch: Partial<{
      name: string;
      isActive: boolean;
      defaultAccessPolicy: DefaultAccessPolicy;
      defaultRoles: string[];
      allowedRedirectOrigins: string[];
      serviceSecretHash: string;
      roleDefinitions: RoleDefinition[];
    }>,
  ): Promise<ApplicationRecord | null>;
}

export const applicationRepository: ApplicationRepository = {
  async findBySlug(slug: string): Promise<ApplicationRecord | null> {
    const row = await prisma.application.findUnique({
      where: { slug: slug.trim().toLowerCase() },
    });
    return row ? toRecord(row) : null;
  },

  async findAll(): Promise<ApplicationRecord[]> {
    const rows = await prisma.application.findMany({
      orderBy: { slug: "asc" },
    });
    return rows.map(toRecord);
  },

  async create(input: CreateApplicationInput): Promise<ApplicationRecord> {
    const row = await prisma.application.create({
      data: {
        slug: input.slug.trim().toLowerCase(),
        name: input.name,
        isActive: input.isActive ?? true,
        defaultAccessPolicy: input.defaultAccessPolicy,
        defaultRoles: input.defaultRoles,
        allowedRedirectOrigins: input.allowedRedirectOrigins,
        serviceClientId: input.serviceClientId,
        serviceSecretHash: input.serviceSecretHash,
        roleDefinitions: input.roleDefinitions as unknown as Prisma.InputJsonValue,
      },
    });
    return toRecord(row);
  },

  async updateBySlug(slug, patch): Promise<ApplicationRecord | null> {
    const data: Prisma.ApplicationUpdateInput = {};
    if (patch.name !== undefined) data.name = patch.name;
    if (patch.isActive !== undefined) data.isActive = patch.isActive;
    if (patch.defaultAccessPolicy !== undefined) {
      data.defaultAccessPolicy = patch.defaultAccessPolicy;
    }
    if (patch.defaultRoles !== undefined) {
      data.defaultRoles = patch.defaultRoles;
    }
    if (patch.allowedRedirectOrigins !== undefined) {
      data.allowedRedirectOrigins = patch.allowedRedirectOrigins;
    }
    if (patch.serviceSecretHash !== undefined) {
      data.serviceSecretHash = patch.serviceSecretHash;
    }
    if (patch.roleDefinitions !== undefined) {
      data.roleDefinitions =
        patch.roleDefinitions as unknown as Prisma.InputJsonValue;
    }

    try {
      const row = await prisma.application.update({
        where: { slug: slug.trim().toLowerCase() },
        data,
      });
      return toRecord(row);
    } catch (err) {
      if (isRecordNotFoundError(err)) return null;
      throw err;
    }
  },
};
