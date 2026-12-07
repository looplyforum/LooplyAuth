import { connectToDatabase } from "@/infra/db/mongo-client";
import {
  ApplicationModel,
  type ApplicationDocument,
  type DefaultAccessPolicy,
  type RoleDefinition,
} from "@/data/models/application.model";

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

function toRecord(doc: ApplicationDocument): ApplicationRecord {
  return {
    id: doc._id.toString(),
    slug: doc.slug,
    name: doc.name,
    isActive: doc.isActive,
    defaultAccessPolicy: doc.defaultAccessPolicy,
    defaultRoles: doc.defaultRoles ?? [],
    allowedRedirectOrigins: doc.allowedRedirectOrigins ?? [],
    serviceClientId: doc.serviceClientId,
    serviceSecretHash: doc.serviceSecretHash,
    roleDefinitions: doc.roleDefinitions ?? [],
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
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
    await connectToDatabase();
    const doc = await ApplicationModel.findOne({
      slug: slug.trim().toLowerCase(),
    })
      .lean<ApplicationDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },

  async findAll(): Promise<ApplicationRecord[]> {
    await connectToDatabase();
    const docs = await ApplicationModel.find({})
      .sort({ slug: 1 })
      .lean<ApplicationDocument[]>()
      .exec();
    return docs.map(toRecord);
  },

  async create(input: CreateApplicationInput): Promise<ApplicationRecord> {
    await connectToDatabase();
    const created = await ApplicationModel.create({
      ...input,
      slug: input.slug.trim().toLowerCase(),
      isActive: input.isActive ?? true,
    });
    return toRecord(created.toObject());
  },

  async updateBySlug(slug, patch): Promise<ApplicationRecord | null> {
    await connectToDatabase();
    const doc = await ApplicationModel.findOneAndUpdate(
      { slug: slug.trim().toLowerCase() },
      { $set: patch },
      { new: true },
    )
      .lean<ApplicationDocument>()
      .exec();
    return doc ? toRecord(doc) : null;
  },
};
