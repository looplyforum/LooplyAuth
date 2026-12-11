import "dotenv/config";
import type { Prisma } from "@prisma/client";
import type { DefaultAccessPolicy, RoleDefinition } from "../src/data/types";
import { hashServiceSecret } from "../src/infra/crypto/token-cipher";
import {
  disconnectDatabase,
  getPrismaClient,
} from "../src/infra/db/postgres-client";

interface SeedApplicationConfig {
  slug: string;
  name: string;
  defaultAccessPolicy: DefaultAccessPolicy;
  defaultRoles: string[];
  allowedRedirectOrigins: string[];
  serviceClientId: string;
  serviceSecret: string;
  roleDefinitions: RoleDefinition[];
}

function parseOrigins(envVar: string | undefined, fallback: string[]): string[] {
  if (!envVar || !envVar.trim()) return fallback;
  return envVar
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function run(): Promise<void> {
  const prisma = getPrismaClient();

  const seedApps: SeedApplicationConfig[] = [
    {
      slug: "forum",
      name: "Looply Forum",
      defaultAccessPolicy: "SELF_SIGNUP",
      defaultRoles: ["USER"],
      allowedRedirectOrigins: parseOrigins(process.env.FORUM_ALLOWED_ORIGINS, [
        "http://localhost:3000",
        "http://localhost:3001",
      ]),
      serviceClientId: "svc_looply_forum",
      serviceSecret:
        process.env.FORUM_APP_SECRET || "dev-forum-secret-change-in-prod",
      roleDefinitions: [
        { key: "USER", permissions: ["forum:read", "forum:write"] },
        {
          key: "MENTOR",
          permissions: ["forum:read", "forum:write", "mentor:manage"],
        },
        { key: "SUPERUSER", permissions: ["*"] },
      ],
    },
    {
      slug: "marketplace",
      name: "Looply Marketplace",
      defaultAccessPolicy: "SELF_SIGNUP",
      defaultRoles: ["BUYER"],
      allowedRedirectOrigins: parseOrigins(
        process.env.MARKETPLACE_ALLOWED_ORIGINS,
        ["http://localhost:3004"],
      ),
      serviceClientId: "svc_looply_marketplace",
      serviceSecret:
        process.env.MARKETPLACE_APP_SECRET ||
        "dev-marketplace-secret-change-in-prod",
      roleDefinitions: [
        { key: "BUYER", permissions: ["order:read", "order:create"] },
        {
          key: "SELLER",
          permissions: [
            "order:read",
            "listing:create",
            "listing:update",
            "listing:delete",
          ],
        },
      ],
    },
    {
      slug: "admin",
      name: "Looply Admin",
      defaultAccessPolicy: "INVITE_ONLY",
      defaultRoles: [],
      allowedRedirectOrigins: parseOrigins(process.env.ADMIN_ALLOWED_ORIGINS, [
        "http://localhost:3002",
        "http://localhost:3003",
      ]),
      serviceClientId: "svc_looply_admin",
      serviceSecret:
        process.env.ADMIN_APP_SECRET || "dev-admin-secret-change-in-prod",
      roleDefinitions: [
        { key: "SUPERUSER", permissions: ["*"] },
        { key: "ADMIN", permissions: ["*"] },
        { key: "EMPLOYEE", permissions: [] },
      ],
    },
  ];

  for (const app of seedApps) {
    const secretHash = hashServiceSecret(app.serviceSecret);
    await prisma.application.upsert({
      where: { slug: app.slug },
      create: {
        slug: app.slug,
        name: app.name,
        isActive: true,
        defaultAccessPolicy: app.defaultAccessPolicy,
        defaultRoles: app.defaultRoles,
        allowedRedirectOrigins: app.allowedRedirectOrigins,
        serviceClientId: app.serviceClientId,
        serviceSecretHash: secretHash,
        roleDefinitions: app.roleDefinitions as unknown as Prisma.InputJsonValue,
      },
      update: {
        name: app.name,
        isActive: true,
        defaultAccessPolicy: app.defaultAccessPolicy,
        defaultRoles: app.defaultRoles,
        allowedRedirectOrigins: app.allowedRedirectOrigins,
        serviceSecretHash: secretHash,
        roleDefinitions: app.roleDefinitions as unknown as Prisma.InputJsonValue,
      },
    });
    console.log(`[seed] Upserted application '${app.slug}'`);
  }

  await disconnectDatabase();
  console.log("[seed] Complete.");
}

run().catch(async (err) => {
  console.error("[seed] Failed:", err);
  await disconnectDatabase();
  process.exit(1);
});
