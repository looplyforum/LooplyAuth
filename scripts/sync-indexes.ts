import "dotenv/config";
import mongoose from "mongoose";
import { connectToDatabase } from "../src/infra/db/mongo-client";
import { IdentityModel } from "../src/data/models/identity.model";
import {
  ApplicationModel,
  type DefaultAccessPolicy,
  type RoleDefinition,
} from "../src/data/models/application.model";
import { UserAppAccessModel } from "../src/data/models/user-app-access.model";
import { SessionModel } from "../src/data/models/session.model";
import { AuthAuditLogModel } from "../src/data/models/auth-audit-log.model";
import { hashServiceSecret } from "../src/infra/crypto/token-cipher";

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
  await connectToDatabase();

  console.log("[sync-indexes] Syncing MongoDB / DocumentDB indexes...");
  await Promise.all([
    IdentityModel.syncIndexes(),
    ApplicationModel.syncIndexes(),
    UserAppAccessModel.syncIndexes(),
    SessionModel.syncIndexes(),
    AuthAuditLogModel.syncIndexes(),
  ]);
  console.log("[sync-indexes] All collection indexes synced.");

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
        {
          key: "EMPLOYEE",
          permissions: [],
        },
      ],
    },
  ];

  for (const app of seedApps) {
    const secretHash = hashServiceSecret(app.serviceSecret);
    await ApplicationModel.findOneAndUpdate(
      { slug: app.slug },
      {
        $setOnInsert: {
          slug: app.slug,
          serviceClientId: app.serviceClientId,
        },
        $set: {
          name: app.name,
          isActive: true,
          defaultAccessPolicy: app.defaultAccessPolicy,
          defaultRoles: app.defaultRoles,
          allowedRedirectOrigins: app.allowedRedirectOrigins,
          serviceSecretHash: secretHash,
          roleDefinitions: app.roleDefinitions,
        },
      },
      { upsert: true, new: true },
    ).exec();
    console.log(`[sync-indexes] Upserted application '${app.slug}'`);
  }

  await mongoose.disconnect();
  console.log("[sync-indexes] Complete.");
}

run().catch((err) => {
  console.error("[sync-indexes] Failed:", err);
  process.exit(1);
});
