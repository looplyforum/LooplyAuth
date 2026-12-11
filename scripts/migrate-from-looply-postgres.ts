import "dotenv/config";
import type { Prisma } from "@prisma/client";
import { Client as PgClient } from "pg";
import type {
  IdentityStatus,
  LegacyRefs,
  UserAppAccessStatus,
} from "../src/data/types";
import {
  cognitoAdapter,
  type CognitoListedUser,
} from "../src/infra/cognito/cognito.adapter";
import {
  disconnectDatabase,
  getPrismaClient,
} from "../src/infra/db/postgres-client";

interface LegacyUserRow {
  id: string;
  email: string;
  name: string;
  phone: string | null;
  image: string | null;
  passwordHash: string;
  role: "USER" | "MENTOR" | "SUPERUSER";
  isVerified: boolean;
  isBlocked: boolean;
  isDeleted: boolean;
}

interface LegacyMentorRow {
  id: string;
  email: string;
  name: string;
  phone: string | null;
  image: string | null;
  passwordHash: string;
  isActive: boolean;
  isDeleted: boolean;
}

interface LegacyAdminRow {
  id: string;
  adminId: string;
  email: string;
  name: string;
  password: string;
  profilePic: string | null;
}

interface LegacyEmployeeRow {
  id: string;
  employeeId: string;
  email: string;
  name: string;
  password: string;
  profilePic: string | null;
  accessLevels: string[] | null;
}

interface MergedIdentityPlan {
  email: string;
  emailNormalized: string;
  displayName: string;
  phone?: string;
  avatarUrl?: string;
  status: IdentityStatus;
  cognitoSub?: string;
  passwordMigrationPending: boolean;
  legacyPasswordHash?: string;
  legacyRefs: LegacyRefs;
  apps: Map<
    string,
    {
      status: UserAppAccessStatus;
      roles: Set<string>;
      customPermissions: Set<string>;
      externalProfileId?: string;
    }
  >;
}

function addAppAccess(
  plan: MergedIdentityPlan,
  appSlug: string,
  opts: {
    status: UserAppAccessStatus;
    roles: string[];
    customPermissions?: string[];
    externalProfileId?: string;
  },
) {
  const existing = plan.apps.get(appSlug) ?? {
    status: opts.status,
    roles: new Set<string>(),
    customPermissions: new Set<string>(),
    externalProfileId: opts.externalProfileId,
  };

  for (const r of opts.roles) existing.roles.add(r);
  for (const p of opts.customPermissions ?? []) existing.customPermissions.add(p);
  if (opts.status === "ALLOWED") existing.status = "ALLOWED";
  if (!existing.externalProfileId && opts.externalProfileId) {
    existing.externalProfileId = opts.externalProfileId;
  }
  plan.apps.set(appSlug, existing);
}

async function columnExists(
  pg: PgClient,
  tableName: string,
  columnName: string,
): Promise<boolean> {
  const res = await pg.query<{ exists: boolean }>(
    `SELECT EXISTS (
      SELECT 1 FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
    ) AS exists`,
    [tableName, columnName],
  );
  return Boolean(res.rows[0]?.exists);
}

async function run(): Promise<void> {
  const isLive = process.argv.includes("--live");
  const isDryRun = !isLive || process.argv.includes("--dry-run");
  const skipCognito = process.argv.includes("--skip-cognito");

  const pgUrl = process.env.LEGACY_POSTGRES_URL;
  if (!pgUrl) {
    throw new Error("LEGACY_POSTGRES_URL is required");
  }

  console.log(
    `[migrate] Mode: ${isDryRun ? "DRY-RUN (no writes)" : "LIVE MIGRATION"}`,
  );

  const legacyPg = new PgClient({ connectionString: pgUrl });
  await legacyPg.connect();

  let cognitoMap = new Map<string, CognitoListedUser>();
  if (!skipCognito) {
    try {
      const cognitoUsers = await cognitoAdapter.listAllUsers();
      cognitoMap = new Map(cognitoUsers.map((u) => [u.emailNormalized, u]));
      console.log(
        `[migrate] Loaded ${cognitoMap.size} existing Cognito users.`,
      );
    } catch (err) {
      console.warn(
        "[migrate] Warning: Unable to list Cognito users (pass --skip-cognito if running offline):",
        (err as Error).message,
      );
    }
  }

  const [usersRes, mentorsRes, adminsRes, employeesRes] = await Promise.all([
    legacyPg.query<LegacyUserRow>(
      `SELECT id, email, name, phone, image, "passwordHash", role::text, "isVerified", "isBlocked", "isDeleted"
       FROM "User" WHERE "isDeleted" = false`,
    ),
    legacyPg.query<LegacyMentorRow>(
      `SELECT id, email, name, phone, image, "passwordHash", "isActive", "isDeleted"
       FROM "Mentor" WHERE "isDeleted" = false`,
    ),
    legacyPg.query<LegacyAdminRow>(
      `SELECT id, "adminId", email, name, password, "profilePic" FROM "Admin"`,
    ),
    legacyPg.query<LegacyEmployeeRow>(
      `SELECT id, "employeeId", email, name, password, "profilePic", "accessLevels"::text[] AS "accessLevels"
       FROM "Employee"`,
    ),
  ]);

  console.log(
    `[migrate] Source counts -> Users: ${usersRes.rows.length}, Mentors: ${mentorsRes.rows.length}, Admins: ${adminsRes.rows.length}, Employees: ${employeesRes.rows.length}`,
  );

  const merged = new Map<string, MergedIdentityPlan>();

  function getOrInitPlan(
    email: string,
    fallbackName: string,
    status: IdentityStatus,
  ): MergedIdentityPlan {
    const emailNormalized = email.trim().toLowerCase();
    const existing = merged.get(emailNormalized);
    if (existing) return existing;

    const cog = cognitoMap.get(emailNormalized);
    const plan: MergedIdentityPlan = {
      email: emailNormalized,
      emailNormalized,
      displayName: fallbackName.trim() || emailNormalized,
      status,
      cognitoSub: cog?.cognitoSub,
      passwordMigrationPending: !cog,
      legacyRefs: {},
      apps: new Map(),
    };
    merged.set(emailNormalized, plan);
    return plan;
  }

  for (const u of usersRes.rows) {
    const status: IdentityStatus = u.isBlocked
      ? "BLOCKED"
      : u.isVerified
        ? "ACTIVE"
        : "PENDING_VERIFICATION";
    const plan = getOrInitPlan(u.email, u.name, status);
    plan.displayName = u.name || plan.displayName;
    if (u.phone && !plan.phone) plan.phone = u.phone;
    if (u.image && !plan.avatarUrl) plan.avatarUrl = u.image;
    plan.legacyRefs.forumUserId = u.id;
    if (!plan.cognitoSub && !plan.legacyPasswordHash && u.passwordHash) {
      plan.legacyPasswordHash = u.passwordHash;
    }

    addAppAccess(plan, "forum", {
      status: u.isBlocked ? "REVOKED" : "ALLOWED",
      roles: [u.role],
      externalProfileId: u.id,
    });

    if (u.role === "SUPERUSER") {
      addAppAccess(plan, "admin", {
        status: u.isBlocked ? "REVOKED" : "ALLOWED",
        roles: ["SUPERUSER"],
      });
    }
  }

  for (const m of mentorsRes.rows) {
    const plan = getOrInitPlan(
      m.email,
      m.name,
      m.isActive ? "ACTIVE" : "SUSPENDED",
    );
    if (m.phone && !plan.phone) plan.phone = m.phone;
    if (m.image && !plan.avatarUrl) plan.avatarUrl = m.image;
    plan.legacyRefs.forumMentorId = m.id;
    if (!plan.cognitoSub && !plan.legacyPasswordHash && m.passwordHash) {
      plan.legacyPasswordHash = m.passwordHash;
    }

    addAppAccess(plan, "forum", {
      status: m.isActive ? "ALLOWED" : "REVOKED",
      roles: ["MENTOR"],
      externalProfileId: m.id,
    });
  }

  for (const a of adminsRes.rows) {
    const plan = getOrInitPlan(a.email, a.name, "ACTIVE");
    plan.status = "ACTIVE";
    if (a.profilePic && !plan.avatarUrl) plan.avatarUrl = a.profilePic;
    plan.legacyRefs.adminId = a.id;
    if (!plan.cognitoSub && a.password) {
      plan.legacyPasswordHash = a.password;
      plan.passwordMigrationPending = true;
    }

    addAppAccess(plan, "admin", {
      status: "ALLOWED",
      roles: ["SUPERUSER"],
      externalProfileId: a.id,
    });
  }

  for (const e of employeesRes.rows) {
    const plan = getOrInitPlan(e.email, e.name, "ACTIVE");
    if (e.profilePic && !plan.avatarUrl) plan.avatarUrl = e.profilePic;
    plan.legacyRefs.employeeId = e.id;
    if (!plan.cognitoSub && !plan.legacyPasswordHash && e.password) {
      plan.legacyPasswordHash = e.password;
      plan.passwordMigrationPending = true;
    }

    addAppAccess(plan, "admin", {
      status: "ALLOWED",
      roles: ["EMPLOYEE"],
      customPermissions: e.accessLevels ?? [],
      externalProfileId: e.id,
    });
  }

  let withCognito = 0;
  let lazyMigration = 0;
  for (const plan of merged.values()) {
    if (plan.cognitoSub) withCognito++;
    else lazyMigration++;
  }

  console.log(
    `[migrate] Deduplicated total identities: ${merged.size} (Cognito-linked: ${withCognito}, Lazy-password-migration: ${lazyMigration})`,
  );

  if (isDryRun) {
    console.log("[migrate] Dry run sample (first 5 merged identities):");
    let count = 0;
    for (const plan of merged.values()) {
      if (count >= 5) break;
      console.log(
        JSON.stringify({
          email: plan.emailNormalized,
          status: plan.status,
          cognitoLinked: Boolean(plan.cognitoSub),
          passwordMigrationPending: plan.passwordMigrationPending,
          legacyRefs: plan.legacyRefs,
          apps: Array.from(plan.apps.entries()).map(([slug, a]) => ({
            slug,
            status: a.status,
            roles: Array.from(a.roles),
            customPermissions: Array.from(a.customPermissions),
          })),
        }),
      );
      count++;
    }
    await legacyPg.end();
    return;
  }

  const prisma = getPrismaClient();

  const [userHasAuthCol, mentorHasAuthCol] = await Promise.all([
    columnExists(legacyPg, "User", "authUserId"),
    columnExists(legacyPg, "Mentor", "authUserId"),
  ]);

  let upsertedIdentities = 0;
  let upsertedAccess = 0;

  for (const plan of merged.values()) {
    const identity = await prisma.identity.upsert({
      where: { emailNormalized: plan.emailNormalized },
      create: {
        email: plan.email,
        emailNormalized: plan.emailNormalized,
        displayName: plan.displayName,
        phone: plan.phone,
        avatarUrl: plan.avatarUrl,
        status: plan.status,
        tokenVersion: 1,
        ...(plan.cognitoSub ? { cognitoSub: plan.cognitoSub } : {}),
        legacyRefs: plan.legacyRefs as Prisma.InputJsonValue,
        passwordMigrationPending: plan.passwordMigrationPending,
        ...(plan.passwordMigrationPending && plan.legacyPasswordHash
          ? { legacyPasswordHash: plan.legacyPasswordHash }
          : {}),
      },
      update: {
        email: plan.email,
        displayName: plan.displayName,
        ...(plan.phone ? { phone: plan.phone } : {}),
        ...(plan.avatarUrl ? { avatarUrl: plan.avatarUrl } : {}),
        status: plan.status,
        ...(plan.cognitoSub ? { cognitoSub: plan.cognitoSub } : {}),
        legacyRefs: plan.legacyRefs as Prisma.InputJsonValue,
        passwordMigrationPending: plan.passwordMigrationPending,
        ...(plan.passwordMigrationPending && plan.legacyPasswordHash
          ? { legacyPasswordHash: plan.legacyPasswordHash }
          : {}),
      },
    });

    upsertedIdentities++;

    for (const [appSlug, appPlan] of plan.apps.entries()) {
      await prisma.userAppAccess.upsert({
        where: {
          identityId_appSlug: {
            identityId: identity.id,
            appSlug,
          },
        },
        create: {
          identityId: identity.id,
          appSlug,
          status: appPlan.status,
          roles: Array.from(appPlan.roles),
          customPermissions: Array.from(appPlan.customPermissions),
          externalProfileId: appPlan.externalProfileId,
          grantedBy: "MIGRATION",
          grantedAt: new Date(),
        },
        update: {
          status: appPlan.status,
          roles: Array.from(appPlan.roles),
          customPermissions: Array.from(appPlan.customPermissions),
          ...(appPlan.externalProfileId
            ? { externalProfileId: appPlan.externalProfileId }
            : {}),
          grantedBy: "MIGRATION",
        },
      });
      upsertedAccess++;
    }

    if (userHasAuthCol && plan.legacyRefs.forumUserId) {
      await legacyPg.query(`UPDATE "User" SET "authUserId" = $1 WHERE id = $2`, [
        identity.id,
        plan.legacyRefs.forumUserId,
      ]);
    }
    if (mentorHasAuthCol && plan.legacyRefs.forumMentorId) {
      await legacyPg.query(
        `UPDATE "Mentor" SET "authUserId" = $1 WHERE id = $2`,
        [identity.id, plan.legacyRefs.forumMentorId],
      );
    }
  }

  console.log(
    `[migrate] Completed live migration. Identities upserted: ${upsertedIdentities}, UserAppAccess rows upserted: ${upsertedAccess}.`,
  );

  await legacyPg.end();
  await disconnectDatabase();
}

run().catch(async (err) => {
  console.error("[migrate] Failed:", err);
  await disconnectDatabase();
  process.exit(1);
});
