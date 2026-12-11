-- CreateEnum
CREATE TYPE "IdentityStatus" AS ENUM ('ACTIVE', 'BLOCKED', 'SUSPENDED', 'PENDING_VERIFICATION');

-- CreateEnum
CREATE TYPE "DefaultAccessPolicy" AS ENUM ('SELF_SIGNUP', 'INVITE_ONLY');

-- CreateEnum
CREATE TYPE "UserAppAccessStatus" AS ENUM ('ALLOWED', 'REVOKED', 'PENDING_APPROVAL');

-- CreateEnum
CREATE TYPE "AuthAuditAction" AS ENUM ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'REGISTER', 'APP_ACCESS_GRANTED', 'APP_ACCESS_REVOKED', 'ROLES_UPDATED', 'USER_BLOCKED', 'USER_UNBLOCKED', 'SESSIONS_REVOKED');

-- CreateTable
CREATE TABLE "identities" (
    "id" TEXT NOT NULL,
    "cognitoSub" TEXT,
    "email" TEXT NOT NULL,
    "emailNormalized" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "phone" TEXT,
    "avatarUrl" TEXT,
    "status" "IdentityStatus" NOT NULL DEFAULT 'PENDING_VERIFICATION',
    "tokenVersion" INTEGER NOT NULL DEFAULT 1,
    "legacyRefs" JSONB,
    "passwordMigrationPending" BOOLEAN NOT NULL DEFAULT false,
    "legacyPasswordHash" TEXT,
    "lastLoginAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "identities_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "applications" (
    "id" TEXT NOT NULL,
    "slug" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "defaultAccessPolicy" "DefaultAccessPolicy" NOT NULL DEFAULT 'SELF_SIGNUP',
    "defaultRoles" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "allowedRedirectOrigins" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "serviceClientId" TEXT NOT NULL,
    "serviceSecretHash" TEXT NOT NULL,
    "roleDefinitions" JSONB NOT NULL DEFAULT '[]',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "applications_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "user_app_access" (
    "id" TEXT NOT NULL,
    "identityId" TEXT NOT NULL,
    "appSlug" TEXT NOT NULL,
    "status" "UserAppAccessStatus" NOT NULL DEFAULT 'ALLOWED',
    "roles" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "customPermissions" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "externalProfileId" TEXT,
    "grantedBy" TEXT,
    "grantedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),
    "expiresAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "user_app_access_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "sessions" (
    "id" TEXT NOT NULL,
    "sid" TEXT NOT NULL,
    "identityId" TEXT NOT NULL,
    "cognitoAccessToken" TEXT NOT NULL,
    "cognitoIdToken" TEXT NOT NULL,
    "cognitoRefreshTokenEnc" TEXT NOT NULL,
    "cognitoExpiresAt" TIMESTAMP(3) NOT NULL,
    "userAgent" TEXT,
    "ip" TEXT,
    "revokedAt" TIMESTAMP(3),
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "sessions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "auth_audit_logs" (
    "id" TEXT NOT NULL,
    "actorIdentityId" TEXT,
    "targetIdentityId" TEXT,
    "appSlug" TEXT,
    "action" "AuthAuditAction" NOT NULL,
    "ip" TEXT,
    "metadata" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "auth_audit_logs_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "identities_cognitoSub_key" ON "identities"("cognitoSub");

-- CreateIndex
CREATE UNIQUE INDEX "identities_emailNormalized_key" ON "identities"("emailNormalized");

-- CreateIndex
CREATE INDEX "identities_status_idx" ON "identities"("status");

-- CreateIndex
CREATE UNIQUE INDEX "applications_slug_key" ON "applications"("slug");

-- CreateIndex
CREATE UNIQUE INDEX "applications_serviceClientId_key" ON "applications"("serviceClientId");

-- CreateIndex
CREATE INDEX "user_app_access_appSlug_status_idx" ON "user_app_access"("appSlug", "status");

-- CreateIndex
CREATE UNIQUE INDEX "user_app_access_identityId_appSlug_key" ON "user_app_access"("identityId", "appSlug");

-- CreateIndex
CREATE UNIQUE INDEX "sessions_sid_key" ON "sessions"("sid");

-- CreateIndex
CREATE INDEX "sessions_identityId_revokedAt_idx" ON "sessions"("identityId", "revokedAt");

-- CreateIndex
CREATE INDEX "sessions_expiresAt_idx" ON "sessions"("expiresAt");

-- CreateIndex
CREATE INDEX "auth_audit_logs_targetIdentityId_createdAt_idx" ON "auth_audit_logs"("targetIdentityId", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "auth_audit_logs_actorIdentityId_createdAt_idx" ON "auth_audit_logs"("actorIdentityId", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "auth_audit_logs_createdAt_idx" ON "auth_audit_logs"("createdAt" DESC);

-- AddForeignKey
ALTER TABLE "user_app_access" ADD CONSTRAINT "user_app_access_identityId_fkey" FOREIGN KEY ("identityId") REFERENCES "identities"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_identityId_fkey" FOREIGN KEY ("identityId") REFERENCES "identities"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "auth_audit_logs" ADD CONSTRAINT "auth_audit_logs_actorIdentityId_fkey" FOREIGN KEY ("actorIdentityId") REFERENCES "identities"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "auth_audit_logs" ADD CONSTRAINT "auth_audit_logs_targetIdentityId_fkey" FOREIGN KEY ("targetIdentityId") REFERENCES "identities"("id") ON DELETE SET NULL ON UPDATE CASCADE;
