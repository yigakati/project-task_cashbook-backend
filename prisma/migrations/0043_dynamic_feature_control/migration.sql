-- Dynamic feature control (docs/feature-control-architecture.md §3.2).
--
-- Non-destructive, in this order:
--   1. new enums and the platform_features catalog table
--   2. seed all 21 catalog rows BEFORE anything references them
--   3. evolve workspace_features in place: copy feature -> feature_key,
--      keep every row's id, workspace, enabled_at and enabled_by
--   4. only then add the foreign key, drop the old column and FeatureKey enum
--
-- Every pre-existing row (today only TICKETING grants) survives as
-- enabled = true, source = MIGRATION_DATA, admin_override = NONE.
-- No statement below contains a semicolon inside it, so the file can also be
-- replayed statement by statement by the migration test.

-- ─── 1. Enums ───────────────────────────────────────────────────────────────
CREATE TYPE "FeatureLifecycle" AS ENUM ('HIDDEN', 'COMING_SOON', 'BETA', 'PUBLISHED', 'ROLLED_BACK');

CREATE TYPE "FeatureActivationMode" AS ENUM ('CORE_LOCKED', 'SELF_SERVE', 'ADMIN_GRANT_ONLY');

CREATE TYPE "WorkspaceFeatureSource" AS ENUM ('DEFAULT', 'SETUP_WIZARD', 'USER_TOGGLE', 'DEPENDENCY_AUTO', 'AUTO_UNLOCK', 'MIGRATION_DATA', 'ADMIN_OVERRIDE', 'ADMIN_PREVIEW_TOGGLE');

CREATE TYPE "FeatureAdminOverride" AS ENUM ('NONE', 'FORCE_ENABLE', 'FORCE_DISABLE');

-- ─── 2. Platform catalog ────────────────────────────────────────────────────
CREATE TABLE "platform_features" (
    "key" TEXT NOT NULL,
    "parent_key" TEXT,
    "lifecycle" "FeatureLifecycle" NOT NULL DEFAULT 'PUBLISHED',
    "activation_mode" "FeatureActivationMode" NOT NULL DEFAULT 'SELF_SERVE',
    "allow_personal" BOOLEAN NOT NULL DEFAULT false,
    "allow_business" BOOLEAN NOT NULL DEFAULT true,
    "default_personal" BOOLEAN NOT NULL DEFAULT false,
    "default_business" BOOLEAN NOT NULL DEFAULT false,
    "min_plan" "SubscriptionPlan" NOT NULL DEFAULT 'FREE',
    "status_message" TEXT,
    "rollback_reason" TEXT,
    "published_at" TIMESTAMP(3),
    "unpublished_at" TIMESTAMP(3),
    "updated_by_id" UUID,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "platform_features_pkey" PRIMARY KEY ("key")
);

CREATE INDEX "platform_features_parent_key_idx" ON "platform_features"("parent_key");

CREATE INDEX "platform_features_lifecycle_idx" ON "platform_features"("lifecycle");

ALTER TABLE "platform_features" ADD CONSTRAINT "platform_features_parent_key_fkey" FOREIGN KEY ("parent_key") REFERENCES "platform_features"("key") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "platform_features" ADD CONSTRAINT "platform_features_updated_by_id_fkey" FOREIGN KEY ("updated_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Seeded from src/core/features/feature-catalog.ts, parents before children.
-- ON CONFLICT keeps a re-run (or a bootstrap that got there first) harmless.
INSERT INTO "platform_features" ("key", "parent_key", "lifecycle", "activation_mode", "allow_personal", "allow_business", "default_personal", "default_business", "published_at", "updated_at") VALUES
    ('CASHBOOKS', NULL, 'PUBLISHED', 'CORE_LOCKED', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('CASHBOOKS.SHARED_ENTRIES', 'CASHBOOKS', 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('CASHBOOKS.RECEIPTS', 'CASHBOOKS', 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('OBLIGATIONS', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('OBLIGATIONS.PEER_LINKS', 'OBLIGATIONS', 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('TARGETS', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('INVOICING', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, false, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('INVOICING.CATALOG', 'INVOICING', 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('ACCOUNTING', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, false, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('INVENTORY', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('INVENTORY.STOCK_TRANSFERS', 'INVENTORY', 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('INVENTORY.ITEM_RENTALS', 'INVENTORY', 'PUBLISHED', 'SELF_SERVE', true, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('HOUSING', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('PROJECTS_TASKS', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('PROJECTS_TASKS.EXPENSE_CLAIMS', 'PROJECTS_TASKS', 'PUBLISHED', 'SELF_SERVE', false, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('TIME_ATTENDANCE', NULL, 'PUBLISHED', 'SELF_SERVE', false, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('TIME_ATTENDANCE.LEAVE_OVERTIME', 'TIME_ATTENDANCE', 'PUBLISHED', 'SELF_SERVE', false, true, false, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('TICKETING', NULL, 'PUBLISHED', 'SELF_SERVE', false, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('TICKETING.MEMBERSHIPS', 'TICKETING', 'PUBLISHED', 'SELF_SERVE', false, true, false, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('WORKFORCE_HR', NULL, 'HIDDEN', 'SELF_SERVE', false, true, false, false, NULL, CURRENT_TIMESTAMP),
    ('DEVELOPER_API', NULL, 'PUBLISHED', 'SELF_SERVE', false, true, false, false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
ON CONFLICT ("key") DO NOTHING;

-- ─── 3. Evolve workspace_features in place ──────────────────────────────────
ALTER TABLE "workspace_features"
    ADD COLUMN "feature_key" TEXT,
    ADD COLUMN "enabled" BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN "source" "WorkspaceFeatureSource" NOT NULL DEFAULT 'DEFAULT',
    ADD COLUMN "admin_override" "FeatureAdminOverride" NOT NULL DEFAULT 'NONE',
    ADD COLUMN "auto_unlocked_reason" TEXT,
    ADD COLUMN "disabled_at" TIMESTAMP(3),
    ADD COLUMN "updated_by_id" UUID,
    ADD COLUMN "updated_at" TIMESTAMP(3);

-- Presence of a row used to be the grant, so every existing row is ON.
UPDATE "workspace_features"
SET "feature_key" = "feature"::text,
    "enabled" = true,
    "source" = 'MIGRATION_DATA',
    "admin_override" = 'NONE',
    "updated_at" = COALESCE("enabled_at", CURRENT_TIMESTAMP);

ALTER TABLE "workspace_features"
    ALTER COLUMN "feature_key" SET NOT NULL,
    ALTER COLUMN "updated_at" SET NOT NULL,
    ALTER COLUMN "enabled_by_id" DROP NOT NULL;

-- ─── 4. Constraints, then retire the old column and enum ────────────────────
ALTER TABLE "workspace_features" DROP CONSTRAINT "workspace_features_enabled_by_id_fkey";

ALTER TABLE "workspace_features" ADD CONSTRAINT "workspace_features_enabled_by_id_fkey" FOREIGN KEY ("enabled_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "workspace_features" ADD CONSTRAINT "workspace_features_updated_by_id_fkey" FOREIGN KEY ("updated_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "workspace_features" ADD CONSTRAINT "workspace_features_feature_key_fkey" FOREIGN KEY ("feature_key") REFERENCES "platform_features"("key") ON DELETE RESTRICT ON UPDATE CASCADE;

DROP INDEX "workspace_features_workspace_id_feature_key";

ALTER TABLE "workspace_features" DROP COLUMN "feature";

DROP TYPE "FeatureKey";

CREATE UNIQUE INDEX "workspace_features_workspace_id_feature_key_key" ON "workspace_features"("workspace_id", "feature_key");

CREATE INDEX "workspace_features_feature_key_enabled_idx" ON "workspace_features"("feature_key", "enabled");
