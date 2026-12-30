-- Migration: goals (docs/goals-architecture.md)
--
-- What somebody wants to get done, measured one of three ways: by the
-- target(s) linked to it, by a number of its own, or by a checklist.
--
--   1. goals, goal_milestones and goal_check_ins
--   2. targets.goal_id, so a target can say which goal it measures
--   3. notification types for "deadline soon" and "achieved"
--   4. the GOALS row in the platform feature catalog
--
-- Additive only: no existing row changes, and every existing target stays
-- standalone (goal_id NULL).

-- ─── 1. Goals ───────────────────────────────────────────────────────────────
CREATE TYPE "GoalCategory" AS ENUM ('PURCHASE', 'SAVINGS', 'BUSINESS', 'HEALTH', 'LEARNING', 'PERSONAL', 'CUSTOM');
CREATE TYPE "GoalTrackingMode" AS ENUM ('FINANCIAL', 'METRIC', 'MILESTONE');
CREATE TYPE "GoalStatus" AS ENUM ('ACTIVE', 'PAUSED', 'COMPLETED', 'ARCHIVED');
CREATE TYPE "GoalMetricDirection" AS ENUM ('INCREASE', 'DECREASE');
CREATE TYPE "GoalCheckInKind" AS ENUM ('ADDITION', 'REDUCTION');

CREATE TABLE "goals" (
    "id"                        UUID NOT NULL,
    "workspace_id"              UUID NOT NULL,
    "title"                     TEXT NOT NULL,
    "description"               TEXT,
    "category"                  "GoalCategory" NOT NULL DEFAULT 'CUSTOM',
    "tracking_mode"             "GoalTrackingMode" NOT NULL,
    "status"                    "GoalStatus" NOT NULL DEFAULT 'ACTIVE',
    "start_date"                DATE NOT NULL,
    "target_date"               DATE,
    "why"                       TEXT,
    "obstacle"                  TEXT,
    "obstacle_plan"             TEXT,
    "assignee_id"               UUID,
    "primary_target_id"         UUID,
    "linked_project_id"         UUID,
    "metric_unit"               TEXT,
    "metric_start_value"        DECIMAL(20,4),
    "metric_target_value"       DECIMAL(20,4),
    "metric_direction"          "GoalMetricDirection" NOT NULL DEFAULT 'INCREASE',
    "alerts_enabled"            BOOLEAN NOT NULL DEFAULT true,
    "email_alerts"              BOOLEAN NOT NULL DEFAULT false,
    "achieved_at"               TIMESTAMP(3),
    "deadline_soon_notified_at" TIMESTAMP(3),
    "archived_at"               TIMESTAMP(3),
    "archived_from_status"      "GoalStatus",
    "created_by_id"             UUID NOT NULL,
    "created_at"                TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at"                TIMESTAMP(3) NOT NULL,

    CONSTRAINT "goals_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "goals_period_ordered" CHECK ("target_date" IS NULL OR "target_date" >= "start_date"),
    -- A financial goal is measured by a target, and a target always has an end.
    CONSTRAINT "goals_financial_has_target_date" CHECK ("tracking_mode" <> 'FINANCIAL' OR "target_date" IS NOT NULL),
    -- A metric goal can always be measured: a unit, a start, and somewhere
    -- different to get to. Spelt out with IS NOT NULL because a CHECK passes
    -- on NULL.
    CONSTRAINT "goals_metric_complete" CHECK (
        "tracking_mode" <> 'METRIC'
        OR (
            "metric_unit" IS NOT NULL
            AND "metric_start_value" IS NOT NULL
            AND "metric_target_value" IS NOT NULL
            AND "metric_target_value" <> "metric_start_value"
        )
    ),
    -- The direction can never disagree with the two values.
    CONSTRAINT "goals_metric_direction_matches" CHECK (
        "tracking_mode" <> 'METRIC'
        OR (("metric_direction" = 'INCREASE') = ("metric_target_value" > "metric_start_value"))
    ),
    -- Archived is one fact kept in two columns; they always agree.
    CONSTRAINT "goals_archived_consistent" CHECK (
        ("status" = 'ARCHIVED') = ("archived_at" IS NOT NULL)
        AND ("archived_from_status" IS NULL OR ("status" = 'ARCHIVED' AND "archived_from_status" <> 'ARCHIVED'))
    )
);

CREATE UNIQUE INDEX "goals_primary_target_id_key" ON "goals"("primary_target_id");
CREATE INDEX "goals_workspace_id_status_idx" ON "goals"("workspace_id", "status");
CREATE INDEX "goals_assignee_id_idx" ON "goals"("assignee_id");
CREATE INDEX "goals_linked_project_id_idx" ON "goals"("linked_project_id");
CREATE INDEX "goals_status_target_date_idx" ON "goals"("status", "target_date");

CREATE TABLE "goal_milestones" (
    "id"                     UUID NOT NULL,
    "goal_id"                UUID NOT NULL,
    "title"                  TEXT NOT NULL,
    "sort_order"             INTEGER NOT NULL,
    "auto_threshold_percent" INTEGER,
    "completed_at"           TIMESTAMP(3),
    "completed_by_id"        UUID,
    "created_at"             TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at"             TIMESTAMP(3) NOT NULL,

    CONSTRAINT "goal_milestones_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "goal_milestones_threshold_valid" CHECK (
        "auto_threshold_percent" IS NULL OR "auto_threshold_percent" BETWEEN 1 AND 100
    )
);

-- One checkpoint per percentage, however many requests ask for the quartiles
-- at once. Ordinary steps have no threshold, and NULLs stay distinct.
CREATE UNIQUE INDEX "goal_milestones_goal_id_auto_threshold_percent_key" ON "goal_milestones"("goal_id", "auto_threshold_percent");
CREATE INDEX "goal_milestones_goal_id_sort_order_idx" ON "goal_milestones"("goal_id", "sort_order");
CREATE INDEX "goal_milestones_completed_by_id_idx" ON "goal_milestones"("completed_by_id");

CREATE TABLE "goal_check_ins" (
    "id"             UUID NOT NULL,
    "goal_id"        UUID NOT NULL,
    "date"           DATE NOT NULL,
    "kind"           "GoalCheckInKind" NOT NULL DEFAULT 'ADDITION',
    "value"          DECIMAL(20,4) NOT NULL,
    "note"           VARCHAR(280),
    "recorded_by_id" UUID NOT NULL,
    "created_at"     TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at"     TIMESTAMP(3) NOT NULL,

    CONSTRAINT "goal_check_ins_pkey" PRIMARY KEY ("id"),
    -- The kind carries the sign; the value is always positive.
    CONSTRAINT "goal_check_ins_value_positive" CHECK ("value" > 0)
);

CREATE INDEX "goal_check_ins_goal_id_date_idx" ON "goal_check_ins"("goal_id", "date");
CREATE INDEX "goal_check_ins_recorded_by_id_idx" ON "goal_check_ins"("recorded_by_id");

-- ─── 2. Which goal a target measures ────────────────────────────────────────
ALTER TABLE "targets" ADD COLUMN "goal_id" UUID;
CREATE INDEX "targets_goal_id_idx" ON "targets"("goal_id");

-- goals and targets point at each other. Both sides SET NULL, so deleting
-- either one never takes the other, or a target's recorded money, with it.
ALTER TABLE "targets"
    ADD CONSTRAINT "targets_goal_id_fkey"
    FOREIGN KEY ("goal_id") REFERENCES "goals"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "goals"
    ADD CONSTRAINT "goals_workspace_id_fkey"
    FOREIGN KEY ("workspace_id") REFERENCES "workspaces"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "goals"
    ADD CONSTRAINT "goals_assignee_id_fkey"
    FOREIGN KEY ("assignee_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "goals"
    ADD CONSTRAINT "goals_created_by_id_fkey"
    FOREIGN KEY ("created_by_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "goals"
    ADD CONSTRAINT "goals_primary_target_id_fkey"
    FOREIGN KEY ("primary_target_id") REFERENCES "targets"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "goals"
    ADD CONSTRAINT "goals_linked_project_id_fkey"
    FOREIGN KEY ("linked_project_id") REFERENCES "projects"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "goal_milestones"
    ADD CONSTRAINT "goal_milestones_goal_id_fkey"
    FOREIGN KEY ("goal_id") REFERENCES "goals"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "goal_milestones"
    ADD CONSTRAINT "goal_milestones_completed_by_id_fkey"
    FOREIGN KEY ("completed_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "goal_check_ins"
    ADD CONSTRAINT "goal_check_ins_goal_id_fkey"
    FOREIGN KEY ("goal_id") REFERENCES "goals"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "goal_check_ins"
    ADD CONSTRAINT "goal_check_ins_recorded_by_id_fkey"
    FOREIGN KEY ("recorded_by_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- ─── 3. Notifications ───────────────────────────────────────────────────────
ALTER TYPE "NotificationType" ADD VALUE IF NOT EXISTS 'GOAL_DEADLINE_SOON';
ALTER TYPE "NotificationType" ADD VALUE IF NOT EXISTS 'GOAL_ACHIEVED';
ALTER TYPE "NotificationEntityType" ADD VALUE IF NOT EXISTS 'GOAL';

-- ─── 4. Platform feature ────────────────────────────────────────────────────
-- Included by default and locked ON for both workspace types, like TARGETS
-- (docs/feature-control-architecture.md §2.5). A published default resolves
-- to ON without a workspace_features row, so existing workspaces need none.
INSERT INTO "platform_features" ("key", "parent_key", "lifecycle", "activation_mode", "allow_personal", "allow_business", "default_personal", "default_business", "published_at", "updated_at") VALUES
    ('GOALS', NULL, 'PUBLISHED', 'SELF_SERVE', true, true, true, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
ON CONFLICT ("key") DO NOTHING;
