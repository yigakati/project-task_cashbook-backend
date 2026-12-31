-- Migration: custom goal categories (docs/goals-architecture.md §1)
--
-- A goal's category becomes the words people use for it, up to 60 characters,
-- instead of one of seven fixed values. Every existing goal keeps its
-- category, written in words.

-- The old default is a value of the type that is about to go.
ALTER TABLE "goals" ALTER COLUMN "category" DROP DEFAULT;

-- No ELSE: a value missing from this list would be NULL, which the column
-- refuses, so the migration would stop rather than lose it.
ALTER TABLE "goals" ALTER COLUMN "category" TYPE VARCHAR(60) USING CASE "category"::text
    WHEN 'SAVINGS'  THEN 'Savings'
    WHEN 'PURCHASE' THEN 'Purchase'
    WHEN 'BUSINESS' THEN 'Business'
    WHEN 'HEALTH'   THEN 'Health'
    WHEN 'LEARNING' THEN 'Learning'
    WHEN 'PERSONAL' THEN 'Personal'
    WHEN 'CUSTOM'   THEN 'Other'
END;

ALTER TABLE "goals" ALTER COLUMN "category" SET DEFAULT 'Other';

DROP TYPE "GoalCategory";

-- Categories are matched whatever their case. Prisma cannot express an index
-- on LOWER(), so it is only here.
CREATE INDEX "goals_workspace_id_lower_category_idx" ON "goals" ("workspace_id", LOWER("category"));
