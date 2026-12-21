-- 0044 — Feature refinements and an account-scoped unique business name.
-- docs/feature-control-architecture.md §2.2, §4.2, §5.3.
--
-- Safe to run on any data: every statement is an UPDATE of known rows, a
-- deterministic rename of duplicates, or an index created IF NOT EXISTS.

-- ─── 1. Platform catalog ────────────────────────────────────────────────────

-- Item rentals and Expense claims become top-level modules. Their keys stay
-- as they are, so saved workspace rows, audit history and API clients keep
-- working; they still require Inventory / Projects & tasks (+ Receivables &
-- payables) through the catalog's hard dependencies.
UPDATE "platform_features"
SET "parent_key" = NULL, "updated_at" = CURRENT_TIMESTAMP
WHERE "key" IN ('INVENTORY.ITEM_RENTALS', 'PROJECTS_TASKS.EXPENSE_CLAIMS')
  AND "parent_key" IS NOT NULL;

-- Invoicing and Accounting become optional for business workspaces too
-- (off by default, like every module other than Cashbooks, Receivables &
-- payables and Targets). Only these two defaults change: 0043 already
-- seeded the rest this way, and a default a platform admin has since
-- changed on purpose is left alone. Existing workspaces keep their saved
-- rows, so a business with Invoicing on keeps it.
UPDATE "platform_features"
SET "default_business" = false, "updated_at" = CURRENT_TIMESTAMP
WHERE "key" IN ('INVOICING', 'ACCOUNTING');

-- The 7 internal sub-features default ON wherever their type is eligible.
UPDATE "platform_features"
SET "default_personal" = "allow_personal", "default_business" = "allow_business",
    "updated_at" = CURRENT_TIMESTAMP
WHERE "key" IN (
    'CASHBOOKS.SHARED_ENTRIES', 'CASHBOOKS.RECEIPTS', 'OBLIGATIONS.PEER_LINKS',
    'INVOICING.CATALOG', 'INVENTORY.STOCK_TRANSFERS',
    'TIME_ATTENDANCE.LEAVE_OVERTIME', 'TICKETING.MEMBERSHIPS'
);

-- ─── 2. Sub-feature saved state ─────────────────────────────────────────────

-- Sub-features are managed by InChange from now on: a workspace can no
-- longer switch one. A sub-feature a workspace had saved OFF (unticked in
-- the old wizard, switched off in Settings, or rewritten when its parent
-- went off) would otherwise be stuck off with nobody able to turn it back
-- on, so it returns to its default ON. Platform overrides are untouched —
-- a FORCE_DISABLE still keeps it off — and a superadmin's own preview
-- choice (ADMIN_PREVIEW_TOGGLE) is left as it was.
UPDATE "workspace_features"
SET "enabled" = true, "disabled_at" = NULL, "updated_at" = CURRENT_TIMESTAMP
WHERE "feature_key" IN (
    'CASHBOOKS.SHARED_ENTRIES', 'CASHBOOKS.RECEIPTS', 'OBLIGATIONS.PEER_LINKS',
    'INVOICING.CATALOG', 'INVENTORY.STOCK_TRANSFERS',
    'TIME_ATTENDANCE.LEAVE_OVERTIME', 'TICKETING.MEMBERSHIPS'
)
  AND "enabled" = false
  AND "source" <> 'ADMIN_PREVIEW_TOGGLE';

-- ─── 3. One active business name per owner ──────────────────────────────────

-- Names are compared trimmed, with runs of whitespace collapsed, ignoring
-- case. Any existing duplicates among an owner's ACTIVE business workspaces
-- are renamed first so the index below can never fail on existing data: the
-- oldest keeps its name, later ones get " (2)", " (3)", ... in creation
-- order, skipping any suffix that is itself taken. Each rename is audited.
DO $$
DECLARE
    dup RECORD;
    n INTEGER;
    base TEXT;
    candidate TEXT;
BEGIN
    FOR dup IN
        SELECT id, owner_id, name, rn
        FROM (
            SELECT
                w.id,
                w.owner_id,
                w.name,
                w.created_at,
                row_number() OVER (
                    PARTITION BY w.owner_id, lower(btrim(regexp_replace(w.name, '\s+', ' ', 'g')))
                    ORDER BY w.created_at, w.id
                ) AS rn
            FROM "workspaces" w
            WHERE w.type = 'BUSINESS' AND w.is_active = true
        ) ranked
        WHERE rn > 1
        ORDER BY owner_id, created_at, id
    LOOP
        base := btrim(regexp_replace(dup.name, '\s+', ' ', 'g'));
        n := dup.rn;
        candidate := base || ' (' || n || ')';
        WHILE EXISTS (
            SELECT 1
            FROM "workspaces" o
            WHERE o.owner_id = dup.owner_id
              AND o.type = 'BUSINESS'
              AND o.is_active = true
              AND o.id <> dup.id
              AND lower(btrim(regexp_replace(o.name, '\s+', ' ', 'g'))) = lower(candidate)
        ) LOOP
            n := n + 1;
            candidate := base || ' (' || n || ')';
        END LOOP;

        UPDATE "workspaces" SET "name" = candidate, "updated_at" = CURRENT_TIMESTAMP WHERE id = dup.id;

        INSERT INTO "audit_logs" ("id", "user_id", "workspace_id", "action", "resource", "resource_id", "details", "created_at")
        VALUES (
            gen_random_uuid(), NULL, dup.id, 'WORKSPACE_UPDATED', 'workspace', dup.id::text,
            jsonb_build_object(
                'name', candidate,
                'previousName', dup.name,
                'reason', 'DUPLICATE_BUSINESS_NAME_MIGRATION'
            ),
            CURRENT_TIMESTAMP
        );
    END LOOP;
END $$;

-- Deleted (inactive) workspaces do not hold a name, and personal workspaces
-- are not covered. Not expressible in schema.prisma (expression + partial):
-- documented on the Workspace model.
CREATE UNIQUE INDEX IF NOT EXISTS "workspaces_owner_business_name_active_key"
    ON "workspaces" ("owner_id", lower(btrim(regexp_replace("name", '\s+', ' ', 'g'))))
    WHERE "type" = 'BUSINESS' AND "is_active" = true;
