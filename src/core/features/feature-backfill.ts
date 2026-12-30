/**
 * Data-aware backfill of `workspace_features` (docs/feature-control-architecture.md §8).
 *
 * Gives every existing workspace a saved row for each feature its type can
 * use, so turning on feature control never takes away something a workspace
 * is already using:
 *
 *   - a feature with data in the workspace (or a migrated grant, for
 *     TICKETING) is saved ON with source MIGRATION_DATA, and so are its parent
 *     and hard dependencies;
 *   - every other eligible feature gets the platform default for the type,
 *     source DEFAULT.
 *
 * Insert-only and idempotent: an existing row — from the migration, from
 * seeding at creation, or from someone's choice since — is never touched, so
 * re-running changes nothing. Data presence is found with one DISTINCT query
 * per feature for the whole database (never per workspace), and workspaces are
 * written in batches.
 */
import { Prisma, PrismaClient, WorkspaceFeatureSource } from '@prisma/client';
import {
    FEATURE_CATALOG,
    type FeatureKeyId,
    type WorkspaceTypeId,
    defaultEnabledFor,
    getTransitiveDependencies,
    isEligibleForWorkspaceType,
} from './feature-catalog';
import { syncPlatformFeatureCatalog } from './feature-bootstrap.service';

/**
 * For each data-bearing feature, a query that returns the DISTINCT ids of the
 * workspaces holding its data. Each runs once over the whole database.
 */
export const FEATURE_DATA_PRESENCE: Partial<Record<FeatureKeyId, Prisma.Sql>> = {
    OBLIGATIONS: Prisma.sql`SELECT DISTINCT workspace_id FROM cashbook_obligations`,
    'OBLIGATIONS.PEER_LINKS': Prisma.sql`
        SELECT initiator_workspace_id AS workspace_id FROM peer_links
        UNION SELECT counterparty_workspace_id FROM peer_links WHERE counterparty_workspace_id IS NOT NULL`,
    TARGETS: Prisma.sql`SELECT DISTINCT workspace_id FROM targets`,
    GOALS: Prisma.sql`SELECT DISTINCT workspace_id FROM goals`,
    INVOICING: Prisma.sql`SELECT DISTINCT workspace_id FROM invoices`,
    'INVOICING.CATALOG': Prisma.sql`
        SELECT workspace_id FROM products_services
        UNION SELECT workspace_id FROM taxes`,
    INVENTORY: Prisma.sql`SELECT DISTINCT workspace_id FROM inventory_items`,
    'INVENTORY.STOCK_TRANSFERS': Prisma.sql`
        SELECT sender_workspace_id AS workspace_id FROM stock_transfers WHERE sender_workspace_id IS NOT NULL
        UNION SELECT recipient_workspace_id FROM stock_transfers WHERE recipient_workspace_id IS NOT NULL`,
    'INVENTORY.ITEM_RENTALS': Prisma.sql`
        SELECT workspace_id FROM inventory_rentals
        UNION SELECT lender_workspace_id FROM rental_agreements`,
    HOUSING: Prisma.sql`
        SELECT workspace_id FROM housing_properties
        UNION SELECT workspace_id FROM housing_tenancies`,
    PROJECTS_TASKS: Prisma.sql`
        SELECT workspace_id FROM projects
        UNION SELECT workspace_id FROM tasks`,
    'PROJECTS_TASKS.EXPENSE_CLAIMS': Prisma.sql`SELECT DISTINCT workspace_id FROM task_expense_claims`,
    TIME_ATTENDANCE: Prisma.sql`
        SELECT workspace_id FROM work_sessions
        UNION SELECT workspace_id FROM time_entries`,
    'TIME_ATTENDANCE.LEAVE_OVERTIME': Prisma.sql`
        SELECT workspace_id FROM leave_requests
        UNION SELECT workspace_id FROM overtime_requests`,
    TICKETING: Prisma.sql`
        SELECT workspace_id FROM workspace_features
        WHERE feature_key = 'TICKETING' AND enabled = true`,
    'TICKETING.MEMBERSHIPS': Prisma.sql`
        SELECT workspace_id FROM memberships
        UNION SELECT workspace_id FROM membership_tiers`,
    DEVELOPER_API: Prisma.sql`
        SELECT workspace_id FROM api_keys
        UNION SELECT workspace_id FROM cashbooks WHERE book_ref IS NOT NULL`,
    ACCOUNTING: Prisma.sql`
        SELECT workspace_id FROM journal_entries WHERE source_type = 'MANUAL'
        UNION SELECT workspace_id FROM fiscal_periods`,
};

export interface BackfillResult {
    workspaces: number;
    rowsCreated: number;
    /** Rows actually inserted ON because of existing data (the feature or something that needs it). */
    rowsFromData: number;
    platformRowsInserted: number;
}

export async function loadFeatureDataPresence(
    prisma: PrismaClient,
): Promise<Map<FeatureKeyId, Set<string>>> {
    const presence = new Map<FeatureKeyId, Set<string>>();
    const entries = Object.entries(FEATURE_DATA_PRESENCE) as [FeatureKeyId, Prisma.Sql][];
    for (const [key, query] of entries) {
        const rows = await prisma.$queryRaw<Array<{ workspace_id: string | null }>>(query);
        presence.set(key, new Set(rows.flatMap((r) => (r.workspace_id ? [r.workspace_id] : []))));
    }
    return presence;
}

/**
 * The rows one workspace is missing. Pure, so the decision is testable apart
 * from the queries.
 */
export function planWorkspaceBackfill(params: {
    workspaceId: string;
    workspaceType: WorkspaceTypeId;
    existingKeys: ReadonlySet<string>;
    platform: ReadonlyMap<
        string,
        {
            activationMode: string;
            allowPersonal: boolean;
            allowBusiness: boolean;
            defaultPersonal: boolean;
            defaultBusiness: boolean;
        }
    >;
    presence: ReadonlyMap<FeatureKeyId, ReadonlySet<string>>;
}): Prisma.WorkspaceFeatureCreateManyInput[] {
    const { workspaceId, workspaceType, existingKeys, platform, presence } = params;
    const eligible = (key: FeatureKeyId) => {
        const pf = platform.get(key);
        return !!pf && isEligibleForWorkspaceType(pf, workspaceType);
    };

    // Features with data here, plus everything they need to work.
    const fromData = new Set<FeatureKeyId>();
    for (const [key, workspaces] of presence) {
        if (!workspaces.has(workspaceId) || !eligible(key)) continue;
        fromData.add(key);
        for (const dep of getTransitiveDependencies(key)) fromData.add(dep);
    }

    const rows: Prisma.WorkspaceFeatureCreateManyInput[] = [];
    for (const def of FEATURE_CATALOG) {
        if (existingKeys.has(def.key) || !eligible(def.key)) continue;
        const pf = platform.get(def.key)!;
        if (fromData.has(def.key)) {
            rows.push({
                workspaceId,
                featureKey: def.key,
                enabled: true,
                source: WorkspaceFeatureSource.MIGRATION_DATA,
            });
        } else {
            rows.push({
                workspaceId,
                featureKey: def.key,
                enabled:
                    pf.activationMode === 'CORE_LOCKED' || defaultEnabledFor(pf, workspaceType),
                source: WorkspaceFeatureSource.DEFAULT,
            });
        }
    }
    return rows;
}

/**
 * Covers every workspace, deactivated ones included: a workspace that is
 * reactivated later must come back with the modules its data lives in.
 */
export async function backfillWorkspaceFeatures(
    prisma: PrismaClient,
    options: { batchSize?: number; onBatch?: (done: number) => void } = {},
): Promise<BackfillResult> {
    const batchSize = options.batchSize ?? 500;
    const platformRowsInserted = await syncPlatformFeatureCatalog(prisma);
    const platform = new Map(
        (
            await prisma.platformFeature.findMany({
                select: {
                    key: true,
                    activationMode: true,
                    allowPersonal: true,
                    allowBusiness: true,
                    defaultPersonal: true,
                    defaultBusiness: true,
                },
            })
        ).map((p) => [p.key, p]),
    );
    const presence = await loadFeatureDataPresence(prisma);

    const result: BackfillResult = {
        workspaces: 0,
        rowsCreated: 0,
        rowsFromData: 0,
        platformRowsInserted,
    };
    let cursor: string | undefined;
    for (;;) {
        const batch = await prisma.workspace.findMany({
            select: { id: true, type: true, features: { select: { featureKey: true } } },
            orderBy: { id: 'asc' },
            take: batchSize,
            ...(cursor ? { skip: 1, cursor: { id: cursor } } : {}),
        });
        if (batch.length === 0) break;

        const rows = batch.flatMap((w) =>
            planWorkspaceBackfill({
                workspaceId: w.id,
                workspaceType: w.type,
                existingKeys: new Set(w.features.map((f) => f.featureKey)),
                platform,
                presence,
            }),
        );
        // Data-backed rows are inserted on their own so the report counts
        // what was actually written: under a concurrent run, skipDuplicates
        // may drop planned rows that another run inserted first.
        const fromData = rows.filter((r) => r.source === WorkspaceFeatureSource.MIGRATION_DATA);
        const defaults = rows.filter((r) => r.source !== WorkspaceFeatureSource.MIGRATION_DATA);
        for (const [data, isData] of [
            [fromData, true],
            [defaults, false],
        ] as const) {
            if (data.length === 0) continue;
            const { count } = await prisma.workspaceFeature.createMany({
                data,
                skipDuplicates: true,
            });
            result.rowsCreated += count;
            if (isData) result.rowsFromData += count;
        }
        result.workspaces += batch.length;
        options.onBatch?.(result.workspaces);
        cursor = batch[batch.length - 1].id;
    }
    return result;
}
