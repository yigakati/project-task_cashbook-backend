import { Prisma, PrismaClient } from '@prisma/client';
import { AppError } from '../errors/AppError';
import type { FeatureKeyId } from '../features/feature-catalog';

type DbClient = PrismaClient | Prisma.TransactionClient;

/**
 * Whether a workspace's own saved row turns a feature on: its `enabled` flag,
 * unless a superadmin has forced it either way. Rows are no longer deleted to
 * disable a feature, so presence alone is not the grant any more.
 *
 * This is only the row-level answer. Platform lifecycle, workspace type,
 * parent features and plan are layered on top by FeatureResolverService.
 */
export function isWorkspaceFeatureRowOn(
    row: { enabled: boolean; adminOverride: string } | null | undefined,
): boolean {
    if (!row) return false;
    if (row.adminOverride === 'FORCE_DISABLE') return false;
    if (row.adminOverride === 'FORCE_ENABLE') return true;
    return row.enabled;
}

/** Whether the workspace's saved state has a module switched on. */
export async function isFeatureEnabled(
    db: DbClient,
    workspaceId: string,
    feature: FeatureKeyId,
): Promise<boolean> {
    const row = await db.workspaceFeature.findUnique({
        where: { workspaceId_featureKey: { workspaceId, featureKey: feature } },
        select: { enabled: true, adminOverride: true },
    });
    return isWorkspaceFeatureRowOn(row);
}

/**
 * Refuse an action that needs a granted feature.
 *
 * Checked on the server and not merely hidden in the UI: a hidden button is a
 * courtesy, not a restriction, and these endpoints are reachable directly.
 */
export async function assertFeatureEnabled(
    db: DbClient,
    workspaceId: string,
    feature: FeatureKeyId,
    message: string,
): Promise<void> {
    if (!(await isFeatureEnabled(db, workspaceId, feature))) {
        throw new AppError(message, 403, 'FEATURE_NOT_ENABLED');
    }
}

/** What a caller needs from a workspace_features row to build the legacy list. */
export const LEGACY_FEATURE_SELECT = {
    featureKey: true,
    enabledAt: true,
    enabled: true,
    adminOverride: true,
} as const;

/**
 * The pre-Phase-1 `features: { feature, enabledAt }[]` shape the clients
 * already read: only the features that are on, now that rows also exist for
 * features that are off.
 *
 * - With `resolved` (the caller's resolved map): a feature is listed only if
 *   it is active for THAT caller, so the legacy list can never disagree with
 *   `resolvedFeatures` — no HIDDEN preview leaking to staff, no ROLLED_BACK
 *   module, no sub-feature whose parent is off. Use this for anything a
 *   workspace member's client reads.
 * - Without it: the workspace's saved state only. For the platform console,
 *   where a superadmin manages grants rather than uses them.
 */
export function toLegacyFeatureList(
    rows: Array<{ featureKey: string; enabledAt: Date; enabled: boolean; adminOverride: string }>,
    resolved?: Partial<Record<string, { enabled: boolean }>>,
): Array<{ feature: string; enabledAt: Date }> {
    return rows
        .filter((r) => (resolved ? resolved[r.featureKey]?.enabled === true : isWorkspaceFeatureRowOn(r)))
        .map((r) => ({ feature: r.featureKey, enabledAt: r.enabledAt }));
}
