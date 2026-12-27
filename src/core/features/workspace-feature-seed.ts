import { Prisma, PrismaClient, WorkspaceFeatureSource } from '@prisma/client';
import {
    FEATURE_CATALOG,
    type FeatureKeyId,
    type WorkspaceTypeId,
    defaultEnabledFor,
    getTransitiveDependencies,
    isEligibleForWorkspaceType,
} from './feature-catalog';

type DbClient = PrismaClient | Prisma.TransactionClient;

const PLATFORM_DEFAULTS_SELECT = {
    key: true,
    activationMode: true,
    allowPersonal: true,
    allowBusiness: true,
    defaultPersonal: true,
    defaultBusiness: true,
} as const;

/**
 * Give a new workspace its saved feature state: one row per feature its type
 * may use, set to the platform default for that type (as an admin last left
 * it in `platform_features`, not the code catalog). Sub-features keep their
 * own default; whether they are active is still decided by the parent.
 *
 * Call inside the transaction that creates the workspace. Idempotent: rows
 * that already exist are left alone.
 */
export async function seedDefaultWorkspaceFeatures(
    tx: DbClient,
    workspaceId: string,
    workspaceType: WorkspaceTypeId,
): Promise<number> {
    const platform = await tx.platformFeature.findMany({ select: PLATFORM_DEFAULTS_SELECT });
    const byKey = new Map(platform.map((p) => [p.key, p]));

    const data: Prisma.WorkspaceFeatureCreateManyInput[] = [];
    for (const def of FEATURE_CATALOG) {
        const pf = byKey.get(def.key);
        if (!pf || !isEligibleForWorkspaceType(pf, workspaceType)) continue;
        data.push({
            workspaceId,
            featureKey: def.key,
            enabled: pf.activationMode === 'CORE_LOCKED' || defaultEnabledFor(pf, workspaceType),
            source: WorkspaceFeatureSource.DEFAULT,
        });
    }
    if (data.length === 0) return 0;
    const { count } = await tx.workspaceFeature.createMany({ data, skipDuplicates: true });
    return count;
}

/**
 * Switch features on for a workspace, with everything they need (parent and
 * hard dependencies) — e.g. for the store-review demo workspaces, which must
 * show every module they demonstrate. Features the workspace type cannot use
 * are skipped. Never touches `adminOverride`.
 */
export async function enableWorkspaceFeatures(
    tx: DbClient,
    workspaceId: string,
    workspaceType: WorkspaceTypeId,
    keys: FeatureKeyId[],
    options: { source: WorkspaceFeatureSource; actorId?: string | null },
): Promise<void> {
    const requested = new Set(keys);
    const wanted = new Set<FeatureKeyId>();
    for (const key of keys) {
        wanted.add(key);
        for (const dep of getTransitiveDependencies(key)) wanted.add(dep);
    }
    const platform = await tx.platformFeature.findMany({
        where: { key: { in: [...wanted] } },
        select: PLATFORM_DEFAULTS_SELECT,
    });
    for (const pf of platform) {
        if (!isEligibleForWorkspaceType(pf, workspaceType)) continue;
        const source = requested.has(pf.key as FeatureKeyId)
            ? options.source
            : WorkspaceFeatureSource.DEPENDENCY_AUTO;
        const where = { workspaceId, featureKey: pf.key };
        // Already on keeps its row, provenance included; off turns on; absent is created.
        await tx.workspaceFeature.updateMany({
            where: { ...where, enabled: false },
            data: { enabled: true, source, disabledAt: null, updatedById: options.actorId ?? null },
        });
        await tx.workspaceFeature.createMany({
            data: [
                {
                    ...where,
                    enabled: true,
                    source,
                    enabledById: options.actorId ?? null,
                    updatedById: options.actorId ?? null,
                },
            ],
            skipDuplicates: true,
        });
    }
}
