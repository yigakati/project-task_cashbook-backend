/**
 * Turning a resolved feature into an allow/deny decision (docs §5.5).
 *
 * Route guards (`requireFeature`), cross-service write guards (§7.2) and the
 * ticketing guard all decide here, so a blocked feature is answered the same
 * way everywhere:
 *
 *   - 404 when a regular user hits a feature they must not learn exists
 *     (`PLATFORM_HIDDEN`, `PLATFORM_BETA_RESTRICTED`, `ADMIN_GRANT_REQUIRED`,
 *     on the feature itself or on an ancestor it inherits the block from);
 *   - otherwise 403 `FEATURE_DISABLED` with `{ feature, reason, statusMessage }`.
 *
 * Express-free on purpose: services call it with a transaction client.
 */
import { container } from 'tsyringe';
import { Prisma, PrismaClient } from '@prisma/client';
import { AppError, FeatureDisabledError, NotFoundError } from '../errors/AppError';
import { type FeatureKeyId, getFeatureDefinition } from './feature-catalog';
import {
    type FeatureActor,
    type FeatureBlockReason,
    type ResolvedFeature,
    type ResolvedFeatureMap,
    featureBlockPhrase,
} from './feature-resolution';
import { FeatureResolverService, type FeatureResolutionMemo } from './feature-resolver.service';

type DbClient = PrismaClient | Prisma.TransactionClient;

/** Blocks a regular user is never told about: the answer is a plain 404. */
export const PROBE_HIDDEN_REASONS: ReadonlySet<FeatureBlockReason> = new Set<FeatureBlockReason>([
    'PLATFORM_HIDDEN',
    'PLATFORM_BETA_RESTRICTED',
    'ADMIN_GRANT_REQUIRED',
]);

/**
 * Blocks that resolve differently for a superadmin (their explicit opt-in
 * preview, docs §4.2 cases B–E). Only these are worth a superadmin lookup.
 */
const ADMIN_SENSITIVE_REASONS: ReadonlySet<FeatureBlockReason> = new Set<FeatureBlockReason>([
    'PLATFORM_HIDDEN',
    'PLATFORM_BETA_RESTRICTED',
    'PLATFORM_COMING_SOON',
    'PLATFORM_ROLLED_BACK',
    'ADMIN_GRANT_REQUIRED',
]);

/**
 * The block that actually stops this feature: walks up disabled parents
 * (`PARENT_DISABLED`) and disabled hard dependencies (`DEPENDENCY_DISABLED`)
 * to the root cause (e.g. OBLIGATIONS force-disabled underneath INVOICING.CATALOG).
 */
export function rootBlock(
    map: ResolvedFeatureMap,
    key: FeatureKeyId,
): { key: FeatureKeyId; feature: ResolvedFeature } {
    let current: FeatureKeyId = key;
    const visited = new Set<FeatureKeyId>();
    for (;;) {
        visited.add(current);
        const feature = map[current];
        const def = getFeatureDefinition(current);
        if (feature?.reason === 'PARENT_DISABLED' && def.parentKey && !visited.has(def.parentKey)) {
            current = def.parentKey;
            continue;
        }
        if (feature?.reason === 'DEPENDENCY_DISABLED') {
            const blockedDep = def.requires.find(
                (req) => req !== def.parentKey && map[req]?.enabled !== true && !visited.has(req),
            );
            if (blockedDep) {
                current = blockedDep;
                continue;
            }
        }
        return { key: current, feature };
    }
}

/** The error for a feature that `map` (resolved for `actor`) shows as not enabled. */
export function featureBlockedError(
    map: ResolvedFeatureMap,
    key: FeatureKeyId,
    actor: FeatureActor,
): AppError {
    const feature = map[key];
    const root = rootBlock(map, key);
    const rootReason = root.feature?.reason ?? 'WORKSPACE_DISABLED';
    const label = getFeatureDefinition(key).label;

    if (!actor.isSuperAdmin && PROBE_HIDDEN_REASONS.has(rootReason)) {
        return new NotFoundError(label);
    }

    const what = featureBlockPhrase(rootReason);
    const message =
        root.key === key
            ? `${label} ${what}.`
            : `${label} cannot be used because ${getFeatureDefinition(root.key).label} ${what}.`;
    return new FeatureDisabledError(message, {
        feature: key,
        reason: feature?.reason ?? rootReason,
        statusMessage: root.feature?.statusMessage ?? feature?.statusMessage ?? null,
    });
}

function resolver(): FeatureResolverService {
    return container.resolve(FeatureResolverService);
}

/** isSuperAdmin && isActive, read from the database (never from a JWT claim). */
export async function isVerifiedSuperAdmin(db: DbClient, userId: string): Promise<boolean> {
    const user = await db.user.findUnique({
        where: { id: userId },
        select: { isSuperAdmin: true, isActive: true },
    });
    return Boolean(user?.isSuperAdmin && user.isActive);
}

export interface FeatureCheckOptions {
    /** Defaults to the app's Prisma client; pass the transaction client inside one. */
    db?: DbClient;
    memo?: FeatureResolutionMemo;
}

export interface FeatureCheckResult {
    enabled: boolean;
    map: ResolvedFeatureMap;
    actor: FeatureActor;
}

/**
 * Whether `key` is active in a workspace for a caller known only by id
 * (services, which are not handed the request).
 *
 * Resolves as a regular user first, which is the answer for almost everyone
 * at no extra cost. Only when the block is one a superadmin would see through
 * is the user looked up, so a superadmin's opt-in preview behaves the same
 * in a service as at the route guard. A null `userId` is a system actor.
 */
export async function checkWorkspaceFeature(
    workspaceId: string,
    key: FeatureKeyId,
    who: string | FeatureActor | null,
    options: FeatureCheckOptions = {},
): Promise<FeatureCheckResult> {
    const r = resolver();
    const db = options.db;

    if (who !== null && typeof who === 'object') {
        const map = await r.resolveWorkspaceFeatures(workspaceId, who, db, options.memo);
        return { enabled: map[key].enabled, map, actor: who };
    }

    const plain: FeatureActor = { userId: who, isSuperAdmin: false };
    const map = await r.resolveWorkspaceFeatures(workspaceId, plain, db, options.memo);
    if (map[key].enabled || who === null) return { enabled: map[key].enabled, map, actor: plain };

    const rootReason = rootBlock(map, key).feature?.reason;
    if (!rootReason || !ADMIN_SENSITIVE_REASONS.has(rootReason)) {
        return { enabled: false, map, actor: plain };
    }
    if (!(await isVerifiedSuperAdmin(db ?? container.resolve<PrismaClient>('PrismaClient'), who))) {
        return { enabled: false, map, actor: plain };
    }
    const admin: FeatureActor = { userId: who, isSuperAdmin: true };
    const adminMap = await r.resolveWorkspaceFeatures(workspaceId, admin, db, options.memo);
    return { enabled: adminMap[key].enabled, map: adminMap, actor: admin };
}

/** `checkWorkspaceFeature`, throwing the standard 403/404 when the feature is off. */
export async function assertWorkspaceFeature(
    workspaceId: string,
    key: FeatureKeyId,
    who: string | FeatureActor | null,
    options: FeatureCheckOptions = {},
): Promise<void> {
    const result = await checkWorkspaceFeature(workspaceId, key, who, options);
    if (!result.enabled) throw featureBlockedError(result.map, key, result.actor);
}

/**
 * For something one person does that writes into ANOTHER party's workspace:
 * accepting a loan or a rental contract puts it on the proposer's books too,
 * so the proposer must still have the feature.
 *
 * `message` speaks to the person acting. Their own workspace has nothing to do
 * with it, and why the other party lost the feature is not theirs to know, so
 * the actual reason is not passed on.
 */
export async function assertCounterpartyFeature(
    counterparty: { workspaceId: string; userId: string },
    key: FeatureKeyId,
    message: string,
    db: DbClient,
): Promise<void> {
    const { enabled } = await checkWorkspaceFeature(counterparty.workspaceId, key, counterparty.userId, { db });
    if (enabled) return;
    throw new FeatureDisabledError(message, { feature: key, reason: 'WORKSPACE_DISABLED', statusMessage: null });
}

/**
 * Whether a feature is globally withdrawn (HIDDEN or ROLLED_BACK) for this caller.
 */
export async function isGloballyWithdrawn(
    key: FeatureKeyId,
    who: FeatureActor | string,
    db?: DbClient,
): Promise<boolean> {
    const actor: FeatureActor = typeof who === 'string' ? { userId: who, isSuperAdmin: false } : who;
    const block = await resolver().globalWithdrawal(key, actor, db);
    if (!block) return false;
    if (typeof who === 'string' && (await isVerifiedSuperAdmin(db ?? container.resolve<PrismaClient>('PrismaClient'), who))) {
        return false;
    }
    return true;
}

/**
 * Throw if a feature is globally withdrawn for this caller — person-scoped
 * routes (tenant portal, shared-entry inbox, peer-link inbox, agreements)
 * that answer to the platform kill-switch rather than any workspace toggle.
 */
export async function assertNotGloballyWithdrawn(
    key: FeatureKeyId,
    /**
     * A verified actor, or a bare userId: then the superadmin flag is read
     * from the database only once the feature is found withdrawn, so normal
     * traffic pays nothing for the preview.
     */
    who: FeatureActor | string,
    db?: DbClient,
): Promise<void> {
    const actor: FeatureActor = typeof who === 'string' ? { userId: who, isSuperAdmin: false } : who;
    const block = await resolver().globalWithdrawal(key, actor, db);
    if (!block) return;
    if (typeof who === 'string' && (await isVerifiedSuperAdmin(db ?? container.resolve<PrismaClient>('PrismaClient'), who))) return;
    const label = getFeatureDefinition(key).label;
    if (block.lifecycle === 'HIDDEN') throw new NotFoundError(label);
    throw new FeatureDisabledError(`${label} is temporarily unavailable.`, {
        feature: key,
        reason: 'PLATFORM_ROLLED_BACK',
        statusMessage: block.statusMessage,
    });
}

/**
 * Background jobs: keep only the items whose workspace has `key` active,
 * resolved as a system actor (no superadmin previews) in one batch. Skipped
 * items are left untouched — re-enabling the feature resumes the job where
 * it stopped (docs §7.2).
 */
export async function keepWhereFeatureEnabled<T>(
    key: FeatureKeyId,
    items: readonly T[],
    workspaceIdOf: (item: T) => string,
    db?: DbClient,
): Promise<T[]> {
    if (items.length === 0) return [];
    const enabled = await resolver().enabledWorkspaceIds(key, items.map(workspaceIdOf), db);
    return items.filter((item) => enabled.has(workspaceIdOf(item)));
}
