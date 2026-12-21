import { inject, injectable } from 'tsyringe';
import { Prisma, PrismaClient, WorkspaceType } from '@prisma/client';
import type Redis from 'ioredis';
import { config } from '../../config';
import { peekRedisClient } from '../../config/redis';
import { logger } from '../../utils/logger';
import { NotFoundError } from '../errors/AppError';
import { isInForce } from '../billing/entitlements';
import {
    type FeatureKeyId,
    getFeatureDefinition,
    getTransitiveDependencies,
} from './feature-catalog';
import {
    type FeatureActor,
    type PlanId,
    type PlatformFeatureConfig,
    type ResolvedFeature,
    type ResolvedFeatureMap,
    type WorkspaceFeatureConfig,
    SYSTEM_ACTOR,
    TtlCache,
    anyPlanGated,
    resolveFeatureSet,
} from './feature-resolution';

type DbClient = PrismaClient | Prisma.TransactionClient;

export const PLATFORM_FEATURE_CACHE_TTL_MS = 30_000;
export const PLATFORM_FEATURE_INVALIDATE_CHANNEL = 'inchange:platform-features:invalidate';

/** What a workspace needs to be resolved without another query of its own. */
export interface ResolvableWorkspace {
    id: string;
    type: WorkspaceType | 'PERSONAL' | 'BUSINESS';
    ownerId: string;
    features: WorkspaceFeatureConfig[];
}

/**
 * Per-request memo of resolved sets, keyed by workspace and caller, so a
 * middleware and the service behind it never resolve the same workspace twice
 * in one request. Create one per request (or use `requestFeatureMemo(req)`).
 */
export type FeatureResolutionMemo = Map<string, Promise<ResolvedFeatureMap>>;

export function createFeatureMemo(): FeatureResolutionMemo {
    return new Map();
}

const REQUEST_MEMOS = new WeakMap<object, FeatureResolutionMemo>();

/** The memo bound to one request object; it is collected with the request. */
export function requestFeatureMemo(req: object): FeatureResolutionMemo {
    let memo = REQUEST_MEMOS.get(req);
    if (!memo) {
        memo = createFeatureMemo();
        REQUEST_MEMOS.set(req, memo);
    }
    return memo;
}

const PLATFORM_SELECT = {
    key: true,
    parentKey: true,
    lifecycle: true,
    activationMode: true,
    allowPersonal: true,
    allowBusiness: true,
    defaultPersonal: true,
    defaultBusiness: true,
    minPlan: true,
    statusMessage: true,
} as const;

export const WORKSPACE_FEATURE_RESOLVE_SELECT = {
    featureKey: true,
    enabled: true,
    source: true,
    adminOverride: true,
} as const;

/**
 * The one place feature availability is decided (docs §4): every route guard,
 * cross-service check, scheduler and hydration call goes through here.
 *
 * Registered as a singleton so the 30-second platform cache is shared by the
 * whole process; other pods are told to drop theirs over Redis pub/sub, and if
 * Redis is down the TTL alone bounds how stale a pod can be.
 */
@injectable()
export class FeatureResolverService {
    private readonly platformCache = new TtlCache<Map<string, PlatformFeatureConfig>>(
        PLATFORM_FEATURE_CACHE_TTL_MS,
    );
    private inflight: Promise<Map<string, PlatformFeatureConfig>> | null = null;
    private subscriber: Redis | null = null;

    constructor(@inject('PrismaClient') private prisma: PrismaClient) {}

    // ─── Platform catalog cache ─────────────────────────

    /**
     * The platform rows, from the shared cache when it is fresh.
     *
     * Only the app's own client ever fills the cache. A transaction client
     * may use a fresh cache (no staler than any other request), but on a miss
     * it reads through itself and keeps the result to itself: rows it reads
     * could be its own uncommitted writes, and must not outlive a rollback in
     * a process-wide cache. Whoever writes `platform_features` resolves after
     * committing, then calls `invalidatePlatformFeatureCache()`.
     */
    async getPlatformFeatures(
        db: DbClient = this.prisma,
    ): Promise<Map<string, PlatformFeatureConfig>> {
        const cached = this.platformCache.get();
        if (cached) return cached;
        if (db !== this.prisma) return this.loadPlatformFeatures(db);
        if (this.inflight) return this.inflight;

        const generation = this.platformCache.currentGeneration();
        const pending = this.loadPlatformFeatures(db).then((map) => {
            // A load that began before an invalidation is discarded by the
            // generation check, so it can never overwrite fresher state.
            this.platformCache.set(map, generation);
            return map;
        });
        this.inflight = pending;
        // Clear only our own pointer: an invalidation may already have let a
        // newer load take the slot, which this one must not clobber.
        const release = () => {
            if (this.inflight === pending) this.inflight = null;
        };
        pending.then(release, release);
        return pending;
    }

    private async loadPlatformFeatures(db: DbClient): Promise<Map<string, PlatformFeatureConfig>> {
        const rows = await db.platformFeature.findMany({ select: PLATFORM_SELECT });
        return new Map<string, PlatformFeatureConfig>(rows.map((r) => [r.key, r]));
    }

    /**
     * Drop this pod's platform cache and tell the other pods to drop theirs.
     * Call after any write to `platform_features`.
     */
    invalidatePlatformFeatureCache(options: { broadcast?: boolean } = {}): void {
        this.platformCache.invalidate();
        this.inflight = null;
        if (options.broadcast === false) return;

        // Best effort only: never open a Redis connection just for this, and
        // never let a Redis failure fail the admin write that triggered it.
        const redis = peekRedisClient();
        if (!redis || redis.status !== 'ready') return;
        redis
            .publish(PLATFORM_FEATURE_INVALIDATE_CHANNEL, String(Date.now()))
            .catch((err: Error) => {
                logger.warn('Platform feature cache invalidation broadcast failed', {
                    error: err.message,
                });
            });
    }

    /**
     * Listen for other pods' invalidations on a dedicated connection (a
     * subscribed ioredis connection cannot run ordinary commands). Never
     * blocks boot: if Redis is unreachable the TTL keeps caches converging.
     */
    startInvalidationListener(redis: Redis): void {
        if (this.subscriber) return;
        try {
            const sub = redis.duplicate();
            this.subscriber = sub;
            sub.on('message', (channel: string) => {
                if (channel === PLATFORM_FEATURE_INVALIDATE_CHANNEL) {
                    this.invalidatePlatformFeatureCache({ broadcast: false });
                }
            });
            // On (re)connect, drop the local cache: invalidations published
            // while this connection was down were never delivered here.
            sub.on('ready', () => this.invalidatePlatformFeatureCache({ broadcast: false }));
            sub.on('error', (err: Error) => {
                logger.warn('Platform feature invalidation subscriber error', {
                    error: err.message,
                });
            });
            sub.subscribe(PLATFORM_FEATURE_INVALIDATE_CHANNEL).catch((err: Error) => {
                logger.warn('Platform feature invalidation subscribe failed; relying on 30s TTL', {
                    error: err.message,
                });
            });
        } catch (err) {
            this.subscriber = null;
            logger.warn('Platform feature invalidation listener not started; relying on 30s TTL', {
                error: (err as Error).message,
            });
        }
    }

    async stopInvalidationListener(): Promise<void> {
        const sub = this.subscriber;
        this.subscriber = null;
        if (!sub) return;
        try {
            await sub.unsubscribe(PLATFORM_FEATURE_INVALIDATE_CHANNEL);
        } catch {
            /* closing anyway */
        }
        sub.disconnect();
    }

    // ─── Plans ──────────────────────────────────────────

    /** Owners' plans in one query; only called when some feature is plan-gated. */
    private async ownerPlans(db: DbClient, ownerIds: string[]): Promise<Map<string, PlanId>> {
        const plans = new Map<string, PlanId>();
        if (ownerIds.length === 0) return plans;
        const rows = await db.userSubscription.findMany({
            where: { userId: { in: ownerIds } },
            select: { userId: true, plan: true, status: true, currentPeriodEnd: true },
        });
        const now = new Date();
        for (const row of rows) {
            if (isInForce(row, now)) plans.set(row.userId, row.plan as PlanId);
        }
        return plans;
    }

    // ─── Resolution ─────────────────────────────────────

    /**
     * Resolve already-loaded workspaces in bulk: one platform read (cached)
     * and, only when plans matter, one subscription query for all owners.
     * This is what list endpoints use, so they never resolve per workspace.
     */
    async resolveForWorkspaces(
        workspaces: ResolvableWorkspace[],
        actor: FeatureActor,
        db: DbClient = this.prisma,
    ): Promise<Map<string, ResolvedFeatureMap>> {
        const platformFeatures = await this.getPlatformFeatures(db);
        const planLimitsEnforced = config.PLAN_LIMITS_ENFORCED;
        const plans =
            planLimitsEnforced && anyPlanGated(platformFeatures.values())
                ? await this.ownerPlans(db, [...new Set(workspaces.map((w) => w.ownerId))])
                : new Map<string, PlanId>();

        const out = new Map<string, ResolvedFeatureMap>();
        for (const w of workspaces) {
            out.set(
                w.id,
                resolveFeatureSet({
                    workspaceType: w.type,
                    platformFeatures,
                    workspaceFeatures: new Map(w.features.map((f) => [f.featureKey, f])),
                    ownerPlan: plans.get(w.ownerId) ?? 'FREE',
                    planLimitsEnforced,
                    actor,
                }),
            );
        }
        return out;
    }

    /**
     * Of `workspaceIds`, the ones where `key` is active for `actor` (a system
     * actor by default — what background jobs use, never a superadmin
     * preview). Batched: one workspace query per 500 ids, reading only the
     * rows for `key` and everything it depends on (its parent chain and
     * other hard dependencies), plus the cached platform catalog.
     */
    async enabledWorkspaceIds(
        key: FeatureKeyId,
        workspaceIds: Iterable<string>,
        db: DbClient = this.prisma,
        actor: FeatureActor = SYSTEM_ACTOR,
    ): Promise<Set<string>> {
        const ids = [...new Set(workspaceIds)];
        const out = new Set<string>();
        if (ids.length === 0) return out;

        const chain: FeatureKeyId[] = [...getTransitiveDependencies(key), key];

        for (let i = 0; i < ids.length; i += 500) {
            const rows = await db.workspace.findMany({
                where: { id: { in: ids.slice(i, i + 500) } },
                select: {
                    id: true,
                    type: true,
                    ownerId: true,
                    features: {
                        where: { featureKey: { in: chain } },
                        select: WORKSPACE_FEATURE_RESOLVE_SELECT,
                    },
                },
            });
            const resolved = await this.resolveForWorkspaces(rows, actor, db);
            for (const [id, map] of resolved) if (map[key].enabled) out.add(id);
        }
        return out;
    }

    /** Every catalog feature for one workspace, as seen by `actor`. */
    async resolveWorkspaceFeatures(
        workspaceId: string,
        actor: FeatureActor,
        db: DbClient = this.prisma,
        memo?: FeatureResolutionMemo,
    ): Promise<ResolvedFeatureMap> {
        const memoKey = `${workspaceId}:${actor.userId ?? 'SYSTEM'}:${actor.isSuperAdmin ? 1 : 0}`;
        const hit = memo?.get(memoKey);
        if (hit) return hit;

        const pending = (async () => {
            const workspace = await db.workspace.findUnique({
                where: { id: workspaceId },
                select: {
                    id: true,
                    type: true,
                    ownerId: true,
                    features: { select: WORKSPACE_FEATURE_RESOLVE_SELECT },
                },
            });
            if (!workspace) throw new NotFoundError('Workspace');
            const resolved = await this.resolveForWorkspaces([workspace], actor, db);
            return resolved.get(workspace.id)!;
        })();

        if (memo) {
            memo.set(memoKey, pending);
            pending.catch(() => memo.delete(memoKey));
        }
        return pending;
    }

    async resolveFeature(
        workspaceId: string,
        key: FeatureKeyId,
        actor: FeatureActor,
        db: DbClient = this.prisma,
        memo?: FeatureResolutionMemo,
    ): Promise<ResolvedFeature> {
        const all = await this.resolveWorkspaceFeatures(workspaceId, actor, db, memo);
        return all[key];
    }

    /**
     * The global kill-switch on a feature for regular users: the first of the
     * feature, its ancestors and its other hard dependencies (Item rentals →
     * Inventory) that is HIDDEN or ROLLED_BACK, or null when none is. Person-scoped portals (doc §2.4) use this: they are not tied
     * to a workspace's own toggle, but a global withdrawal still closes them.
     * Superadmins are never blocked here.
     */
    async globalWithdrawal(
        key: FeatureKeyId,
        actor: FeatureActor,
        db: DbClient = this.prisma,
    ): Promise<{
        key: FeatureKeyId;
        lifecycle: 'HIDDEN' | 'ROLLED_BACK';
        statusMessage: string | null;
    } | null> {
        if (actor.isSuperAdmin) return null;
        const platform = await this.getPlatformFeatures(db);
        for (const current of withdrawalChain(key)) {
            const row = platform.get(current);
            const lifecycle = row?.lifecycle ?? getFeatureDefinition(current).initialLifecycle;
            if (lifecycle === 'HIDDEN' || lifecycle === 'ROLLED_BACK') {
                return { key: current, lifecycle, statusMessage: row?.statusMessage ?? null };
            }
        }
        return null;
    }

    /** Whether `globalWithdrawal` finds a kill-switch on this feature. */
    async isGloballyWithdrawn(
        key: FeatureKeyId,
        actor: FeatureActor,
        db: DbClient = this.prisma,
    ): Promise<boolean> {
        return (await this.globalWithdrawal(key, actor, db)) !== null;
    }
}

/**
 * A feature, then what it depends on nearest-first (parent chain and other
 * hard dependencies): where a global withdrawal can come from.
 */
export function withdrawalChain(key: FeatureKeyId): FeatureKeyId[] {
    return [key, ...getTransitiveDependencies(key).reverse()];
}
