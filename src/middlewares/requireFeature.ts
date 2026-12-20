/**
 * Route guards for Dynamic Feature Control (docs §5.5, §7.1).
 *
 *   requireFeature(key)        — workspace-scoped routes: the feature must be
 *                                active in the workspace for this caller.
 *   requireGlobalFeature(key)  — person-scoped routes (tenant portal, inboxes,
 *                                agreements): only the platform kill-switch
 *                                applies, never anyone's workspace toggle.
 *
 * Both answer through core/features/feature-access.ts, so a blocked feature
 * reads the same from a guard as from a service: 403 FEATURE_DISABLED, or a
 * plain 404 for features a regular user must not learn exist.
 *
 * Superadmin status is re-read from the database (isSuperAdmin && isActive),
 * never taken from the JWT claim, and only when the claim says superadmin —
 * once per request, shared by every guard on it.
 */
import { NextFunction, Request, Response } from 'express';
import { getPrismaClient } from '../config/database';
import { NotFoundError } from '../core/errors/AppError';
import { AuthenticatedRequest } from '../core/types';
import type { FeatureKeyId } from '../core/features/feature-catalog';
import type { FeatureActor } from '../core/features/feature-resolution';
import { SYSTEM_ACTOR } from '../core/features/feature-resolution';
import {
    FeatureResolverService,
    requestFeatureMemo,
} from '../core/features/feature-resolver.service';
import {
    assertNotGloballyWithdrawn,
    featureBlockedError,
    isVerifiedSuperAdmin,
} from '../core/features/feature-access';
import { container } from 'tsyringe';

const prisma = getPrismaClient();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A request as the guards see it: a signed-in user, an API key, or both absent. */
type GuardedRequest = Request & {
    user?: AuthenticatedRequest['user'];
    apiKey?: { workspaceId: string };
};

const ACTORS = new WeakMap<object, Promise<FeatureActor>>();

/**
 * Who the caller is for feature resolution. An API-key or anonymous caller is
 * never a superadmin; a user's claim is believed only after the database
 * agrees (a revoked or deactivated superadmin loses previews at once).
 */
export function requestFeatureActor(req: Request): Promise<FeatureActor> {
    let actor = ACTORS.get(req);
    if (!actor) {
        const user = (req as GuardedRequest).user;
        actor = !user?.userId
            ? Promise.resolve(SYSTEM_ACTOR)
            : !user.isSuperAdmin
              ? Promise.resolve({ userId: user.userId, isSuperAdmin: false })
              : isVerifiedSuperAdmin(prisma, user.userId).then((ok) => ({
                    userId: user.userId,
                    isSuperAdmin: ok,
                }));
        ACTORS.set(req, actor);
        actor.catch(() => ACTORS.delete(req));
    }
    return actor;
}

/**
 * Where a route's workspace is. A locator may also name the cashbook it found
 * the workspace through, so a member of just that book counts as belonging.
 */
export type LocatedWorkspace = string | { workspaceId: string; cashbookId?: string | null };
export type WorkspaceLocator = (
    req: Request,
) => Promise<LocatedWorkspace | null> | LocatedWorkspace | null;

/**
 * Where a route's workspace comes from, in order: `:workspaceId`, the
 * cashbook of `:cashbookId`, the cashbook of `:entryId`, then the API key's
 * own workspace. Null when none applies or the record does not exist; the
 * route's own guard then answers (with its usual 404/validation error).
 */
export const locateWorkspace: WorkspaceLocator = async (req) => {
    const params = req.params ?? {};
    const id = (name: string): string | null => {
        const v = params[name];
        return typeof v === 'string' && UUID.test(v) ? v : null;
    };

    const workspaceId = id('workspaceId');
    if (workspaceId) return workspaceId;

    const cashbookId = id('cashbookId');
    if (cashbookId) {
        const book = await prisma.cashbook.findUnique({
            where: { id: cashbookId },
            select: { workspaceId: true },
        });
        return book?.workspaceId ?? null;
    }

    const entryId = id('entryId');
    if (entryId) {
        const entry = await prisma.entry.findUnique({
            where: { id: entryId },
            select: { cashbookId: true, cashbook: { select: { workspaceId: true } } },
        });
        // With the book, so a member of just that cashbook still belongs.
        return entry ? { workspaceId: entry.cashbook.workspaceId, cashbookId: entry.cashbookId } : null;
    }

    return (req as GuardedRequest).apiKey?.workspaceId ?? null;
};

/**
 * Whether the caller already has a footing in this workspace (owner, member,
 * a member of the routed cashbook, or the workspace's own API key).
 *
 * Asked only once a feature is found blocked: a stranger is passed on to the
 * route's membership guard and refused there, so the guard never tells an
 * outsider which modules another workspace has switched on.
 */
async function callerBelongs(
    req: GuardedRequest,
    workspaceId: string,
    locatedCashbookId: string | null,
): Promise<boolean> {
    if (req.apiKey) return req.apiKey.workspaceId === workspaceId;
    const userId = req.user?.userId;
    if (!userId) return false;

    const workspace = await prisma.workspace.findUnique({
        where: { id: workspaceId },
        select: { ownerId: true, isActive: true },
    });
    if (!workspace?.isActive) return false;
    if (workspace.ownerId === userId) return true;

    const member = await prisma.workspaceMember.findUnique({
        where: { workspaceId_userId: { workspaceId, userId } },
        select: { id: true },
    });
    if (member) return true;

    const cashbookId = locatedCashbookId ?? req.params?.cashbookId;
    if (typeof cashbookId === 'string' && UUID.test(cashbookId)) {
        const bookMember = await prisma.cashbookMember.findUnique({
            where: { cashbookId_userId: { cashbookId, userId } },
            select: { id: true },
        });
        if (bookMember) return true;
    }
    return false;
}

/**
 * For routes that name the destination book in the body (accepting a shared
 * entry or a peer link into one of your books): the workspace of that book.
 * Validate the body first; a missing or unknown book is left to the route.
 */
export const workspaceOfBodyCashbook: WorkspaceLocator = async (req) => {
    const cashbookId = (req.body as { cashbookId?: unknown } | undefined)?.cashbookId;
    if (typeof cashbookId !== 'string' || !UUID.test(cashbookId)) return null;
    const book = await prisma.cashbook.findUnique({
        where: { id: cashbookId },
        select: { workspaceId: true },
    });
    return book ? { workspaceId: book.workspaceId, cashbookId } : null;
};

export interface RequireFeatureOptions {
    /** Override where the workspace comes from (default: `locateWorkspace`). */
    workspaceFrom?: WorkspaceLocator;
}

/** Block a workspace-scoped route unless `key` is active there for the caller. */
export function requireFeature(key: FeatureKeyId, options: RequireFeatureOptions = {}) {
    return requireAnyFeature([key], options);
}

/**
 * Block a workspace-scoped route unless at least one of `keys` is active —
 * for a surface two modules share (the aging report serves Accounting and
 * Obligations alike). Refused with the first key's reason.
 */
export function requireAnyFeature(keys: FeatureKeyId[], options: RequireFeatureOptions = {}) {
    const locate = options.workspaceFrom ?? locateWorkspace;
    return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
        try {
            const located = await locate(req);
            if (!located) {
                next();
                return;
            }
            const workspaceId = typeof located === 'string' ? located : located.workspaceId;
            const locatedCashbookId = typeof located === 'string' ? null : located.cashbookId ?? null;

            const actor = await requestFeatureActor(req);
            let map;
            try {
                map = await container
                    .resolve(FeatureResolverService)
                    .resolveWorkspaceFeatures(workspaceId, actor, undefined, requestFeatureMemo(req));
            } catch (error) {
                if (error instanceof NotFoundError) {
                    next();
                    return;
                }
                throw error;
            }

            if (
                keys.some((key) => map[key].enabled) ||
                !(await callerBelongs(req as GuardedRequest, workspaceId, locatedCashbookId))
            ) {
                next();
                return;
            }
            throw featureBlockedError(map, keys[0], actor);
        } catch (error) {
            next(error);
        }
    };
}

/**
 * Block a person-scoped route only when the feature is globally withdrawn
 * (HIDDEN → 404, ROLLED_BACK → 403). Superadmins pass.
 */
export function requireGlobalFeature(key: FeatureKeyId) {
    return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
        try {
            await assertNotGloballyWithdrawn(key, await requestFeatureActor(req));
            next();
        } catch (error) {
            next(error);
        }
    };
}
