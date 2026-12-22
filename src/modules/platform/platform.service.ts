/**
 * Platform (superadmin) operations.
 *
 * Replaces the old /admin controller, which talked to Prisma directly, had no
 * service or repository, and wrote no audit rows for any of its four actions.
 */
import { injectable, inject } from 'tsyringe';
import { PrismaClient, ReferralStatus } from '@prisma/client';
import { superAdminEmails } from '../../config';
import { AppError, NotFoundError } from '../../core/errors/AppError';
import { AuditAction, WorkspaceType } from '../../core/types';
import { type FeatureKeyId, isValidFeatureKey } from '../../core/features/feature-catalog';
import { LEGACY_FEATURE_SELECT, toLegacyFeatureList } from '../../core/authz/workspace-features';
import { logger } from '../../utils/logger';
import { generateUniqueReferralCode } from '../referrals/referrals.helpers';
import { AccountDeletionService } from '../account-deletion/account-deletion.service';
import { StorageQuotaService } from '../storage/storage-quota.service';
import { SupportService } from '../support/support.service';
import { WORKSPACE_LOGO_INCLUDE, withWorkspaceLogo } from '../workspaces/workspace-logo';
import {
    type FeatureRowGroup,
    type PlatformAnalytics,
    analyticsWindow,
    moduleAdoption,
} from './platform-analytics';
import type { PlatformAnalyticsRange } from './platform.dto';

export interface SuperAdminReconciliation {
    promoted: string[];
    demoted: string[];
    configured: string[];
}

@injectable()
export class PlatformService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private storageQuota: StorageQuotaService,
        private support: SupportService,
        private accountDeletion: AccountDeletionService,
    ) { }

    /**
     * Make the database agree with SUPER_ADMIN_EMAILS.
     *
     * Promotes every listed user and demotes every unlisted one, so the env var
     * is genuinely the source of truth. Previously the flag was set only at
     * signup, which meant adding an address did nothing for an existing account
     * and removing one did nothing at all.
     *
     * Runs on boot and after each successful login.
     */
    async reconcileSuperAdmins(): Promise<SuperAdminReconciliation> {
        const configured = superAdminEmails();

        const [shouldBe, currentlyAre] = await Promise.all([
            configured.length > 0
                ? this.prisma.user.findMany({
                    where: { email: { in: configured, mode: 'insensitive' } },
                    select: { id: true, email: true, isSuperAdmin: true },
                })
                : Promise.resolve([]),
            this.prisma.user.findMany({
                where: { isSuperAdmin: true },
                select: { id: true, email: true },
            }),
        ]);

        const toPromote = shouldBe.filter((u) => !u.isSuperAdmin);
        const shouldBeIds = new Set(shouldBe.map((u) => u.id));
        const toDemote = currentlyAre.filter((u) => !shouldBeIds.has(u.id));

        if (toPromote.length > 0) {
            await this.prisma.user.updateMany({
                where: { id: { in: toPromote.map((u) => u.id) } },
                data: { isSuperAdmin: true },
            });
        }

        if (toDemote.length > 0) {
            await this.prisma.user.updateMany({
                where: { id: { in: toDemote.map((u) => u.id) } },
                data: { isSuperAdmin: false },
            });
        }

        const result: SuperAdminReconciliation = {
            promoted: toPromote.map((u) => u.email),
            demoted: toDemote.map((u) => u.email),
            configured,
        };

        if (result.promoted.length > 0 || result.demoted.length > 0) {
            logger.info('Reconciled platform superadmins', result);
        }

        return result;
    }

    /**
     * Configured addresses alongside whether an account exists for each.
     * A configured address with no account is a common misconfiguration worth
     * surfacing rather than silently ignoring.
     */
    async listSuperAdmins() {
        const configured = superAdminEmails();
        const users = await this.prisma.user.findMany({
            where: {
                OR: [
                    { isSuperAdmin: true },
                    ...(configured.length > 0
                        ? [{ email: { in: configured, mode: 'insensitive' as const } }]
                        : []),
                ],
            },
            select: {
                id: true, email: true, firstName: true, lastName: true,
                isSuperAdmin: true, isActive: true, lastLoginAt: true,
            },
            orderBy: { email: 'asc' },
        });

        const byEmail = new Map(users.map((u) => [u.email.toLowerCase(), u]));

        return {
            /** Managed by env var; not editable through the API. */
            source: 'SUPER_ADMIN_EMAILS',
            configured: configured.map((email) => ({
                email,
                user: byEmail.get(email) ?? null,
                status: byEmail.get(email) ? 'ACTIVE' : 'NO_ACCOUNT',
            })),
            /** Flagged in the database but absent from the env var — a stale grant. */
            unmanaged: users.filter(
                (u) => u.isSuperAdmin && !configured.includes(u.email.toLowerCase()),
            ),
        };
    }

    async getStats() {
        const [users, activeUsers, workspaces, cashbooks, entries, journals, reversedEntries] =
            await Promise.all([
                this.prisma.user.count({ where: { deletedAt: null } }),
                this.prisma.user.count({ where: { isActive: true, deletedAt: null } }),
                this.prisma.workspace.count({ where: { isActive: true } }),
                this.prisma.cashbook.count({ where: { isActive: true } }),
                this.prisma.entry.count({ where: { status: 'POSTED' } }),
                this.prisma.journalEntry.count(),
                this.prisma.entry.count({ where: { status: 'REVERSED' } }),
            ]);

        return {
            users: { total: users, active: activeUsers },
            workspaces,
            cashbooks,
            entries: { posted: entries, reversed: reversedEntries },
            ledger: { journalEntries: journals },
        };
    }

    /**
     * The Platform Overview: totals, growth against the preceding window of
     * the same length, daily trends, sign-up methods, module adoption and the
     * queues waiting for a superadmin.
     *
     * A fixed number of aggregate queries, all at once, however many users or
     * workspaces there are. Totals count the same rows as `getStats`, and each
     * queue is counted by the service that owns it, so this page cannot
     * disagree with the pages it links to.
     *
     * "Posted in range" goes by when an entry was recorded, not the date
     * written on it: it measures activity, and entries can be back-dated.
     */
    async getAnalytics(range: PlatformAnalyticsRange): Promise<PlatformAnalytics> {
        const now = new Date();
        const { previousStart, start, lastDay, end } = analyticsWindow(range, now);

        const [
            [users],
            [workspaces],
            activeCashbooks,
            [entries],
            journalEntries,
            [storage],
            series,
            providers,
            platformFeatures,
            featureRows,
            pendingStorageRequests,
            openSupportMessages,
            deletionsNeedingAttention,
        ] = await Promise.all([
            this.prisma.$queryRaw<
                Array<{
                    total: bigint;
                    active: bigint;
                    verified: bigint;
                    new_in_range: bigint;
                    previous_range: bigint;
                }>
            >`
                SELECT COUNT(*) AS total,
                       COUNT(*) FILTER (WHERE is_active) AS active,
                       COUNT(*) FILTER (WHERE email_verified) AS verified,
                       COUNT(*) FILTER (WHERE created_at >= ${start}::date AND created_at < ${end}::date) AS new_in_range,
                       COUNT(*) FILTER (WHERE created_at >= ${previousStart}::date AND created_at < ${start}::date) AS previous_range
                FROM users
                WHERE deleted_at IS NULL`,
            this.prisma.$queryRaw<
                Array<{
                    personal: bigint;
                    business: bigint;
                    new_in_range: bigint;
                    previous_range: bigint;
                }>
            >`
                SELECT COUNT(*) FILTER (WHERE type = 'PERSONAL') AS personal,
                       COUNT(*) FILTER (WHERE type = 'BUSINESS') AS business,
                       COUNT(*) FILTER (WHERE created_at >= ${start}::date AND created_at < ${end}::date) AS new_in_range,
                       COUNT(*) FILTER (WHERE created_at >= ${previousStart}::date AND created_at < ${start}::date) AS previous_range
                FROM workspaces
                WHERE is_active`,
            this.prisma.cashbook.count({ where: { isActive: true } }),
            this.prisma.$queryRaw<
                Array<{
                    posted: bigint;
                    reversed: bigint;
                    posted_in_range: bigint;
                    previous_range: bigint;
                }>
            >`
                SELECT COUNT(*) FILTER (WHERE status = 'POSTED') AS posted,
                       COUNT(*) FILTER (WHERE status = 'REVERSED') AS reversed,
                       COUNT(*) FILTER (WHERE status = 'POSTED' AND created_at >= ${start}::date AND created_at < ${end}::date) AS posted_in_range,
                       COUNT(*) FILTER (WHERE status = 'POSTED' AND created_at >= ${previousStart}::date AND created_at < ${start}::date) AS previous_range
                FROM entries`,
            this.prisma.journalEntry.count(),
            // The same files `listWorkspaceUsage` counts, added up.
            this.prisma.$queryRaw<Array<{ used_bytes: bigint }>>`
                SELECT (
                    COALESCE((
                        SELECT SUM(a.file_size)
                        FROM attachments a
                        JOIN workspaces w ON w.id = a.workspace_id
                        WHERE a.is_deleted = false AND w.is_active
                    ), 0)
                    + COALESCE((
                        SELECT SUM(COALESCE(s.logo_size, 0)::bigint + COALESCE(s.artwork_size, 0))
                        FROM invoice_settings s
                        JOIN workspaces w ON w.id = s.workspace_id
                        WHERE w.is_active
                    ), 0)
                )::bigint AS used_bytes`,
            this.prisma.$queryRaw<
                Array<{
                    date: string;
                    new_users: number;
                    new_workspaces: number;
                    posted_entries: number;
                }>
            >`
                WITH days AS (
                    SELECT generate_series(
                        ${start}::date::timestamp, ${lastDay}::date::timestamp, interval '1 day'
                    )::date AS day
                ),
                daily_users AS (
                    SELECT created_at::date AS day, COUNT(*) AS n
                    FROM users
                    WHERE deleted_at IS NULL AND created_at >= ${start}::date AND created_at < ${end}::date
                    GROUP BY 1
                ),
                daily_workspaces AS (
                    SELECT created_at::date AS day, COUNT(*) AS n
                    FROM workspaces
                    WHERE is_active AND created_at >= ${start}::date AND created_at < ${end}::date
                    GROUP BY 1
                ),
                daily_entries AS (
                    SELECT created_at::date AS day, COUNT(*) AS n
                    FROM entries
                    WHERE status = 'POSTED' AND created_at >= ${start}::date AND created_at < ${end}::date
                    GROUP BY 1
                )
                SELECT to_char(d.day, 'YYYY-MM-DD') AS date,
                       COALESCE(u.n, 0)::int AS new_users,
                       COALESCE(w.n, 0)::int AS new_workspaces,
                       COALESCE(e.n, 0)::int AS posted_entries
                FROM days d
                LEFT JOIN daily_users u ON u.day = d.day
                LEFT JOIN daily_workspaces w ON w.day = d.day
                LEFT JOIN daily_entries e ON e.day = d.day
                ORDER BY d.day`,
            this.prisma.user.groupBy({
                by: ['provider'],
                where: { deletedAt: null },
                _count: { _all: true },
            }),
            this.prisma.platformFeature.findMany(),
            this.prisma.$queryRaw<
                Array<Omit<FeatureRowGroup, 'count'> & { count: bigint }>
            >`
                SELECT wf.feature_key AS "featureKey",
                       w.type::text AS type,
                       wf.enabled,
                       wf.admin_override::text AS "adminOverride",
                       COUNT(*) AS count
                FROM workspace_features wf
                JOIN workspaces w ON w.id = wf.workspace_id
                WHERE w.is_active
                GROUP BY wf.feature_key, w.type, wf.enabled, wf.admin_override`,
            this.storageQuota.pendingRequestCount(),
            this.support.openCount(),
            this.accountDeletion.attentionCount(),
        ]);

        const personal = Number(workspaces.personal);
        const business = Number(workspaces.business);

        return {
            range,
            generatedAt: now.toISOString(),
            summary: {
                users: {
                    total: Number(users.total),
                    active: Number(users.active),
                    verified: Number(users.verified),
                    newInRange: Number(users.new_in_range),
                    previousRange: Number(users.previous_range),
                },
                workspaces: {
                    total: personal + business,
                    personal,
                    business,
                    newInRange: Number(workspaces.new_in_range),
                    previousRange: Number(workspaces.previous_range),
                },
                cashbooks: { active: activeCashbooks },
                entries: {
                    posted: Number(entries.posted),
                    reversed: Number(entries.reversed),
                    postedInRange: Number(entries.posted_in_range),
                    previousRange: Number(entries.previous_range),
                },
                ledger: { journalEntries },
                storage: { usedBytes: Number(storage.used_bytes) },
            },
            series: series.map((d) => ({
                date: d.date,
                newUsers: d.new_users,
                newWorkspaces: d.new_workspaces,
                postedEntries: d.posted_entries,
            })),
            authProviders: providers
                .map((p) => ({ provider: p.provider as string, count: p._count._all }))
                .sort((a, b) => b.count - a.count || a.provider.localeCompare(b.provider)),
            moduleAdoption: moduleAdoption(
                new Map(platformFeatures.map((f) => [f.key, f])),
                featureRows.map((r) => ({ ...r, count: Number(r.count) })),
                { PERSONAL: personal, BUSINESS: business },
            ),
            attention: {
                pendingStorageRequests,
                openSupportMessages,
                deletionsNeedingAttention,
                // Only rows the Features page lists: one for a key no longer
                // in the catalog has nothing there to act on.
                rolledBackFeatures: platformFeatures.filter(
                    (f) => f.lifecycle === 'ROLLED_BACK' && isValidFeatureKey(f.key),
                ).length,
            },
        };
    }

    async listUsers(params: { page: number; limit: number; search?: string }) {
        const skip = (params.page - 1) * params.limit;
        // Deleted accounts are anonymised tombstones, not users; they are
        // visible under Account deletions instead.
        const where = {
            deletedAt: null,
            ...(params.search && {
                OR: [
                    { email: { contains: params.search, mode: 'insensitive' as const } },
                    { firstName: { contains: params.search, mode: 'insensitive' as const } },
                    { lastName: { contains: params.search, mode: 'insensitive' as const } },
                ],
            }),
        };

        const [total, data] = await Promise.all([
            this.prisma.user.count({ where }),
            this.prisma.user.findMany({
                where,
                select: {
                    id: true, email: true, firstName: true, lastName: true,
                    isActive: true, isSuperAdmin: true, emailVerified: true,
                    provider: true, lastLoginAt: true, createdAt: true,
                    // So the "make agent" action can show the current state
                    // rather than inviting a second, pointless click.
                    referralAgent: { select: { id: true, code: true, isActive: true } },
                    _count: { select: { ownedWorkspaces: true, workspaceMemberships: true } },
                },
                orderBy: { createdAt: 'desc' },
                skip,
                take: params.limit,
            }),
        ]);

        return { data, total, page: params.page, limit: params.limit };
    }

    async toggleUserStatus(targetUserId: string, actorUserId: string) {
        if (targetUserId === actorUserId) {
            throw new AppError(
                'You cannot deactivate your own account',
                400,
                'SELF_DEACTIVATION',
            );
        }

        const user = await this.prisma.user.findUnique({
            where: { id: targetUserId },
            select: { id: true, email: true, isActive: true, isSuperAdmin: true },
        });
        if (!user) throw new AppError('User not found', 404, 'NOT_FOUND');

        const updated = await this.prisma.user.update({
            where: { id: targetUserId },
            data: { isActive: !user.isActive },
            select: { id: true, email: true, isActive: true },
        });

        await this.prisma.auditLog.create({
            data: {
                userId: actorUserId,
                action: updated.isActive
                    ? AuditAction.ADMIN_USER_ACTIVATED
                    : AuditAction.ADMIN_USER_SUSPENDED,
                resource: 'user',
                resourceId: targetUserId,
                details: { email: user.email, isActive: updated.isActive } as never,
            },
        });

        return updated;
    }

    async listWorkspaces(params: { page: number; limit: number; search?: string }) {
        const skip = (params.page - 1) * params.limit;
        const where = params.search
            ? { name: { contains: params.search, mode: 'insensitive' as const } }
            : {};

        const [total, data] = await Promise.all([
            this.prisma.workspace.count({ where }),
            this.prisma.workspace.findMany({
                where,
                select: {
                    id: true, name: true, type: true, defaultCurrency: true,
                    isActive: true, createdAt: true,
                    revenueBasis: true, inventoryValuation: true,
                    features: { select: LEGACY_FEATURE_SELECT },
                    ...WORKSPACE_LOGO_INCLUDE,
                    owner: { select: { id: true, email: true, firstName: true, lastName: true } },
                    _count: {
                        select: { members: true, cashbooks: true, accounts: true, journalEntries: true },
                    },
                },
                orderBy: { createdAt: 'desc' },
                skip,
                take: params.limit,
            }),
        ]);

        return {
            data: data.map((w) => ({
                ...withWorkspaceLogo(w),
                features: toLegacyFeatureList(w.features),
                featureOverrides: w.features
                    .filter((f) => f.adminOverride !== 'NONE')
                    .map((f) => ({
                        featureKey: f.featureKey,
                        adminOverride: f.adminOverride,
                        enabled: f.enabled,
                    })),
            })),
            total,
            page: params.page,
            limit: params.limit,
        };
    }

    /**
     * Unlock or lock a module for one organisation.
     *
     * The first mutation this module has ever had on a workspace —
     * ADMIN_WORKSPACE_ACTION was defined and never emitted until now.
     *
     * Enabling only unlocks the module; it does not configure it. The org still
     * has to choose which book ticket money lands in and which category it
     * counts as, because that is a chart-of-accounts decision nobody outside the
     * organisation is in a position to make. Disabling is non-destructive: the
     * sales, days and tickets stay exactly where they are and the entries they
     * posted are untouched — the desk simply stops answering.
     */
    async setWorkspaceFeature(params: {
        workspaceId: string;
        feature: FeatureKeyId;
        enabled: boolean;
        actorId: string;
    }) {
        const workspace = await this.prisma.workspace.findUnique({
            where: { id: params.workspaceId },
            select: { id: true, name: true, type: true },
        });
        if (!workspace) throw new NotFoundError('Workspace');

        /*
         * Business workspaces only — for the modules that genuinely need one.
         *
         * A personal workspace is one person's own books: it has no staff to
         * tag, no attendants, no shifts to reconcile, and `requireTicketing`
         * refuses everyone but the owner in one anyway. Unlocking a gate desk
         * there produces a module that cannot be staffed and a nav entry that
         * leads nowhere.
         *
         * MANUAL_CONTACTS is deliberately not in this set: a personal
         * workspace keeps contacts like any other, so the grant has to be
         * available there too.
         *
         * Enforced here rather than only hiding the button, because a hidden
         * button is not a restriction — this endpoint is reachable directly.
         * Disabling is always allowed, so a flag set before this rule existed
         * can still be cleared.
         */
        const businessOnly: FeatureKeyId[] = ['TICKETING'];
        if (params.enabled
            && businessOnly.includes(params.feature)
            && workspace.type !== WorkspaceType.BUSINESS) {
            throw new AppError(
                `${params.feature} is a business module and cannot be enabled for a personal workspace.`,
                400,
                'PERSONAL_WORKSPACE_UNSUPPORTED',
            );
        }

        /*
         * Turning a feature off flips `enabled` rather than deleting the row:
         * rows now also carry seeded defaults, overrides and provenance, and a
         * delete would lose all of it.
         *
         * An explicit enable/disable from the console is the latest word, so
         * it also lifts the one override that would contradict it (enabling
         * lifts FORCE_DISABLE, disabling lifts FORCE_ENABLE). It never sets an
         * override, and never lifts the one that agrees with it.
         */
        const key = { workspaceId: params.workspaceId, featureKey: params.feature };
        const contradicting = params.enabled ? 'FORCE_DISABLE' : 'FORCE_ENABLE';
        await this.prisma.$transaction(async (tx) => {
            const existing = await tx.workspaceFeature.findUnique({
                where: { workspaceId_featureKey: key },
                select: { enabled: true, adminOverride: true },
            });
            const liftedOverride = existing?.adminOverride === contradicting ? contradicting : null;

            if (params.enabled && !existing) {
                await tx.workspaceFeature.create({
                    data: {
                        ...key,
                        enabled: true,
                        source: 'ADMIN_OVERRIDE',
                        enabledById: params.actorId,
                        updatedById: params.actorId,
                    },
                });
            } else if (existing && (existing.enabled !== params.enabled || liftedOverride)) {
                const now = new Date();
                await tx.workspaceFeature.update({
                    where: { workspaceId_featureKey: key },
                    data: {
                        enabled: params.enabled,
                        source: 'ADMIN_OVERRIDE',
                        updatedById: params.actorId,
                        ...(liftedOverride ? { adminOverride: 'NONE' as const } : {}),
                        // Already on keeps its original grant: re-enabling
                        // does not rewrite who first turned it on.
                        ...(params.enabled && !existing.enabled
                            ? { enabledAt: now, enabledById: params.actorId, disabledAt: null }
                            : {}),
                        ...(!params.enabled && existing.enabled ? { disabledAt: now } : {}),
                    },
                });
            }

            await tx.auditLog.create({
                data: {
                    userId: params.actorId,
                    workspaceId: params.workspaceId,
                    action: params.enabled
                        ? AuditAction.WORKSPACE_FEATURE_ENABLED
                        : AuditAction.WORKSPACE_FEATURE_DISABLED,
                    resource: 'workspace_feature',
                    resourceId: params.workspaceId,
                    details: {
                        feature: params.feature,
                        workspaceName: workspace.name,
                        platformAction: AuditAction.ADMIN_WORKSPACE_ACTION,
                        ...(liftedOverride ? { liftedOverride } : {}),
                    } as any,
                },
            });
        });

        const features = await this.prisma.workspaceFeature.findMany({
            where: { workspaceId: params.workspaceId },
            select: LEGACY_FEATURE_SELECT,
        });

        return { workspaceId: params.workspaceId, features: toLegacyFeatureList(features) };
    }


    // ─── Referral agents ───────────────────────────────

    /**
     * Appoint someone a referral agent, or revoke them.
     *
     * Appointing mints a code on first appointment and reuses it forever
     * after: an agent whose code changed between one poster and the next would
     * lose every referral still in flight against the old one.
     */
    async setReferralAgent(params: {
        targetUserId: string;
        actorId: string;
        isActive: boolean;
        notes?: string;
    }) {
        const user = await this.prisma.user.findUnique({
            where: { id: params.targetUserId },
            select: {
                id: true, email: true, firstName: true, lastName: true,
                isActive: true, isSuperAdmin: true,
            },
        });
        if (!user) throw new NotFoundError('User');

        if (params.isActive && !user.isActive) {
            throw new AppError(
                'This account is deactivated and cannot be appointed a referral agent.',
                400,
                'USER_INACTIVE',
            );
        }

        /*
         * Superadmins are not eligible.
         *
         * They can appoint agents, read every agent's figures, and reach the
         * accounts behind them — so crediting referrals to themselves is
         * marking their own homework. Keeping the two roles apart costs
         * nothing and removes the question entirely.
         *
         * Revoking stays allowed, so somebody promoted to superadmin after
         * being appointed can still be cleaned up.
         */
        if (params.isActive && user.isSuperAdmin) {
            throw new AppError(
                'Superadmins cannot be referral agents.',
                400,
                'SUPERADMIN_INELIGIBLE',
            );
        }

        const existing = await this.prisma.referralAgent.findUnique({
            where: { userId: params.targetUserId },
        });

        const agent = existing
            ? await this.prisma.referralAgent.update({
                where: { userId: params.targetUserId },
                data: {
                    isActive: params.isActive,
                    revokedAt: params.isActive ? null : new Date(),
                    ...(params.notes !== undefined ? { notes: params.notes } : {}),
                },
            })
            : await this.prisma.referralAgent.create({
                data: {
                    userId: params.targetUserId,
                    code: await generateUniqueReferralCode(this.prisma),
                    isActive: params.isActive,
                    appointedById: params.actorId,
                    notes: params.notes,
                    revokedAt: params.isActive ? null : new Date(),
                },
            });

        await this.prisma.auditLog.create({
            data: {
                userId: params.actorId,
                action: params.isActive
                    ? AuditAction.REFERRAL_AGENT_APPOINTED
                    : AuditAction.REFERRAL_AGENT_REVOKED,
                resource: 'referral_agent',
                resourceId: agent.id,
                details: {
                    targetUserId: user.id,
                    targetEmail: user.email,
                    code: agent.code,
                    platformAction: AuditAction.ADMIN_WORKSPACE_ACTION,
                } as any,
            },
        });

        return agent;
    }

    async listReferralAgents(params: { page: number; limit: number; search?: string }) {
        const skip = (params.page - 1) * params.limit;
        const where = params.search
            ? {
                OR: [
                    { code: { contains: params.search, mode: 'insensitive' as const } },
                    { user: { email: { contains: params.search, mode: 'insensitive' as const } } },
                    { user: { firstName: { contains: params.search, mode: 'insensitive' as const } } },
                    { user: { lastName: { contains: params.search, mode: 'insensitive' as const } } },
                ],
            }
            : {};

        const [total, agents] = await Promise.all([
            this.prisma.referralAgent.count({ where }),
            this.prisma.referralAgent.findMany({
                where,
                select: {
                    id: true, code: true, isActive: true, appointedAt: true,
                    revokedAt: true, notes: true,
                    user: { select: { id: true, email: true, firstName: true, lastName: true } },
                    _count: { select: { referrals: true } },
                },
                orderBy: { appointedAt: 'desc' },
                skip,
                take: params.limit,
            }),
        ]);

        // Verified is the number that means anything — a signup whose address
        // was never confirmed is not evidence of a person.
        const verifiedCounts = await this.prisma.referral.groupBy({
            by: ['agentId'],
            where: {
                agentId: { in: agents.map((a) => a.id) },
                status: ReferralStatus.VERIFIED,
            },
            _count: { _all: true },
        });
        const verifiedByAgent = new Map(
            verifiedCounts.map((row) => [row.agentId, row._count._all]),
        );

        const data = agents.map((a) => ({
            ...a,
            totals: {
                all: a._count.referrals,
                verified: verifiedByAgent.get(a.id) ?? 0,
            },
        }));

        return { data, total, page: params.page, limit: params.limit };
    }

    async listAgentReferrals(agentId: string, params: { page: number; limit: number }) {
        const agent = await this.prisma.referralAgent.findUnique({
            where: { id: agentId },
            select: { id: true, code: true, user: { select: { email: true, firstName: true, lastName: true } } },
        });
        if (!agent) throw new NotFoundError('Referral agent');

        const skip = (params.page - 1) * params.limit;
        const [total, data] = await Promise.all([
            this.prisma.referral.count({ where: { agentId } }),
            this.prisma.referral.findMany({
                where: { agentId },
                select: {
                    id: true, status: true, source: true, signupMethod: true,
                    attributedAt: true, verifiedAt: true,
                    referredUser: {
                        select: {
                            id: true, email: true, firstName: true, lastName: true,
                            emailVerified: true, createdAt: true,
                        },
                    },
                },
                orderBy: { attributedAt: 'desc' },
                skip,
                take: params.limit,
            }),
        ]);

        return { agent, data, total, page: params.page, limit: params.limit };
    }

    /** Platform-wide audit trail. The old admin module had no way to read this. */
    async listAuditLogs(params: {
        page: number; limit: number; action?: string; workspaceId?: string;
    }) {
        const skip = (params.page - 1) * params.limit;
        const where = {
            ...(params.action ? { action: params.action } : {}),
            ...(params.workspaceId ? { workspaceId: params.workspaceId } : {}),
        };

        const [total, data] = await Promise.all([
            this.prisma.auditLog.count({ where }),
            this.prisma.auditLog.findMany({
                where,
                include: {
                    user: { select: { id: true, email: true, firstName: true, lastName: true } },
                    workspace: { select: { id: true, name: true } },
                },
                orderBy: { createdAt: 'desc' },
                skip,
                take: params.limit,
            }),
        ]);

        return { data, total, page: params.page, limit: params.limit };
    }
}
