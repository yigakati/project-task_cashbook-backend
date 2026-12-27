import { inject, injectable } from 'tsyringe';
import { Prisma, PrismaClient } from '@prisma/client';
import { DetailedAppError, NotFoundError } from '../../core/errors/AppError';
import { AuditAction } from '../../core/types';
import {
    FEATURE_CATALOG,
    type FeatureKeyId,
    defaultEnabledFor,
    getChildFeatureKeys,
    getFeatureDefinition,
    getTransitiveDependents,
    isEligibleForWorkspaceType,
    isValidFeatureKey,
} from '../../core/features/feature-catalog';
import { SYSTEM_ACTOR } from '../../core/features/feature-resolution';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { catalogMeta } from '../workspace-features/workspace-features.service';
import type {
    UpdatePlatformFeatureDto,
    WorkspaceFeatureOverrideDto,
} from './platform.dto';

const LIFECYCLE_ACTIONS = {
    ROLLED_BACK: AuditAction.PLATFORM_FEATURE_ROLLED_BACK,
    PUBLISHED: AuditAction.PLATFORM_FEATURE_PUBLISHED,
} as const;

function badRequest(code: string, message: string, details: Record<string, unknown>): never {
    throw new DetailedAppError(message, 400, code, details);
}

function catalogKey(raw: string): FeatureKeyId {
    if (!isValidFeatureKey(raw)) throw new NotFoundError('Feature');
    return raw;
}

/**
 * The superadmin side of feature control (docs §5.4): the platform catalog
 * rows and per-workspace overrides. Every write invalidates the resolver's
 * platform cache on this pod and broadcasts to the others, and is audited.
 */
@injectable()
export class PlatformFeaturesService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private resolver: FeatureResolverService,
    ) {}

    /**
     * Every platform feature in catalog order, with how many active
     * workspaces have it saved ON (personal vs business) and how many carry
     * an admin override. One grouped query, whatever the workspace count.
     */
    async listPlatformFeatures() {
        const [rows, counts] = await Promise.all([
            this.prisma.platformFeature.findMany({
                include: {
                    updatedBy: { select: { id: true, email: true, firstName: true, lastName: true } },
                },
            }),
            this.prisma.$queryRaw<
                Array<{
                    feature_key: string;
                    type: 'PERSONAL' | 'BUSINESS';
                    enabled_count: bigint;
                    force_enable_count: bigint;
                    force_disable_count: bigint;
                }>
            >`
                SELECT wf.feature_key,
                       w.type::text AS type,
                       COUNT(*) FILTER (WHERE wf.enabled) AS enabled_count,
                       COUNT(*) FILTER (WHERE wf.admin_override = 'FORCE_ENABLE') AS force_enable_count,
                       COUNT(*) FILTER (WHERE wf.admin_override = 'FORCE_DISABLE') AS force_disable_count
                FROM workspace_features wf
                JOIN workspaces w ON w.id = wf.workspace_id
                WHERE w.is_active
                GROUP BY wf.feature_key, w.type
            `,
        ]);

        const byKey = new Map(rows.map((r) => [r.key, r]));
        const stats = new Map<string, {
            enabledWorkspaceCount: { personal: number; business: number };
            overrideCount: { forceEnable: number; forceDisable: number; total: number };
        }>();
        for (const c of counts) {
            const s = stats.get(c.feature_key) ?? {
                enabledWorkspaceCount: { personal: 0, business: 0 },
                overrideCount: { forceEnable: 0, forceDisable: 0, total: 0 },
            };
            const side = c.type === 'PERSONAL' ? 'personal' : 'business';
            s.enabledWorkspaceCount[side] += Number(c.enabled_count);
            s.overrideCount.forceEnable += Number(c.force_enable_count);
            s.overrideCount.forceDisable += Number(c.force_disable_count);
            s.overrideCount.total += Number(c.force_enable_count) + Number(c.force_disable_count);
            stats.set(c.feature_key, s);
        }

        return FEATURE_CATALOG.filter((d) => byKey.has(d.key)).map((d) => ({
            ...byKey.get(d.key)!,
            label: d.label,
            description: d.description,
            group: d.group,
            requires: [...d.requires],
            children: getChildFeatureKeys(d.key),
            enabledWorkspaceCount: stats.get(d.key)?.enabledWorkspaceCount ?? { personal: 0, business: 0 },
            overrideCount: stats.get(d.key)?.overrideCount ?? { forceEnable: 0, forceDisable: 0, total: 0 },
        }));
    }

    async updatePlatformFeature(rawKey: string, dto: UpdatePlatformFeatureDto, actorId: string) {
        const key = catalogKey(rawKey);
        const def = getFeatureDefinition(key);

        if (def.activationMode === 'CORE_LOCKED') {
            const weakens =
                (dto.lifecycle !== undefined && dto.lifecycle !== 'PUBLISHED')
                || dto.allowPersonal === false || dto.allowBusiness === false
                || dto.defaultPersonal === false || dto.defaultBusiness === false
                || (dto.minPlan !== undefined && dto.minPlan !== 'FREE');
            if (weakens) {
                badRequest('FEATURE_CORE_LOCKED',
                    `${def.label} is the core of InChange and cannot be withdrawn, restricted or plan-gated.`,
                    { feature: key });
            }
        }
        if (dto.lifecycle === 'ROLLED_BACK' && !dto.rollbackReason?.trim()) {
            badRequest('ROLLBACK_REASON_REQUIRED',
                'Say why the feature is being rolled back; workspaces and the audit trail need it.',
                { feature: key });
        }
        // A business-only module stays business-only: personal workspaces have
        // no staff, desks or shifts for it to run on.
        if (dto.allowPersonal === true && !def.allowPersonal) {
            badRequest('WORKSPACE_TYPE_UNSUPPORTED',
                `${def.label} is built for business workspaces and cannot be offered to personal ones.`,
                { feature: key });
        }
        if (dto.allowBusiness === true && !def.allowBusiness) {
            badRequest('WORKSPACE_TYPE_UNSUPPORTED',
                `${def.label} is built for personal workspaces and cannot be offered to business ones.`,
                { feature: key });
        }

        const { before, after } = await this.prisma.$transaction(async (tx) => {
            const before = await tx.platformFeature.findUnique({ where: { key } });
            if (!before) throw new NotFoundError('Feature');

            const now = new Date();
            const lifecycleChanged = dto.lifecycle !== undefined && dto.lifecycle !== before.lifecycle;
            const data: Prisma.PlatformFeatureUncheckedUpdateInput = {
                ...(dto.lifecycle !== undefined ? { lifecycle: dto.lifecycle } : {}),
                ...(dto.allowPersonal !== undefined ? { allowPersonal: dto.allowPersonal } : {}),
                ...(dto.allowBusiness !== undefined ? { allowBusiness: dto.allowBusiness } : {}),
                ...(dto.defaultPersonal !== undefined ? { defaultPersonal: dto.defaultPersonal } : {}),
                ...(dto.defaultBusiness !== undefined ? { defaultBusiness: dto.defaultBusiness } : {}),
                ...(dto.minPlan !== undefined ? { minPlan: dto.minPlan } : {}),
                // A notice describes the lifecycle it was written for (a
                // rollback, a coming-soon date): any lifecycle change — out of
                // ROLLED_BACK into BETA or HIDDEN too, not only back to
                // PUBLISHED — clears it unless the request supplies a new one.
                ...(dto.statusMessage !== undefined
                    ? { statusMessage: dto.statusMessage || null }
                    : lifecycleChanged
                      ? { statusMessage: null }
                      : {}),
                ...(lifecycleChanged && dto.lifecycle === 'PUBLISHED' ? { publishedAt: now } : {}),
                ...(lifecycleChanged && before.lifecycle === 'PUBLISHED' ? { unpublishedAt: now } : {}),
                // The reason describes the current rollback only.
                ...(dto.lifecycle === 'ROLLED_BACK'
                    ? { rollbackReason: dto.rollbackReason!.trim() }
                    : lifecycleChanged ? { rollbackReason: null } : {}),
                updatedById: actorId,
            };
            const after = await tx.platformFeature.update({ where: { key }, data });

            await tx.auditLog.create({
                data: {
                    userId: actorId,
                    action:
                        lifecycleChanged && dto.lifecycle && dto.lifecycle in LIFECYCLE_ACTIONS
                            ? LIFECYCLE_ACTIONS[dto.lifecycle as keyof typeof LIFECYCLE_ACTIONS]
                            : AuditAction.PLATFORM_FEATURE_UPDATED,
                    resource: 'platform_feature',
                    resourceId: key,
                    details: {
                        featureKey: key,
                        changes: dto,
                        previous: {
                            lifecycle: before.lifecycle,
                            allowPersonal: before.allowPersonal,
                            allowBusiness: before.allowBusiness,
                            defaultPersonal: before.defaultPersonal,
                            defaultBusiness: before.defaultBusiness,
                            minPlan: before.minPlan,
                        },
                    } as Prisma.InputJsonValue,
                },
            });
            return { before, after };
        });

        // After commit, so no pod can re-cache the old row from this write.
        this.resolver.invalidatePlatformFeatureCache();

        // Both sub-features (PARENT_DISABLED) and hard-requiring modules
        // (DEPENDENCY_DISABLED, e.g. Invoicing on Obligations) cascade offline
        // in the resolver while this feature is withdrawn.
        const withdrawn = after.lifecycle !== 'PUBLISHED' && after.lifecycle !== 'BETA';
        const descendants: FeatureKeyId[] = [];
        for (const queue = [key]; queue.length; ) {
            for (const child of getChildFeatureKeys(queue.shift()!)) {
                descendants.push(child);
                queue.push(child);
            }
        }
        const requiring = getTransitiveDependents(key).filter((k) => !descendants.includes(k));
        const live = withdrawn && (descendants.length || requiring.length)
            ? await this.prisma.platformFeature.findMany({
                  where: {
                      key: { in: [...descendants, ...requiring] },
                      lifecycle: { in: ['PUBLISHED', 'BETA'] },
                  },
                  select: { key: true, lifecycle: true },
              })
            : [];
        const affectedChildren = live.filter((r) => descendants.includes(r.key as FeatureKeyId));
        const liveDependents = live.filter((r) => requiring.includes(r.key as FeatureKeyId));
        const labelOf = (k: string) => getFeatureDefinition(k as FeatureKeyId).label;

        return {
            feature: after,
            previousLifecycle: before.lifecycle,
            affectedChildren,
            liveDependents,
            ...(affectedChildren.length || liveDependents.length
                ? {
                      warning: [
                          affectedChildren.length
                              ? `Unavailable with it: ${affectedChildren.map((c) => labelOf(c.key)).join('; ')}.`
                              : null,
                          liveDependents.length
                              ? `Also unavailable while this is off (require it): ${liveDependents.map((d) => labelOf(d.key)).join('; ')}.`
                              : null,
                      ].filter(Boolean).join(' '),
                  }
                : {}),
        };
    }

    /**
     * Inspect every catalog feature for one workspace as regular members see it
     * (`SYSTEM_ACTOR`), alongside its saved toggle, admin override, lifecycle,
     * and catalog metadata for the Platform Workspaces overrides drawer.
     */
    async getWorkspaceFeatures(workspaceId: string) {
        const workspace = await this.prisma.workspace.findUnique({
            where: { id: workspaceId },
            select: { id: true, name: true, type: true, isActive: true },
        });
        if (!workspace) throw new NotFoundError('Workspace');

        const resolved = await this.resolver.resolveWorkspaceFeatures(workspaceId, SYSTEM_ACTOR);
        return {
            workspaceId: workspace.id,
            workspaceName: workspace.name,
            workspaceType: workspace.type,
            isActive: workspace.isActive,
            features: FEATURE_CATALOG.map((d) => resolved[d.key]),
            catalogMeta: catalogMeta(),
        };
    }

    /**
     * Set or lift a platform override on one workspace (docs §5.4). Never
     * deletes data: FORCE_DISABLE leaves the saved toggle as it was, so
     * lifting it restores exactly the previous state.
     */
    async setWorkspaceFeatureOverride(
        workspaceId: string,
        dto: WorkspaceFeatureOverrideDto,
        actorId: string,
    ) {
        if (!isValidFeatureKey(dto.featureKey)) {
            badRequest('UNKNOWN_FEATURE', `Unknown feature "${dto.featureKey}".`, { feature: dto.featureKey });
        }
        const key = dto.featureKey;
        const def = getFeatureDefinition(key);
        if (def.activationMode === 'CORE_LOCKED') {
            badRequest('FEATURE_CORE_LOCKED', `${def.label} is always on and takes no override.`, { feature: key });
        }

        const workspace = await this.prisma.workspace.findUnique({
            where: { id: workspaceId },
            select: { id: true, name: true, type: true },
        });
        if (!workspace) throw new NotFoundError('Workspace');

        const pf = (await this.resolver.getPlatformFeatures()).get(key) ?? def;
        const eligible = isEligibleForWorkspaceType(pf, workspace.type);
        if (dto.adminOverride === 'FORCE_ENABLE') {
            if (!eligible) {
                badRequest(
                    workspace.type === 'PERSONAL' ? 'PERSONAL_WORKSPACE_UNSUPPORTED' : 'WORKSPACE_TYPE_UNSUPPORTED',
                    `${def.label} cannot be switched on for a ${workspace.type.toLowerCase()} workspace.`,
                    { feature: key },
                );
            }
        }

        const previous = await this.prisma.$transaction(async (tx) => {
            const existing = await tx.workspaceFeature.findUnique({
                where: { workspaceId_featureKey: { workspaceId, featureKey: key } },
                select: { enabled: true, adminOverride: true },
            });
            const now = new Date();
            // Forcing a feature on is also turning it on: a beta pilot runs on
            // the saved toggle, which the workspace may switch off again.
            const turnOn = dto.adminOverride === 'FORCE_ENABLE' && existing?.enabled !== true;

            await tx.workspaceFeature.upsert({
                where: { workspaceId_featureKey: { workspaceId, featureKey: key } },
                create: {
                    workspaceId,
                    featureKey: key,
                    // Without a row the workspace was on its type's default;
                    // keep that as the saved toggle, so lifting a FORCE_DISABLE
                    // later restores exactly what it had.
                    enabled: dto.adminOverride === 'FORCE_ENABLE'
                        ? true
                        : eligible && defaultEnabledFor(pf, workspace.type),
                    source: dto.adminOverride === 'FORCE_ENABLE' ? 'ADMIN_OVERRIDE' : 'DEFAULT',
                    adminOverride: dto.adminOverride,
                    enabledById: dto.adminOverride === 'FORCE_ENABLE' ? actorId : null,
                    disabledAt:
                        dto.adminOverride === 'FORCE_ENABLE' || (eligible && defaultEnabledFor(pf, workspace.type))
                            ? null
                            : now,
                    updatedById: actorId,
                },
                update: {
                    adminOverride: dto.adminOverride,
                    updatedById: actorId,
                    ...(turnOn
                        ? {
                              enabled: true,
                              source: 'ADMIN_OVERRIDE' as const,
                              enabledAt: now,
                              enabledById: actorId,
                              disabledAt: null,
                          }
                        : {}),
                },
            });

            await tx.auditLog.create({
                data: {
                    userId: actorId,
                    workspaceId,
                    action: AuditAction.WORKSPACE_FEATURE_OVERRIDE_SET,
                    resource: 'workspace_feature',
                    resourceId: workspaceId,
                    details: {
                        featureKey: key,
                        workspaceName: workspace.name,
                        from: existing?.adminOverride ?? 'NONE',
                        to: dto.adminOverride,
                        ...(dto.reason ? { reason: dto.reason } : {}),
                        platformAction: AuditAction.ADMIN_WORKSPACE_ACTION,
                    } as Prisma.InputJsonValue,
                },
            });
            return existing?.adminOverride ?? 'NONE';
        });

        // What the workspace's regular members now get.
        const resolved = await this.resolver.resolveWorkspaceFeatures(workspaceId, SYSTEM_ACTOR);
        return {
            workspaceId,
            featureKey: key,
            adminOverride: dto.adminOverride,
            previousOverride: previous,
            resolvedForMembers: resolved[key],
        };
    }
}
