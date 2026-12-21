import { inject, injectable } from 'tsyringe';
import { Prisma, PrismaClient } from '@prisma/client';
import { NotFoundError } from '../../core/errors/AppError';
import { AuditAction } from '../../core/types';
import {
    FEATURE_CATALOG,
    type FeatureDefinition,
    type WorkspaceTypeId,
} from '../../core/features/feature-catalog';
import type { FeatureActor, ResolvedFeature } from '../../core/features/feature-resolution';
import {
    FeatureResolverService,
    WORKSPACE_FEATURE_RESOLVE_SELECT,
} from '../../core/features/feature-resolver.service';
import {
    type PlannedFeatureWrite,
    planFeatureToggle,
    savedToggles,
} from '../../core/features/feature-toggle';
import type { UpdateWorkspaceFeaturesDto } from './workspace-features.dto';

type DbClient = PrismaClient | Prisma.TransactionClient;

/** What Settings and the wizard need to draw a feature, beyond its state. */
export interface FeatureCatalogMeta {
    key: FeatureDefinition['key'];
    parentKey: FeatureDefinition['parentKey'];
    group: FeatureDefinition['group'];
    label: string;
    description: string;
    requires: FeatureDefinition['requires'];
    hasQuickSetup: boolean;
}

export function catalogMeta(): FeatureCatalogMeta[] {
    return FEATURE_CATALOG.map((d) => ({
        key: d.key,
        parentKey: d.parentKey,
        group: d.group,
        label: d.label,
        description: d.description,
        requires: [...d.requires],
        hasQuickSetup: d.hasQuickSetup,
    }));
}

/**
 * Write planned feature rows. Never touches `adminOverride`. Returns the
 * writes that changed the saved toggle (the ones worth an audit entry).
 */
export async function applyFeatureWrites(
    tx: Prisma.TransactionClient,
    workspaceId: string,
    writes: readonly PlannedFeatureWrite[],
    previous: ReadonlyMap<string, boolean>,
    actorId: string,
): Promise<PlannedFeatureWrite[]> {
    const now = new Date();
    const changed: PlannedFeatureWrite[] = [];
    for (const w of writes) {
        await tx.workspaceFeature.upsert({
            where: { workspaceId_featureKey: { workspaceId, featureKey: w.key } },
            create: {
                workspaceId,
                featureKey: w.key,
                enabled: w.enabled,
                source: w.source,
                enabledAt: now,
                enabledById: w.enabled ? actorId : null,
                disabledAt: w.enabled ? null : now,
                updatedById: actorId,
            },
            update: {
                enabled: w.enabled,
                source: w.source,
                updatedById: actorId,
                ...(w.enabled
                    ? previous.get(w.key) === true
                        ? {}
                        : { enabledAt: now, enabledById: actorId, disabledAt: null }
                    : { disabledAt: now }),
            },
        });
        if (previous.get(w.key) !== w.enabled) changed.push(w);
    }
    return changed;
}

/**
 * Workspace Settings → Features & Modules (docs §5.2), and the wizard's
 * picker (§5.3). Every decision is the resolver's or the pure planner's;
 * this service loads their inputs and writes their answer.
 */
@injectable()
export class WorkspaceFeaturesService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private resolver: FeatureResolverService,
    ) {}

    async getWorkspaceFeatures(workspaceId: string, actor: FeatureActor) {
        const workspace = await this.prisma.workspace.findUnique({
            where: { id: workspaceId },
            select: { id: true, type: true },
        });
        if (!workspace) throw new NotFoundError('Workspace');
        const resolved = await this.resolver.resolveWorkspaceFeatures(workspaceId, actor);
        return {
            workspaceId,
            workspaceType: workspace.type,
            features: FEATURE_CATALOG.map((d) => resolved[d.key]),
            catalogMeta: catalogMeta(),
        };
    }

    async updateWorkspaceFeatures(
        workspaceId: string,
        actor: FeatureActor & { userId: string },
        dto: UpdateWorkspaceFeaturesDto,
    ) {
        const changed = await this.prisma.$transaction(async (tx) => {
            // One batch at a time per workspace, so two admins toggling at
            // once cannot each pass the dependency check against the other's
            // stale state.
            await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${`workspace-features:${workspaceId}`}, 0))`;

            const workspace = await tx.workspace.findUnique({
                where: { id: workspaceId },
                select: {
                    id: true,
                    type: true,
                    ownerId: true,
                    features: { select: WORKSPACE_FEATURE_RESOLVE_SELECT },
                },
            });
            if (!workspace) throw new NotFoundError('Workspace');

            const ctx = await this.toggleContext(tx, workspace, actor);
            const writes = planFeatureToggle(ctx, dto.changes, {
                cascadeDependents: dto.cascadeDependents,
            });
            const applied = await applyFeatureWrites(
                tx,
                workspaceId,
                writes,
                savedToggles(ctx),
                actor.userId,
            );

            for (const w of applied) {
                await tx.auditLog.create({
                    data: {
                        userId: actor.userId,
                        workspaceId,
                        action: w.enabled
                            ? AuditAction.WORKSPACE_FEATURE_ENABLED
                            : AuditAction.WORKSPACE_FEATURE_DISABLED,
                        resource: 'workspace_feature',
                        resourceId: workspaceId,
                        details: {
                            featureKey: w.key,
                            source: w.source,
                            cascaded: w.cascaded,
                            ...(w.source === 'ADMIN_PREVIEW_TOGGLE' ? { adminPreview: true } : {}),
                        } as Prisma.InputJsonValue,
                    },
                });
            }
            return applied;
        });

        const resolved = await this.resolver.resolveWorkspaceFeatures(workspaceId, actor);
        return {
            workspaceId,
            changed: changed.map((w) => ({
                featureKey: w.key,
                enabled: w.enabled,
                cascaded: w.cascaded,
            })),
            resolvedFeatures: resolved,
        };
    }

    /** The planner's inputs for an existing workspace, read through `db`. */
    async toggleContext(
        db: DbClient,
        workspace: {
            id: string;
            type: WorkspaceTypeId;
            ownerId: string;
            features: Array<{ featureKey: string; enabled: boolean; source: any; adminOverride: any }>;
        },
        actor: FeatureActor,
    ) {
        const platform = await this.resolver.getPlatformFeatures(db);
        const resolved = (await this.resolver.resolveForWorkspaces([workspace], actor, db)).get(
            workspace.id,
        )!;
        return {
            workspaceType: workspace.type,
            platform,
            rows: new Map(workspace.features.map((f) => [f.featureKey, f])),
            resolved,
            isSuperAdmin: actor.isSuperAdmin,
        };
    }

    /**
     * The feature picker for a brand-new workspace of `workspaceType`, as the
     * caller (its future owner) would see it: platform defaults pre-selected,
     * plan limits applied, and unpublished items only for a superadmin, as
     * explicit opt-in previews. Ineligible and withdrawn items are left out.
     */
    async setupCatalog(workspaceType: WorkspaceTypeId, actor: FeatureActor & { userId: string }) {
        // A brand-new workspace, and the same workspace with every module on:
        // the second says which sub-features come with their module when it
        // is chosen (the first has them all resting under unchosen parents).
        const everyModuleOn = FEATURE_CATALOG.filter((d) => d.parentKey === null).map((d) => ({
            featureKey: d.key,
            enabled: true,
            source: 'DEFAULT' as const,
            adminOverride: 'NONE' as const,
        }));
        const both = await this.resolver.resolveForWorkspaces(
            [
                { id: 'new', type: workspaceType, ownerId: actor.userId, features: [] },
                { id: 'with-modules', type: workspaceType, ownerId: actor.userId, features: everyModuleOn },
            ],
            actor,
        );
        const resolved = both.get('new')!;
        const withModules = both.get('with-modules')!;

        const items = FEATURE_CATALOG.flatMap((d) => {
            const f: ResolvedFeature = resolved[d.key];
            if (!f.visibleInSettings) return [];
            return [
                {
                    key: d.key,
                    parentKey: d.parentKey,
                    group: d.group,
                    label: d.label,
                    description: d.description,
                    requires: [...d.requires],
                    hasQuickSetup: d.hasQuickSetup,
                    lifecycle: f.lifecycle,
                    coreLocked: d.activationMode === 'CORE_LOCKED',
                    // Included by default for the type: shown as included, never a choice.
                    defaultLocked: f.defaultLocked,
                    /** InChange manages it; it follows its parent with the platform default. */
                    subFeature: d.parentKey !== null,
                    /** For a sub-feature: whether it is live once its module is (the "Includes" line). */
                    ...(d.parentKey !== null ? { includedWithParent: withModules[d.key].enabled } : {}),
                    selectable: f.canToggle,
                    defaultSelected: f.enabled,
                    isAdminPreview: f.adminPreviewAvailable,
                    ...(f.canToggle || f.enabled ? {} : { reason: f.reason }),
                    statusMessage: f.statusMessage ?? null,
                },
            ];
        });
        return { workspaceType, features: items };
    }
}
