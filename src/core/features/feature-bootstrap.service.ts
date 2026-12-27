import { inject, injectable } from 'tsyringe';
import { Prisma, PrismaClient } from '@prisma/client';
import { logger } from '../../utils/logger';
import { FEATURE_CATALOG, type FeatureDefinition } from './feature-catalog';

type DbClient = PrismaClient | Prisma.TransactionClient;

function toPlatformRow(d: FeatureDefinition): Prisma.PlatformFeatureCreateManyInput {
    return {
        key: d.key,
        parentKey: d.parentKey,
        lifecycle: d.initialLifecycle,
        activationMode: d.activationMode,
        allowPersonal: d.allowPersonal,
        allowBusiness: d.allowBusiness,
        defaultPersonal: d.defaultPersonal,
        defaultBusiness: d.defaultBusiness,
        publishedAt: d.initialLifecycle === 'PUBLISHED' ? new Date() : null,
    };
}

/**
 * Insert every catalog key missing from `platform_features`, parents before
 * children (the self-referencing FK needs the parent row first).
 *
 * Insert-only (`ON CONFLICT DO NOTHING`): a row that exists is owned by the
 * platform admins — its lifecycle, defaults and plan are theirs to change —
 * so a deploy never resets what they set. Returns how many rows were added.
 */
export async function syncPlatformFeatureCatalog(db: DbClient): Promise<number> {
    const roots = FEATURE_CATALOG.filter((d) => d.parentKey === null).map(toPlatformRow);
    const children = FEATURE_CATALOG.filter((d) => d.parentKey !== null).map(toPlatformRow);
    const a = await db.platformFeature.createMany({ data: roots, skipDuplicates: true });
    const b = await db.platformFeature.createMany({ data: children, skipDuplicates: true });
    return a.count + b.count;
}

/** Runs at server boot so a newly shipped catalog key exists before anything resolves it. */
@injectable()
export class FeatureBootstrapService {
    constructor(@inject('PrismaClient') private prisma: PrismaClient) {}

    async run(): Promise<number> {
        const inserted = await syncPlatformFeatureCatalog(this.prisma);
        if (inserted > 0) {
            logger.info(`Feature catalog: added ${inserted} missing platform feature row(s)`);
        }
        return inserted;
    }
}
