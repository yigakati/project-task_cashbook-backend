/**
 * The workspace feature backfill, run automatically at boot (docs §8).
 *
 * Every pod calls `runBootFeatureBackfill` on start; at most one does the
 * work. A transaction-scoped Postgres advisory lock picks the winner (the
 * others skip immediately and boot on), and a `platform_settings` marker
 * holding a fingerprint of the catalog's keys makes every later boot a single
 * read — until a release adds a feature key, which changes the fingerprint
 * and runs the (insert-only, idempotent) backfill once more to give every
 * workspace its row for the new key.
 *
 * The lock is held by the transaction's own connection while the backfill
 * runs on the ordinary pool: it is a mutex, not the unit of work, so a long
 * backfill never becomes one long transaction. If the backfill outlives the
 * transaction timeout, the work already done stays done and the next boot
 * finishes it (the marker is only written on completion).
 */
import { createHash } from 'node:crypto';
import { Prisma, PrismaClient } from '@prisma/client';
import { FEATURE_KEYS } from './feature-catalog';
import { type BackfillResult, backfillWorkspaceFeatures } from './feature-backfill';

export const FEATURE_BACKFILL_MARKER_KEY = 'workspace_feature_backfill';
const LOCK_KEY = 'inchange:workspace-feature-backfill';
const LOCK_HOLD_MS = 30 * 60 * 1000;

/** Changes exactly when the set of catalog keys changes. */
export function catalogFingerprint(keys: readonly string[] = FEATURE_KEYS): string {
    return createHash('sha256').update([...keys].sort().join('\n')).digest('hex').slice(0, 16);
}

export type BootBackfillOutcome =
    | { ran: true; fingerprint: string; result: BackfillResult }
    | { ran: false; fingerprint: string; reason: 'UP_TO_DATE' | 'LOCKED_ELSEWHERE' };

export async function readBackfillMarker(
    db: PrismaClient | Prisma.TransactionClient,
): Promise<{ fingerprint?: string; completedAt?: string } | null> {
    const row = await db.platformSetting.findUnique({
        where: { key: FEATURE_BACKFILL_MARKER_KEY },
        select: { value: true },
    });
    return (row?.value as { fingerprint?: string; completedAt?: string } | undefined) ?? null;
}

export async function runBootFeatureBackfill(
    prisma: PrismaClient,
    options: { force?: boolean; onBatch?: (done: number) => void } = {},
): Promise<BootBackfillOutcome> {
    const fingerprint = catalogFingerprint();

    // The common case — already done for this catalog — costs one read and
    // never touches the lock.
    if (!options.force && (await readBackfillMarker(prisma))?.fingerprint === fingerprint) {
        return { ran: false, fingerprint, reason: 'UP_TO_DATE' };
    }

    return prisma.$transaction(
        async (tx) => {
            const [{ locked }] = await tx.$queryRaw<Array<{ locked: boolean }>>`
                SELECT pg_try_advisory_xact_lock(hashtextextended(${LOCK_KEY}, 0)) AS locked`;
            if (!locked) return { ran: false as const, fingerprint, reason: 'LOCKED_ELSEWHERE' as const };

            // Another pod may have finished while this one waited to look.
            if (!options.force && (await readBackfillMarker(tx))?.fingerprint === fingerprint) {
                return { ran: false as const, fingerprint, reason: 'UP_TO_DATE' as const };
            }

            const result = await backfillWorkspaceFeatures(prisma, { onBatch: options.onBatch });
            const value = {
                fingerprint,
                completedAt: new Date().toISOString(),
                ...result,
            } as unknown as Prisma.InputJsonValue;
            await tx.platformSetting.upsert({
                where: { key: FEATURE_BACKFILL_MARKER_KEY },
                create: { key: FEATURE_BACKFILL_MARKER_KEY, value },
                update: { value },
            });
            return { ran: true as const, fingerprint, result };
        },
        { maxWait: 10_000, timeout: LOCK_HOLD_MS },
    );
}
