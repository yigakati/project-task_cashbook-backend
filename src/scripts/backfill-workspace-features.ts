/**
 * Give every existing workspace its saved feature rows (docs §8).
 *
 *   npm run features:backfill            # skips if already done for this catalog
 *   npm run features:backfill -- --force # runs again regardless of the marker
 *
 * The server runs the same backfill automatically at boot (one pod, under an
 * advisory lock, once per catalog fingerprint); this CLI is for running it by
 * hand — ahead of a deploy, or to re-check after a data repair. Idempotent and
 * insert-only: safe to run repeatedly, and after a partial run.
 */
import 'reflect-metadata';
import 'dotenv/config';
import { PrismaClient } from '@prisma/client';
import { runBootFeatureBackfill } from '../core/features/feature-backfill-boot';

async function main(): Promise<void> {
    const prisma = new PrismaClient();
    try {
        const force = process.argv.includes('--force');
        const started = Date.now();
        const outcome = await runBootFeatureBackfill(prisma, {
            force,
            onBatch: (done) => console.log(`  … ${done} workspaces processed`),
        });
        if (!outcome.ran) {
            console.log(
                outcome.reason === 'UP_TO_DATE'
                    ? `Already backfilled for catalog ${outcome.fingerprint}; nothing to do (use --force to run anyway).`
                    : 'Another process is running the backfill right now; nothing done.',
            );
            return;
        }
        const { result } = outcome;
        console.log(
            [
                'Workspace feature backfill complete',
                `  catalog fingerprint:    ${outcome.fingerprint}`,
                `  platform rows inserted: ${result.platformRowsInserted}`,
                `  workspaces scanned:     ${result.workspaces}`,
                `  rows created:           ${result.rowsCreated}`,
                `  rows ON from data:      ${result.rowsFromData}`,
                `  took:                   ${Date.now() - started} ms`,
            ].join('\n'),
        );
    } finally {
        await prisma.$disconnect();
    }
}

main().catch((err) => {
    console.error('Workspace feature backfill failed:', err);
    process.exit(1);
});
