/**
 * Give every existing workspace its saved feature rows (docs §8).
 *
 *   npm run features:backfill
 *
 * Idempotent and insert-only: safe to run repeatedly, and after a partial run.
 * Run once after deploying migration 0043, before any feature is enforced.
 */
import 'reflect-metadata';
import 'dotenv/config';
import { PrismaClient } from '@prisma/client';
import { backfillWorkspaceFeatures } from '../core/features/feature-backfill';

async function main(): Promise<void> {
    const prisma = new PrismaClient();
    try {
        const started = Date.now();
        const result = await backfillWorkspaceFeatures(prisma, {
            onBatch: (done) => console.log(`  … ${done} workspaces processed`),
        });
        console.log(
            [
                'Workspace feature backfill complete',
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
