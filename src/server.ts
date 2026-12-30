import 'reflect-metadata';
import { startHousingScheduler } from './jobs/housingScheduler';
import './config/container';
import app from './app';
import { config } from './config';
import { logger } from './utils/logger';
import { getPrismaClient } from './config/database';
import { getRedisClient } from './config/redis';
import { ensureBucket } from './config/minio';
import { startWorkers, stopWorkers } from './workers';
import { startDeadlineScheduler } from './jobs/deadlineScheduler';
import { startMaintenanceScheduler } from './jobs/maintenanceScheduler';
import { startAttendanceScheduler } from './jobs/attendanceScheduler';
import { startAccountDeletionScheduler } from './jobs/accountDeletionScheduler';
import { startTargetsScheduler } from './jobs/targetsScheduler';
import { startGoalsScheduler } from './jobs/goalsScheduler';
import { verifyEmailTransport } from './config/email';
import { PlatformService } from './modules/platform/platform.service';
import { ReviewAccountService } from './modules/platform/review-account.service';
import { FeatureBootstrapService } from './core/features/feature-bootstrap.service';
import { runBootFeatureBackfill } from './core/features/feature-backfill-boot';
import { FeatureResolverService } from './core/features/feature-resolver.service';

const PORT = config.PORT;

async function bootstrap() {
    try {
        // Test database connection
        const prisma = getPrismaClient();
        await prisma.$connect();
        logger.info('✅ Database connected');

        // Test Redis connection
        try {
            const redis = getRedisClient();
            await redis.ping();
            logger.info('✅ Redis connected');
            // Hear other pods' platform-feature cache invalidations; without
            // Redis the resolver's 30-second TTL still converges.
            const { container } = await import('tsyringe');
            container.resolve(FeatureResolverService).startInvalidationListener(redis);
        } catch (redisError) {
            logger.warn('⚠️  Redis connection failed, some features may be degraded', { error: redisError });
        }

        // Ensure MinIO bucket exists
        try {
            await ensureBucket();
        } catch (minioError) {
            logger.warn('⚠️  MinIO connection failed, file features may be degraded', { error: minioError });
        }

        // Make superadmin grants match SUPER_ADMIN_EMAILS. Non-fatal: a failure
        // here must not stop the API from serving.
        try {
            const { container } = await import('tsyringe');
            const result = await container.resolve(PlatformService).reconcileSuperAdmins();
            logger.info('Superadmin reconciliation complete', {
                configured: result.configured.length,
                promoted: result.promoted.length,
                demoted: result.demoted.length,
            });
        } catch (error) {
            logger.warn('⚠️  Superadmin reconciliation failed', { error });
        }

        // Insert any catalog feature missing from platform_features (a key
        // shipped in this deploy). Insert-only: never resets an admin's
        // lifecycle or defaults. Before the review accounts, which seed
        // feature rows. Non-fatal: seeding skips keys without a platform row.
        try {
            const { container } = await import('tsyringe');
            await container.resolve(FeatureBootstrapService).run();
        } catch (error) {
            logger.warn('⚠️  Feature catalog bootstrap failed', { error });
        }

        // Give every workspace its saved feature rows (docs §8). One pod does
        // it, under an advisory lock, once per catalog fingerprint; every
        // other boot is a single marker read. Non-fatal: until it completes,
        // a workspace without rows resolves to the platform defaults.
        try {
            const outcome = await runBootFeatureBackfill(prisma);
            if (outcome.ran) {
                logger.info('✅ Workspace feature backfill complete', {
                    fingerprint: outcome.fingerprint,
                    ...outcome.result,
                });
            } else {
                logger.info('Workspace feature backfill skipped', {
                    fingerprint: outcome.fingerprint,
                    reason: outcome.reason,
                });
            }
        } catch (error) {
            logger.warn('⚠️  Workspace feature backfill failed; will retry on next boot', { error });
        }

        // Make sure the app-store review sign-ins (Play Store & Apple App Store)
        // exist, work, and carry isolated demo data. Idempotent and safe across
        // replicas (advisory lock); non-fatal like the above.
        try {
            const { container } = await import('tsyringe');
            const results = await container.resolve(ReviewAccountService).ensureAll();
            logger.info('Review account checks complete', {
                accounts: results.map((r) => ({
                    status: r.status,
                    email: r.email,
                    demoSeeded: r.demoSeeded,
                })),
            });
        } catch (error) {
            logger.warn('⚠️  Review account check failed', { error });
        }

        // Start BullMQ workers
        let workers: ReturnType<typeof startWorkers> | null = null;
        let schedulerInterval: NodeJS.Timeout | null = null;
        let maintenanceInterval: NodeJS.Timeout | null = null;
        let attendanceInterval: NodeJS.Timeout | null = null;
        let accountDeletionInterval: NodeJS.Timeout | null = null;
        let housingInterval: NodeJS.Timeout | null = null;
        let targetsInterval: NodeJS.Timeout | null = null;
        let goalsInterval: NodeJS.Timeout | null = null;
        try {
            workers = startWorkers();
            // One clear line at boot beats discovering the problem from a user
            // whose invite never arrived. Deliberately not awaited into the
            // startup path — a slow SMTP host must not delay accepting traffic.
            void verifyEmailTransport();
            schedulerInterval = startDeadlineScheduler();
            maintenanceInterval = startMaintenanceScheduler();
            attendanceInterval = startAttendanceScheduler();
            accountDeletionInterval = startAccountDeletionScheduler();
            targetsInterval = startTargetsScheduler();
            goalsInterval = startGoalsScheduler();
        } catch (workerError) {
            logger.warn('⚠️  Failed to start workers, background jobs will not process', { error: workerError });
        }

        // Housing reminders write in-app notifications directly and can run
        // even when the queue workers are unavailable.
        housingInterval = startHousingScheduler();

        // Start HTTP server
        const server = app.listen(PORT, () => {
            logger.info(`🚀 Server running on port ${PORT} in ${config.NODE_ENV} mode`);
        });

        // ─── Graceful Shutdown ─────────────────────────────
        const shutdown = async (signal: string) => {
            logger.info(`${signal} received. Starting graceful shutdown...`);

            server.close(async () => {
                logger.info('HTTP server closed');

                try {
                    await prisma.$disconnect();
                    logger.info('Database disconnected');
                } catch (err) {
                    logger.error('Error disconnecting database', { error: err });
                }

                try {
                    const { container } = await import('tsyringe');
                    await container.resolve(FeatureResolverService).stopInvalidationListener();
                } catch (err) {
                    logger.error('Error stopping feature cache listener', { error: err });
                }

                try {
                    const redis = getRedisClient();
                    redis.disconnect();
                    logger.info('Redis disconnected');
                } catch (err) {
                    logger.error('Error disconnecting Redis', { error: err });
                }

                // Stop BullMQ workers and scheduler
                if (schedulerInterval) clearInterval(schedulerInterval);
                if (maintenanceInterval) clearInterval(maintenanceInterval);
                if (attendanceInterval) clearInterval(attendanceInterval);
                if (accountDeletionInterval) clearInterval(accountDeletionInterval);
                if (housingInterval) clearInterval(housingInterval);
                if (targetsInterval) clearInterval(targetsInterval);
                if (goalsInterval) clearInterval(goalsInterval);
                if (workers) {
                    try {
                        await stopWorkers(workers);
                    } catch (err) {
                        logger.error('Error stopping workers', { error: err });
                    }
                }

                logger.info('Graceful shutdown complete');
                process.exit(0);
            });

            // Force shutdown after 30 seconds
            setTimeout(() => {
                logger.error('Forced shutdown after timeout');
                process.exit(1);
            }, 30000);
        };

        process.on('SIGTERM', () => shutdown('SIGTERM'));
        process.on('SIGINT', () => shutdown('SIGINT'));

        // Handle unhandled rejections
        process.on('unhandledRejection', (reason, promise) => {
            logger.error('Unhandled rejection', { reason, promise });
        });

        process.on('uncaughtException', (error) => {
            logger.error('Uncaught exception', { error });
            process.exit(1);
        });
    } catch (error) {
        logger.error('Failed to start server', { error });
        process.exit(1);
    }
}

bootstrap();
