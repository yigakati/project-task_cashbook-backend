import { injectable, inject } from 'tsyringe';
import { AuthProvider, Prisma, PrismaClient, WorkspaceType } from '@prisma/client';
import bcrypt from 'bcryptjs';
import { config, superAdminEmails } from '../../config';
import { AuditAction } from '../../core/types';
import { currencyForCountry } from '../../core/finance';
import {
    provisionWorkspaceAccounting,
    seedDefaultCashbook,
    seedDefaultWalletAccounts,
} from '../../core/ledger/coa.seed';
import { logger } from '../../utils/logger';
import { ReviewAccountDemoSeeder } from './review-account-demo.seed';
import { seedDefaultWorkspaceFeatures } from '../../core/features/workspace-feature-seed';

/** Serialises every replica's attempt per account; held only for the transaction. */
const lockKeyFor = (email: string) => `bootstrap:review-account:${email}`;
const DEFAULT_FIRST_NAME = 'App';
const DEFAULT_LAST_NAME = 'Reviewer';
/** Uganda: UGX books with the local wallets, like most of the product's users. */
const COUNTRY = 'UG';
/** Mirrors AuthService lockout threshold/window so a locked review login is repaired on boot. */
const FAILED_ATTEMPTS_THRESHOLD = 5;
const FAILED_WINDOW_MS = 30 * 60 * 1000;

export type ReviewAccountStatus = 'disabled' | 'refused' | 'unchanged' | 'created' | 'repaired';

export interface ReviewAccountResult {
    status: ReviewAccountStatus;
    email?: string;
    /** What a repair put right. */
    repaired?: string[];
    /** True when isolated fictional demo records were seeded on this pass. */
    demoSeeded?: boolean;
}

export interface ReviewAccountSpec {
    email: string;
    password: string;
    firstName?: string;
    lastName?: string;
    /** Seed isolated fictional Personal + Business demo records when empty. */
    seedDemoData?: boolean;
}

const ownedPersonal = (userId: string) => ({
    ownerId: userId,
    type: WorkspaceType.PERSONAL,
    isActive: true,
});

/**
 * The accounts app-store reviewers (Google Play and Apple App Store) sign in with.
 *
 * Runs on every boot and is idempotent: a healthy account is left alone
 * without taking a lock or writing a row. Otherwise it creates the account
 * — exactly as a verified sign-up would, personal workspace and all — or
 * repairs whatever drifted: a changed password, lost verification, a
 * deactivation, a failed-login lockout, or a missing workspace.
 *
 * Safe with any number of replicas booting at once: the write path runs
 * under a transaction-scoped advisory lock per account and re-checks inside
 * it, so the first replica does the work and the rest find it done. The unique
 * email is the backstop.
 *
 * Deliberately ordinary accounts: never a superadmin, own nothing outside
 * their own isolated workspaces. If a reviewer deletes one (account deletion
 * is part of what both stores review), the anonymised tombstone keeps no
 * email, and the scheduler/next boot recreates a fresh one.
 */
@injectable()
export class ReviewAccountService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private demoSeeder: ReviewAccountDemoSeeder,
    ) {}

    /** Configured store review accounts (Google Play + Apple App Store), deduplicated by email. */
    configuredAccounts(): ReviewAccountSpec[] {
        const raw: ReviewAccountSpec[] = [
            {
                email: config.REVIEW_ACCOUNT_EMAIL,
                password: config.REVIEW_ACCOUNT_PASSWORD,
                firstName: 'App',
                lastName: 'Reviewer',
                seedDemoData: config.REVIEW_ACCOUNT_SEED_DEMO_DATA,
            },
            {
                email: config.APPLE_REVIEW_ACCOUNT_EMAIL,
                password: config.APPLE_REVIEW_ACCOUNT_PASSWORD,
                firstName: 'App Store',
                lastName: 'Reviewer',
                seedDemoData: config.REVIEW_ACCOUNT_SEED_DEMO_DATA,
            },
        ];

        const seen = new Set<string>();
        const out: ReviewAccountSpec[] = [];
        for (const item of raw) {
            const email = item.email.trim().toLowerCase();
            if (!email || !item.password || seen.has(email)) continue;
            seen.add(email);
            out.push({ ...item, email });
        }
        return out;
    }

    /** Ensure every configured app-store review account exists, works, and has demo data if enabled. */
    async ensureAll(): Promise<ReviewAccountResult[]> {
        const specs = this.configuredAccounts();
        if (specs.length === 0) return [{ status: 'disabled' }];
        const results: ReviewAccountResult[] = [];
        for (const spec of specs) {
            results.push(await this.ensure(spec));
        }
        return results;
    }

    async ensure(
        credentials: ReviewAccountSpec = {
            email: config.REVIEW_ACCOUNT_EMAIL,
            password: config.REVIEW_ACCOUNT_PASSWORD,
        },
    ): Promise<ReviewAccountResult> {
        const email = credentials.email.trim().toLowerCase();
        const { password } = credentials;
        const firstName = credentials.firstName?.trim() || DEFAULT_FIRST_NAME;
        const lastName = credentials.lastName?.trim() || DEFAULT_LAST_NAME;
        const wantDemo = Boolean(credentials.seedDemoData);

        if (!email || !password) return { status: 'disabled' };

        // A shared, published password must never open the platform console.
        if (superAdminEmails().includes(email)) {
            logger.error('Review account refused: its email is a configured superadmin', { email });
            return { status: 'refused', email };
        }

        // Fast path: nothing to do, no lock, no writes.
        const initialProblems = await this.problems(this.prisma, email, password);
        if (initialProblems.length === 0) {
            if (!wantDemo) return { status: 'unchanged', email };
            const existing = await this.find(this.prisma, email);
            if (existing) await this.demoSeeder.ensureDemoFeatures(existing.id);
            if (existing && (await this.demoSeeder.needsDemoData(existing.id))) {
                const seeded = await this.demoSeeder.seedIfEmpty(existing.id);
                if (seeded) {
                    return {
                        status: 'repaired',
                        email,
                        repaired: ['demo-data'],
                        demoSeeded: true,
                    };
                }
            }
            return { status: 'unchanged', email };
        }

        // Hash before taking the lock — bcrypt is the slow part.
        const passwordHash = await bcrypt.hash(password, config.BCRYPT_SALT_ROUNDS);
        let result: ReviewAccountResult;
        try {
            result = await this.writeUnderLock(email, password, passwordHash, firstName, lastName);
        } catch (error) {
            // Someone registered the address between our read and our insert
            // without going through the lock (the public sign-up form). One
            // more pass finds their row and repairs it.
            if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
                result = await this.writeUnderLock(
                    email,
                    password,
                    passwordHash,
                    firstName,
                    lastName,
                );
            } else {
                throw error;
            }
        }

        if (wantDemo && (result.status === 'created' || result.status === 'repaired')) {
            const user = await this.find(this.prisma, email);
            if (user && (await this.demoSeeder.seedIfEmpty(user.id))) {
                result.demoSeeded = true;
            }
            if (user) await this.demoSeeder.ensureDemoFeatures(user.id);
        }

        return result;
    }

    /** What's wrong with the account as it stands; empty when it's ready to sign in with. */
    private async problems(
        db: Prisma.TransactionClient | PrismaClient,
        email: string,
        password: string,
    ): Promise<string[]> {
        const user = await this.find(db, email);
        if (!user) return ['missing'];
        const out: string[] = [];
        if (!user.isActive) out.push('inactive');
        if (!user.emailVerified) out.push('unverified');
        if (user.isSuperAdmin) out.push('superadmin');
        if (!user.passwordHash || !(await bcrypt.compare(password, user.passwordHash))) {
            out.push('password');
        }
        const workspace = await db.workspace.findFirst({
            where: ownedPersonal(user.id),
            select: { id: true },
        });
        if (!workspace) out.push('workspace');

        const recentFailures = await db.loginHistory.count({
            where: {
                userId: user.id,
                status: 'FAILED',
                createdAt: { gte: new Date(Date.now() - FAILED_WINDOW_MS) },
            },
        });
        if (recentFailures >= FAILED_ATTEMPTS_THRESHOLD) out.push('locked');

        return out;
    }

    private find(db: Prisma.TransactionClient | PrismaClient, email: string) {
        return db.user.findFirst({
            where: { email: { equals: email, mode: 'insensitive' }, deletedAt: null },
        });
    }

    private async writeUnderLock(
        email: string,
        password: string,
        passwordHash: string,
        firstName: string,
        lastName: string,
    ): Promise<ReviewAccountResult> {
        const lockKey = lockKeyFor(email);
        const result = await this.prisma.$transaction(
            async (tx) => {
                await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;

                // Whoever held the lock before us may already have done it all.
                const problems = await this.problems(tx, email, password);
                if (problems.length === 0) return { status: 'unchanged' as const, email };

                const existing = await this.find(tx, email);
                const user = existing
                    ? await tx.user.update({
                          where: { id: existing.id },
                          data: {
                              isActive: true,
                              emailVerified: true,
                              isSuperAdmin: false,
                              ...(problems.includes('password') && { passwordHash }),
                          },
                      })
                    : await tx.user.create({
                          data: {
                              email,
                              passwordHash,
                              firstName,
                              lastName,
                              provider: AuthProvider.LOCAL,
                              emailVerified: true,
                          },
                      });

                // A reset password ends every session the old one opened, as a
                // normal password reset does.
                if (existing && problems.includes('password')) {
                    await tx.refreshToken.updateMany({
                        where: { userId: user.id, isRevoked: false },
                        data: { isRevoked: true },
                    });
                }

                // Clear recent failed login attempts so a brute-force lockout cannot block store reviewers.
                if (existing && problems.includes('locked')) {
                    await tx.loginHistory.deleteMany({
                        where: {
                            userId: user.id,
                            status: 'FAILED',
                            createdAt: { gte: new Date(Date.now() - FAILED_WINDOW_MS) },
                        },
                    });
                }

                if (problems.includes('missing') || problems.includes('workspace')) {
                    const currency = currencyForCountry(COUNTRY);
                    const workspace = await tx.workspace.create({
                        data: {
                            name: `${firstName} ${lastName}'s Personal`,
                            type: WorkspaceType.PERSONAL,
                            ownerId: user.id,
                            defaultCurrency: currency,
                        },
                    });
                    await provisionWorkspaceAccounting(tx, workspace.id, currency);
                    await seedDefaultWorkspaceFeatures(tx, workspace.id, WorkspaceType.PERSONAL);
                    await seedDefaultWalletAccounts(tx, workspace.id, currency, user.id);
                    await seedDefaultCashbook(tx, workspace.id, currency, user.id);
                }

                await tx.auditLog.create({
                    data: {
                        userId: user.id,
                        action: existing
                            ? AuditAction.REVIEW_ACCOUNT_REPAIRED
                            : AuditAction.REVIEW_ACCOUNT_CREATED,
                        resource: 'user',
                        resourceId: user.id,
                        details: {
                            source: 'review-account-bootstrap',
                            problems,
                        } as Prisma.InputJsonValue,
                    },
                });

                return existing
                    ? { status: 'repaired' as const, email, repaired: problems }
                    : { status: 'created' as const, email };
            },
            { timeout: 30_000 },
        );

        if (result.status !== 'unchanged') logger.info('Review account ensured', result);
        return result;
    }
}
