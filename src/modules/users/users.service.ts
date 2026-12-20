import { injectable, inject } from 'tsyringe';
import { PrismaClient } from '@prisma/client';
import { UsersRepository } from './users.repository';
import { NotFoundError } from '../../core/errors/AppError';
import { UpdateProfileDto } from './users.dto';
import {
    isPlatformSettingEnabled,
    PLATFORM_SETTINGS,
} from '../platform/platform-settings.service';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import type { FeatureKeyId } from '../../core/features/feature-catalog';

/**
 * Person-scoped counterparty surfaces (docs/feature-control-architecture.md
 * §2.4): things that reach a user as a recipient, whatever modules their own
 * workspaces have switched on.
 */
export interface UserPortals {
    hasTenancies: boolean;
    /** Always false until WORKFORCE_HR ships its documents. */
    hasWorkDocuments: boolean;
    pendingSharedEntries: number;
    pendingPeerLinks: number;
    pendingStockRequests: number;
    activeOrPendingBorrowedRentals: number;
}

@injectable()
export class UsersService {
    constructor(
        private usersRepository: UsersRepository,
        @inject('PrismaClient') private prisma: PrismaClient,
        private featureResolver: FeatureResolverService,
    ) { }

    async getProfile(userId: string) {
        const user = await this.usersRepository.findById(userId);
        if (!user) {
            throw new NotFoundError('User');
        }

        // Platform-wide switches the client needs in order to show the right
        // actions. Carried on the profile it already loads, so gating a button
        // costs no extra request — and the endpoints enforce them regardless.
        const [manualContactsEnabled, pendingDeletion, portals] = await Promise.all([
            isPlatformSettingEnabled(this.prisma, PLATFORM_SETTINGS.MANUAL_CONTACTS),
            // Signing in during the grace period has to offer the way back.
            this.prisma.accountDeletionRequest.findFirst({
                where: { userId, status: { in: ['SCHEDULED', 'BLOCKED', 'PROCESSING'] } },
                select: { id: true, status: true, scheduledFor: true },
            }),
            this.getPortals(userId, user.isSuperAdmin),
        ]);

        return {
            ...this.toProfileResponse(user),
            platform: { manualContactsEnabled },
            portals,
            pendingDeletion,
        };
    }

    /**
     * Counts for the person-scoped portals, all in parallel and each on an
     * indexed column. A portal whose feature is globally HIDDEN or
     * ROLLED_BACK reads as empty for regular users, so a kill-switch also
     * hides the inbox; superadmins still see it.
     */
    async getPortals(userId: string, isSuperAdmin = false): Promise<UserPortals> {
        const actor = { userId, isSuperAdmin };
        const withdrawn = (key: FeatureKeyId) => this.featureResolver.isGloballyWithdrawn(key, actor);
        const [housingOff, sharedOff, peerOff, transfersOff, rentalsOff] = await Promise.all([
            withdrawn('HOUSING'),
            withdrawn('CASHBOOKS.SHARED_ENTRIES'),
            withdrawn('OBLIGATIONS.PEER_LINKS'),
            withdrawn('INVENTORY.STOCK_TRANSFERS'),
            withdrawn('INVENTORY.ITEM_RENTALS'),
        ]);
        const zero = Promise.resolve(0);

        const [tenancy, pendingSharedEntries, pendingPeerLinks, pendingStockRequests, borrowedRentals] =
            await Promise.all([
                // Pending (invited), active or ended tenancies — not cancelled or declined ones.
                housingOff
                    ? Promise.resolve(null)
                    : this.prisma.housingTenancy.findFirst({
                          where: {
                              tenantUserId: userId,
                              // As /my-tenancies lists them: a deactivated
                              // landlord workspace's tenancies are not shown.
                              workspace: { isActive: true },
                              status: { in: ['ACTIVE', 'ENDED'] },
                              OR: [
                                  { invitationStatus: null },
                                  { invitationStatus: { in: ['PENDING', 'ACCEPTED'] } },
                              ],
                          },
                          select: { id: true },
                      }),
                sharedOff
                    ? zero
                    : this.prisma.sharedEntry.count({
                          where: { recipientUserId: userId, status: 'PENDING' },
                      }),
                peerOff
                    ? zero
                    : this.prisma.peerLink.count({
                          where: { counterpartyUserId: userId, status: 'PENDING' },
                      }),
                // Waiting on this user: a request they must answer as the
                // vendor, or stock sent to them they must confirm receiving.
                transfersOff
                    ? zero
                    : this.prisma.stockTransfer.count({
                          where: {
                              OR: [
                                  { senderUserId: userId, status: 'PENDING' },
                                  { recipientUserId: userId, status: 'SENT' },
                              ],
                          },
                      }),
                // Rentals of someone else's items: offered, or accepted and not yet returned.
                rentalsOff
                    ? zero
                    : this.prisma.rentalAgreement.count({
                          where: {
                              borrowerUserId: userId,
                              OR: [
                                  { status: 'PENDING' },
                                  {
                                      status: 'ACCEPTED',
                                      OR: [
                                          { rentalId: null },
                                          { rental: { status: { in: ['DRAFT', 'ACTIVE', 'OVERDUE'] } } },
                                      ],
                                  },
                              ],
                          },
                      }),
            ]);

        return {
            hasTenancies: tenancy !== null,
            hasWorkDocuments: false,
            pendingSharedEntries,
            pendingPeerLinks,
            pendingStockRequests,
            activeOrPendingBorrowedRentals: borrowedRentals,
        };
    }

    async updateProfile(userId: string, dto: UpdateProfileDto) {
        const user = await this.usersRepository.findById(userId);
        if (!user) {
            throw new NotFoundError('User');
        }

        const updated = await this.usersRepository.updateProfile(userId, dto);
        return this.toProfileResponse(updated);
    }

    /**
     * `hasPassword` and `linkedProviders` are what the account-settings page
     * uses to decide "set up password" vs. "change password", and to show
     * which of Google/OC are connected — never the raw hash or the
     * join-table shape.
     */
    private toProfileResponse<T extends { passwordHash: string | null; linkedIdentities: { provider: string }[] }>(
        user: T,
    ) {
        const { passwordHash, linkedIdentities, ...rest } = user;
        return {
            ...rest,
            hasPassword: Boolean(passwordHash),
            linkedProviders: linkedIdentities.map((identity) => identity.provider),
        };
    }
}
