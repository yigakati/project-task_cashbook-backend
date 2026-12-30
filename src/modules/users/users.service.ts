import { injectable, inject } from 'tsyringe';
import { PrismaClient } from '@prisma/client';
import { UsersRepository } from './users.repository';
import { AppError, NotFoundError } from '../../core/errors/AppError';
import { UpdateProfileDto } from './users.dto';
import { isPlatformSettingEnabled, PLATFORM_SETTINGS } from '../platform/platform-settings.service';
import {
    FeatureResolverService,
    withdrawalChain,
} from '../../core/features/feature-resolver.service';
import {
    type FeatureKeyId,
    type FeatureLifecycleId,
    getFeatureDefinition,
} from '../../core/features/feature-catalog';

/**
 * Person-scoped counterparty surfaces (docs/feature-control-architecture.md
 * §2.4): things that reach a user as a recipient, whatever modules their own
 * workspaces have switched on.
 */
export interface UserPortals {
    hasTenancies: boolean;
    /** Pending tenancy invitations + pending incoming housing contact requests. */
    pendingTenancyInvites: number;
    /** Always false until WORKFORCE_HR ships its documents. */
    hasWorkDocuments: boolean;
    pendingSharedEntries: number;
    pendingPeerLinks: number;
    pendingStockRequests: number;
    activeOrPendingBorrowedRentals: number;
}

type GatedPortalKey = Exclude<keyof UserPortals, 'pendingTenancyInvites'>;

/** Which feature each portal answers to, for the superadmin preview map. */
const PORTAL_FEATURES: Record<GatedPortalKey, FeatureKeyId> = {
    hasTenancies: 'HOUSING',
    hasWorkDocuments: 'WORKFORCE_HR',
    pendingSharedEntries: 'CASHBOOKS.SHARED_ENTRIES',
    pendingPeerLinks: 'OBLIGATIONS.PEER_LINKS',
    pendingStockRequests: 'INVENTORY.STOCK_TRANSFERS',
    activeOrPendingBorrowedRentals: 'INVENTORY.ITEM_RENTALS',
};

/**
 * For a superadmin only: the portals whose feature (or an ancestor) is not
 * published, with that lifecycle — so the client can badge them "Admin
 * Preview" instead of showing them as live. Portals not listed are live.
 */
export type UserPortalsPreview = Partial<Record<keyof UserPortals, FeatureLifecycleId>>;

/** How withdrawn a lifecycle is; the strongest across a feature's chain wins. */
const WITHDRAWAL_RANK: Record<FeatureLifecycleId, number> = {
    PUBLISHED: 0,
    BETA: 1,
    COMING_SOON: 2,
    HIDDEN: 3,
    ROLLED_BACK: 4,
};

@injectable()
export class UsersService {
    constructor(
        private usersRepository: UsersRepository,
        @inject('PrismaClient') private prisma: PrismaClient,
        private featureResolver: FeatureResolverService,
    ) {}

    async getProfile(userId: string) {
        const user = await this.usersRepository.findById(userId);
        if (!user) {
            throw new NotFoundError('User');
        }
        // Read from the database row, never the JWT claim.
        const superAdmin = Boolean(user.isSuperAdmin && user.isActive);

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
            this.getPortals(userId, superAdmin),
        ]);

        return {
            ...this.toProfileResponse(user),
            platform: { manualContactsEnabled },
            portals,
            // Counts above are returned to a superadmin even for unpublished
            // portals; this says which of them are previews.
            ...(superAdmin ? { portalsPreview: await this.getPortalsPreview() } : {}),
            pendingDeletion,
        };
    }

    async getPortalsPreview(): Promise<UserPortalsPreview> {
        const platform = await this.featureResolver.getPlatformFeatures();
        const preview: UserPortalsPreview = {};
        for (const [portal, feature] of Object.entries(PORTAL_FEATURES) as Array<
            [keyof UserPortals, FeatureKeyId]
        >) {
            // The portal is as withdrawn as the most withdrawn of the feature
            // and what it depends on: a BETA child under a ROLLED_BACK parent
            // is rolled back, and so is Item rentals under a rolled-back
            // Inventory.
            let strongest: FeatureLifecycleId = 'PUBLISHED';
            for (const key of withdrawalChain(feature)) {
                const lifecycle =
                    platform.get(key)?.lifecycle ?? getFeatureDefinition(key).initialLifecycle;
                if (WITHDRAWAL_RANK[lifecycle] > WITHDRAWAL_RANK[strongest]) strongest = lifecycle;
            }
            if (strongest !== 'PUBLISHED') preview[portal] = strongest;
        }
        return preview;
    }

    /**
     * Counts for the person-scoped portals, all in parallel and each on an
     * indexed column. A portal whose feature is globally HIDDEN or
     * ROLLED_BACK reads as empty for regular users, so a kill-switch also
     * hides the inbox; superadmins still see it.
     */
    async getPortals(userId: string, isSuperAdmin = false): Promise<UserPortals> {
        const actor = { userId, isSuperAdmin };
        const withdrawn = (key: FeatureKeyId) =>
            this.featureResolver.isGloballyWithdrawn(key, actor);
        const [housingOff, sharedOff, peerOff, transfersOff, rentalsOff] = await Promise.all([
            withdrawn('HOUSING'),
            withdrawn('CASHBOOKS.SHARED_ENTRIES'),
            withdrawn('OBLIGATIONS.PEER_LINKS'),
            withdrawn('INVENTORY.STOCK_TRANSFERS'),
            withdrawn('INVENTORY.ITEM_RENTALS'),
        ]);
        const zero = Promise.resolve(0);

        const [
            tenancy,
            pendingDirectTenancyInvites,
            pendingContactTenancyInvites,
            pendingSharedEntries,
            pendingPeerLinks,
            pendingStockRequests,
            borrowedRentals,
        ] = await Promise.all([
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
            housingOff
                ? zero
                : this.prisma.housingTenancy.count({
                      where: {
                          tenantUserId: userId,
                          workspace: { isActive: true },
                          status: 'ACTIVE',
                          invitationStatus: 'PENDING',
                      },
                  }),
            // Unlinked tenants invited by email wait on a PENDING non-expired
            // ContactLinkRequest attached to an active tenancy.
            housingOff
                ? zero
                : this.prisma.housingTenancy.count({
                      where: {
                          workspace: { isActive: true },
                          status: 'ACTIVE',
                          OR: [
                              { invitationStatus: null },
                              { invitationStatus: { not: 'ACCEPTED' } },
                          ],
                          pendingContactLinkRequest: {
                              recipientUserId: userId,
                              status: 'PENDING',
                              expiresAt: { gt: new Date() },
                          },
                      },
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
                                      {
                                          rental: {
                                              status: { in: ['DRAFT', 'ACTIVE', 'OVERDUE'] },
                                          },
                                      },
                                  ],
                              },
                          ],
                      },
                  }),
        ]);

        const pendingTenancyInvites = housingOff
            ? 0
            : pendingDirectTenancyInvites + pendingContactTenancyInvites;

        return {
            hasTenancies: !housingOff && (tenancy !== null || pendingContactTenancyInvites > 0),
            pendingTenancyInvites,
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
     * Exact-email lookup for addressing somebody: a loan agreement, a stock
     * request, a rental contract. Returns the bare minimum needed to do that —
     * never a search surface, and no existence oracle beyond what sending the
     * proposal already is.
     *
     * Lives here rather than with any one of those features, because each can
     * be switched off on its own.
     */
    async lookupByEmail(email: string) {
        const user = await this.prisma.user.findUnique({
            where: { email: email.toLowerCase() },
            select: { id: true, firstName: true, lastName: true, email: true, isActive: true },
        });
        if (!user || !user.isActive) {
            throw new AppError('No active user found with that email', 404, 'USER_NOT_FOUND');
        }
        return {
            id: user.id,
            firstName: user.firstName,
            lastName: user.lastName,
            email: user.email,
        };
    }

    /**
     * `hasPassword` and `linkedProviders` are what the account-settings page
     * uses to decide "set up password" vs. "change password", and to show
     * which of Google/OC are connected — never the raw hash or the
     * join-table shape. `isReferralAgent` tells the app whether to ask for the
     * referral figures at all: for everyone else that answers 404.
     */
    private toProfileResponse<
        T extends {
            passwordHash: string | null;
            linkedIdentities: { provider: string }[];
            referralAgent: { isActive: boolean } | null;
        },
    >(user: T) {
        const { passwordHash, linkedIdentities, referralAgent, ...rest } = user;
        return {
            ...rest,
            hasPassword: Boolean(passwordHash),
            linkedProviders: linkedIdentities.map((identity) => identity.provider),
            isReferralAgent: referralAgent?.isActive ?? false,
        };
    }
}
