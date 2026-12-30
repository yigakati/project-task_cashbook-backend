import { injectable, inject } from 'tsyringe';
import {
    PrismaClient,
    Prisma,
    ContactType,
    ContactLinkRequestStatus,
    ContactLinkState,
    NotificationType,
    NotificationEntityType,
} from '@prisma/client';
import {
    AppError,
    NotFoundError,
    AuthorizationError,
    ConflictError,
    WorkspaceProfileIncompleteError,
} from '../../core/errors/AppError';
import { AuditAction, WorkspaceRole } from '../../core/types';
import {
    hasWorkspacePermission,
    WorkspacePermission,
} from '../../core/types/workspace-permissions';
import { checkProfileCompleteness } from '../workspace-profile/workspace-profile.dto';
import { ensureWorkspaceProfile } from '../workspace-profile/workspace-profile.helpers';
import { NotificationsService, NotificationJobData } from '../notifications/notifications.service';
import { rentalNotify, resolveRecipientNotificationWorkspaceId } from '../housing/housing-access';
import { housingLabel, propertySelect } from '../housing/housing-properties.service';
import { withFinancialTransaction } from '../../core/db/transaction';
import {
    assertNotGloballyWithdrawn,
    isGloballyWithdrawn,
} from '../../core/features/feature-access';
import {
    entryRecipient,
    findLinkedContactForRecipient,
} from '../shared-entries/shared-entries.lifecycle';
import { sendEmail } from '../../config/email';
import {
    contactInviteSignupEmailTemplate,
    housingTenancyAssignedEmailTemplate,
} from '../../utils/emailTemplates';
import { config } from '../../config';
import { logger } from '../../utils/logger';
import {
    AcceptContactLinkRequestDto,
    CreateContactLinkRequestDto,
    DeclineContactLinkRequestDto,
    ContactLinkRequestQueryDto,
} from './contact-links.dto';

/** A request nobody answers should not sit in an inbox forever. */
const REQUEST_TTL_DAYS = 30;
/** Expiry window for tenancy-contextualized contact invites created from Housing. */
export const HOUSING_TENANT_INVITE_EXPIRY_DAYS = 14;

/**
 * The profile fields a linked contact mirrors, and where each one lands on the
 * Contact row. Kept as data rather than inline assignments so the sync and the
 * "did a human edit this?" check can never drift apart.
 */
const CONTACT_FIELD_SOURCES = {
    name: (p: ProfileLike) => p.displayName?.trim() || null,
    email: (p: ProfileLike) => p.email?.trim() || null,
    phone: (p: ProfileLike) => p.phone?.trim() || null,
    company: (p: ProfileLike) => p.legalName?.trim() || p.displayName?.trim() || null,
} as const;

type ContactField = keyof typeof CONTACT_FIELD_SOURCES;

interface ProfileLike {
    displayName: string;
    legalName: string | null;
    email: string | null;
    phone: string | null;
    taxId: string | null;
    addressLine1: string | null;
    addressLine2: string | null;
    city: string | null;
    state: string | null;
    postalCode: string | null;
    country: string | null;
}

/**
 * CUSTOMER and VENDOR are mirror roles, not the same label twice: if they buy
 * from me they are my CUSTOMER, which makes me their VENDOR. Anything else has
 * no meaningful inverse and lands as a plain contact for them to classify.
 */
export function inverseContactType(type: ContactType): ContactType {
    if (type === ContactType.CUSTOMER) return ContactType.VENDOR;
    if (type === ContactType.VENDOR) return ContactType.CUSTOMER;
    return ContactType.PERSONAL;
}

/** Pairs are stored smaller-id-first so (A,B) and (B,A) cannot both exist. */
function canonicalPair(x: string, y: string): { workspaceAId: string; workspaceBId: string } {
    return x < y ? { workspaceAId: x, workspaceBId: y } : { workspaceAId: y, workspaceBId: x };
}

/**
 * Transaction-scoped advisory lock serializing contact-link request creation,
 * updates, acceptance, decline, and cancellation for a (workspace, email) pair.
 *
 * Always acquired BEFORE any `contact_link_requests` or `housing_tenancies` row
 * lock so concurrent tenancy invites, resends, cancels, and acceptances follow
 * one strict lock order and never deadlock or collide on the pending unique index.
 */
export async function lockContactLinkEmail(
    tx: Prisma.TransactionClient,
    workspaceId: string,
    email: string,
): Promise<void> {
    const key = `contact_link_req:${workspaceId}:${email.trim().toLowerCase()}`;
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${key}, 0))`;
}

@injectable()
export class ContactLinksService {
    constructor(@inject('PrismaClient') private prisma: PrismaClient) {}

    // ─── Lookup ────────────────────────────────────────

    /**
     * Is this person on the platform, and do we already know them?
     *
     * Returns only what the requester is entitled to act on: the person's name
     * (so they can confirm they have the right person before sending), whether
     * a connection already exists, and which of their own contacts this would
     * attach to. No workspace of the recipient is revealed — which org answers
     * is theirs to choose at acceptance.
     */
    async lookupRecipient(workspaceId: string, requesterUserId: string, email: string) {
        const normalized = email.trim().toLowerCase();

        const user = await this.prisma.user.findUnique({
            where: { email: normalized },
            select: { id: true, firstName: true, lastName: true, email: true, isActive: true },
        });

        if (user && user.id === requesterUserId) {
            /*
             * Their own address — the account behind every workspace they own.
             *
             * Connecting to yourself has no meaning: acceptance would have to
             * come from a workspace of the same person, and the canonical-pair
             * check would refuse the link anyway. Answering plainly here is
             * kinder than letting them send a request that can never be
             * accepted.
             */
            return { found: true as const, isSelf: true as const };
        }

        const now = new Date();

        if (!user || !user.isActive) {
            // Not an error: "nobody here" is a normal, actionable answer. It
            // sends the caller to the two things still open to them — invite
            // the address anyway, or type the details in by hand.
            const [pendingInvite, suggestedContact] = await Promise.all([
                this.prisma.contactLinkRequest.findFirst({
                    where: {
                        requesterWorkspaceId: workspaceId,
                        recipientEmail: normalized,
                        status: ContactLinkRequestStatus.PENDING,
                        expiresAt: { gt: now },
                    },
                    select: { id: true, createdAt: true },
                }),
                this.findContactByEmail(workspaceId, normalized),
            ]);

            return {
                found: false as const,
                pendingRequest: pendingInvite,
                suggestedContact,
            };
        }

        const [pending, activeLink, suggestedContact] = await Promise.all([
            this.prisma.contactLinkRequest.findFirst({
                where: {
                    requesterWorkspaceId: workspaceId,
                    // Keyed on the address, not the account: an invite sent
                    // before they signed up is still the same request.
                    recipientEmail: normalized,
                    status: ContactLinkRequestStatus.PENDING,
                    expiresAt: { gt: now },
                },
                select: { id: true, createdAt: true },
            }),
            this.findActiveLinkWithUser(workspaceId, user.id),
            this.findContactByEmail(workspaceId, normalized),
        ]);

        return {
            found: true as const,
            isSelf: false as const,
            user: {
                id: user.id,
                firstName: user.firstName,
                lastName: user.lastName,
                email: user.email,
            },
            pendingRequest: pending,
            alreadyConnected: Boolean(activeLink),
            connectedContactId: activeLink?.contactId ?? null,
            suggestedContact,
        };
    }

    // ─── Requesting ────────────────────────────────────

    async createRequest(
        workspaceId: string,
        requesterUserId: string,
        dto: CreateContactLinkRequestDto,
    ) {
        const normalized = dto.email.trim().toLowerCase();

        const { request, senderName, recipient, recipientNotificationWorkspaceId } =
            await withFinancialTransaction(
                this.prisma,
                async (tx) => {
                    // Share the same (workspace, email) advisory lock with Housing
                    // invites so simultaneous requests never hit a P2002 500 error.
                    await lockContactLinkEmail(tx, workspaceId, normalized);

                    // An invite does not require an account. Someone who has never heard
                    // of the app is exactly who this reaches: the request is filed against
                    // their address, emailed to them, and waits. Signing up later is what
                    // hands it to them to accept or decline, like any other.
                    const recipient = await tx.user.findUnique({
                        where: { email: normalized },
                        select: { id: true, firstName: true, isActive: true },
                    });

                    // A deactivated account is a dead end — the address cannot be invited
                    // to sign up either, because it is already taken.
                    if (recipient && !recipient.isActive) {
                        throw new NotFoundError('No active user found with that email');
                    }

                    // Their own address. Checked here and not only in the UI: a request to
                    // yourself could never be accepted (the workspace pair would be the
                    // same person's, and a link needs two distinct workspaces), so it
                    // would sit pending forever rather than fail honestly.
                    if (recipient && recipient.id === requesterUserId) {
                        throw new AppError(
                            'That is your own account. You cannot invite yourself as a contact.',
                            400,
                            'SELF_REQUEST',
                        );
                    }

                    if (recipient) {
                        const existingLink = await findLinkedContactForRecipient(
                            tx,
                            workspaceId,
                            recipient.id,
                        );
                        if (existingLink) {
                            throw new ConflictError('You are already connected to this person');
                        }
                    }

                    // Resolve what this connection should attach to, so an org that was
                    // already recorded by hand keeps its entries and invoices rather than
                    // gaining a second row beside them (never matching STAFF rows).
                    const targetContact = dto.contactId
                        ? await this.assertLinkableContact(workspaceId, dto.contactId, tx)
                        : await this.findContactByEmail(workspaceId, normalized, tx);

                    const now = Date.now();
                    const expiresAt = new Date(now + REQUEST_TTL_DAYS * 24 * 60 * 60 * 1000);

                    const existingPending = await tx.contactLinkRequest.findFirst({
                        where: {
                            requesterWorkspaceId: workspaceId,
                            recipientEmail: normalized,
                            status: ContactLinkRequestStatus.PENDING,
                        },
                    });

                    let request;
                    if (existingPending) {
                        if (existingPending.expiresAt.getTime() >= now) {
                            throw new ConflictError(
                                'You already have a pending request to this address',
                            );
                        }
                        // Renew an expired PENDING request in place so an expired invite
                        // never locks out the address permanently and any attached housing
                        // tenancies stay connected to the renewed request.
                        await tx.$queryRaw`SELECT id FROM contact_link_requests WHERE id = ${existingPending.id}::uuid FOR UPDATE`;
                        request = await tx.contactLinkRequest.update({
                            where: { id: existingPending.id },
                            data: {
                                requesterUserId,
                                requestedType: dto.requestedType as ContactType,
                                requesterContactId: targetContact?.id ?? null,
                                recipientUserId: recipient?.id ?? null,
                                message: dto.message ?? null,
                                source: null,
                                expiresAt,
                            },
                        });
                    } else {
                        request = await tx.contactLinkRequest.create({
                            data: {
                                requesterUserId,
                                requesterWorkspaceId: workspaceId,
                                requestedType: dto.requestedType as ContactType,
                                requesterContactId: targetContact?.id ?? null,
                                recipientEmail: normalized,
                                recipientUserId: recipient?.id ?? null,
                                message: dto.message,
                                expiresAt,
                            },
                        });
                    }

                    const workspace = await tx.workspace.findUniqueOrThrow({
                        where: { id: workspaceId },
                        select: { name: true, profile: { select: { displayName: true } } },
                    });
                    const senderName = workspace.profile?.displayName || workspace.name;

                    await tx.auditLog.create({
                        data: {
                            userId: requesterUserId,
                            workspaceId,
                            action: AuditAction.CONTACT_LINK_REQUESTED,
                            resource: 'contact_link_request',
                            resourceId: request.id,
                            details: {
                                recipientEmail: normalized,
                                recipientUserId: recipient?.id ?? null,
                                requestedType: dto.requestedType,
                            } as any,
                        },
                    });

                    const recipientNotificationWorkspaceId = recipient
                        ? await resolveRecipientNotificationWorkspaceId(tx, recipient.id)
                        : null;

                    return { request, senderName, recipient, recipientNotificationWorkspaceId };
                },
                { label: 'contact-link-create' },
            );

        if (!recipient) {
            // Nothing to notify in-app — they have no account to notify into.
            // The email is the whole delivery mechanism for this case.
            sendEmail({
                to: normalized,
                subject: `${senderName} wants to add you as a contact on ${config.APP_NAME}`,
                html: contactInviteSignupEmailTemplate({
                    senderName,
                    message: dto.message?.trim() || null,
                    signupUrl: `${config.APP_URL.replace(/\/+$/, '')}/signup?email=${encodeURIComponent(normalized)}`,
                    expiresAt: request.expiresAt,
                    expiryDays: REQUEST_TTL_DAYS,
                }),
            }).catch((err) =>
                logger.error('Failed to send contact invite email', { to: normalized, err }),
            );

            return request;
        }

        if (recipientNotificationWorkspaceId) {
            this.notify({
                userId: recipient.id,
                workspaceId: recipientNotificationWorkspaceId,
                type: NotificationType.CONTACT_LINK_RECEIVED,
                title: `${senderName} wants to connect`,
                body: dto.message?.trim()
                    ? dto.message.trim()
                    : `${senderName} would like to add you as a contact and share their business details.`,
                entityType: NotificationEntityType.CONTACT_LINK_REQUEST,
                entityId: request.id,
                groupKey: `contact-link-invite:${request.id}`,
            });
        }

        return request;
    }

    async cancelRequest(workspaceId: string, requestId: string, userId: string) {
        const meta = await this.prisma.contactLinkRequest.findUnique({
            where: { id: requestId },
            select: { id: true, requesterWorkspaceId: true, recipientEmail: true },
        });
        if (!meta || meta.requesterWorkspaceId !== workspaceId) {
            throw new NotFoundError('Contact request');
        }

        await withFinancialTransaction(
            this.prisma,
            async (tx) => {
                await lockContactLinkEmail(tx, workspaceId, meta.recipientEmail);
                await tx.$queryRaw`SELECT id FROM contact_link_requests WHERE id = ${requestId}::uuid FOR UPDATE`;

                const request = await tx.contactLinkRequest.findUnique({
                    where: { id: requestId },
                });
                if (!request || request.requesterWorkspaceId !== workspaceId) {
                    throw new NotFoundError('Contact request');
                }
                if (request.status !== ContactLinkRequestStatus.PENDING) {
                    throw new AppError(
                        `This request is already ${request.status.toLowerCase()}`,
                        400,
                        'INVALID_STATUS',
                    );
                }

                await tx.$queryRaw`SELECT id FROM housing_tenancies WHERE pending_contact_link_request_id = ${requestId}::uuid ORDER BY id ASC FOR UPDATE`;

                const updated = await tx.contactLinkRequest.updateMany({
                    where: { id: requestId, status: ContactLinkRequestStatus.PENDING },
                    data: { status: ContactLinkRequestStatus.CANCELLED, respondedAt: new Date() },
                });
                if (updated.count === 0) {
                    throw new AppError('This request was already answered', 409, 'INVALID_STATUS');
                }

                await tx.housingTenancy.updateMany({
                    where: { pendingContactLinkRequestId: requestId },
                    data: { pendingContactLinkRequestId: null },
                });

                await tx.auditLog.create({
                    data: {
                        userId,
                        workspaceId,
                        action: AuditAction.CONTACT_LINK_CANCELLED,
                        resource: 'contact_link_request',
                        resourceId: requestId,
                    },
                });
            },
            { label: 'contact-link-cancel' },
        );

        return { id: requestId, status: ContactLinkRequestStatus.CANCELLED };
    }

    // ─── Responding ────────────────────────────────────

    /**
     * The inbox is deliberately keyed on the PERSON, not a workspace.
     *
     * That is what makes "whichever workspace accepts first owns it" fall out
     * for free: the request was never sitting in several workspaces waiting to
     * be cleaned up — it sits with the person, and accepting is what stamps a
     * workspace onto it.
     */
    async getIncoming(userId: string, query: ContactLinkRequestQueryDto) {
        const [rows, housingWithdrawn] = await Promise.all([
            this.prisma.contactLinkRequest.findMany({
                where: {
                    recipientUserId: userId,
                    requesterWorkspace: { isActive: true },
                    status: query.status
                        ? (query.status as ContactLinkRequestStatus)
                        : ContactLinkRequestStatus.PENDING,
                    ...(query.status ? {} : { expiresAt: { gt: new Date() } }),
                },
                orderBy: { createdAt: 'desc' },
                include: {
                    requesterWorkspace: {
                        select: {
                            id: true,
                            name: true,
                            type: true,
                            profile: {
                                select: {
                                    displayName: true,
                                    legalName: true,
                                    email: true,
                                    phone: true,
                                    website: true,
                                    city: true,
                                    country: true,
                                },
                            },
                        },
                    },
                    requesterUser: { select: { firstName: true, lastName: true, email: true } },
                    housingTenancies: {
                        where: {
                            status: 'ACTIVE',
                            workspace: { isActive: true },
                            OR: [
                                { invitationStatus: null },
                                { invitationStatus: { not: 'ACCEPTED' } },
                            ],
                        },
                        orderBy: { id: 'asc' },
                        select: {
                            id: true,
                            tenantName: true,
                            monthlyRent: true,
                            firstPeriodAmount: true,
                            finalPeriodAmount: true,
                            currency: true,
                            startDate: true,
                            endDate: true,
                            dueDay: true,
                            version: true,
                            periods: {
                                where: { cancelledAt: null },
                                orderBy: { startDate: 'asc' },
                                select: {
                                    id: true,
                                    startDate: true,
                                    endDate: true,
                                    dueDate: true,
                                    amount: true,
                                    adjustmentReason: true,
                                    version: true,
                                },
                            },
                            unit: {
                                select: {
                                    name: true,
                                    property: { select: { name: true, address: true } },
                                },
                            },
                        },
                    },
                },
            }),
            isGloballyWithdrawn('HOUSING', userId, this.prisma),
        ]);
        return rows.map((row) => {
            if (housingWithdrawn) return { ...row, housingTenancies: [] };
            return {
                ...row,
                housingTenancies: row.housingTenancies.map(({ periods, ...t }) => {
                    const firstScheduled = periods[0];
                    const effectiveFirstAmount = firstScheduled
                        ? !firstScheduled.amount.equals(t.monthlyRent)
                            ? firstScheduled.amount
                            : null
                        : t.firstPeriodAmount && !t.firstPeriodAmount.equals(t.monthlyRent)
                          ? t.firstPeriodAmount
                          : null;
                    const finalScheduled = t.endDate
                        ? periods.find((p) => p.endDate.getTime() === t.endDate!.getTime())
                        : undefined;
                    const effectiveFinalAmount = finalScheduled
                        ? !finalScheduled.amount.equals(t.monthlyRent)
                            ? finalScheduled.amount
                            : null
                        : t.finalPeriodAmount && !t.finalPeriodAmount.equals(t.monthlyRent)
                          ? t.finalPeriodAmount
                          : null;
                    const customPeriods = periods
                        .filter(
                            (p) =>
                                !p.amount.equals(t.monthlyRent) ||
                                Boolean(p.adjustmentReason) ||
                                p.version > 1,
                        )
                        .map((p) => ({
                            id: p.id,
                            startDate: p.startDate,
                            endDate: p.endDate,
                            dueDate: p.dueDate,
                            amount: p.amount.toString(),
                            adjustmentReason: p.adjustmentReason,
                        }));
                    return {
                        ...t,
                        firstPeriodAmount: effectiveFirstAmount,
                        finalPeriodAmount: effectiveFinalAmount,
                        customPeriods,
                    };
                }),
            };
        });
    }

    async getOutgoing(workspaceId: string, query: ContactLinkRequestQueryDto) {
        return this.prisma.contactLinkRequest.findMany({
            where: {
                requesterWorkspaceId: workspaceId,
                ...(query.status ? { status: query.status as ContactLinkRequestStatus } : {}),
            },
            orderBy: { createdAt: 'desc' },
            include: {
                recipientUser: {
                    select: { id: true, firstName: true, lastName: true, email: true },
                },
            },
        });
    }

    async acceptRequest(requestId: string, userId: string, dto: AcceptContactLinkRequestDto) {
        const meta = await this.prisma.contactLinkRequest.findUnique({
            where: { id: requestId },
            select: { id: true, requesterWorkspaceId: true, recipientEmail: true },
        });
        if (!meta) throw new NotFoundError('Contact request');

        const result = await withFinancialTransaction(
            this.prisma,
            async (tx) => {
                // Fresh per-attempt queue so transaction retries never duplicate notifications.
                const queued: NotificationJobData[] = [];

                // Canonical lock order: advisory lock -> contact_link_requests -> housing_tenancies (by id ASC).
                await lockContactLinkEmail(tx, meta.requesterWorkspaceId, meta.recipientEmail);
                await tx.$queryRaw`SELECT id FROM contact_link_requests WHERE id = ${requestId}::uuid FOR UPDATE`;

                const request = await tx.contactLinkRequest.findUnique({
                    where: { id: requestId },
                });
                if (!request) throw new NotFoundError('Contact request');
                if (request.recipientUserId !== userId) {
                    throw new AuthorizationError('Only the recipient can respond to this request');
                }
                if (request.status !== ContactLinkRequestStatus.PENDING) {
                    throw new AppError(
                        `This request is already ${request.status.toLowerCase()}`,
                        400,
                        'INVALID_STATUS',
                    );
                }
                if (request.expiresAt.getTime() < Date.now()) {
                    throw new AppError('This request has expired', 400, 'REQUEST_EXPIRED');
                }

                // Refuse connecting to a deactivated/deleted requester workspace.
                const requesterWorkspace = await tx.workspace.findUnique({
                    where: { id: request.requesterWorkspaceId },
                    select: { id: true, isActive: true },
                });
                if (!requesterWorkspace || !requesterWorkspace.isActive) {
                    throw new AppError(
                        'This workspace is no longer active',
                        400,
                        'WORKSPACE_INACTIVE',
                    );
                }

                // Lock any housing tenancies referencing this request in deterministic id order
                // before resolving defaults, touching contacts, or claiming the request.
                await tx.$queryRaw`SELECT id FROM housing_tenancies WHERE pending_contact_link_request_id = ${request.id}::uuid ORDER BY id ASC FOR UPDATE`;

                const pendingTenancies = await tx.housingTenancy.findMany({
                    where: {
                        workspaceId: request.requesterWorkspaceId,
                        workspace: { isActive: true },
                        pendingContactLinkRequestId: request.id,
                        status: 'ACTIVE',
                        OR: [{ invitationStatus: null }, { invitationStatus: { not: 'ACCEPTED' } }],
                    },
                    orderBy: { id: 'asc' },
                    include: {
                        workspace: { select: { ownerId: true } },
                        unit: { include: { property: { select: propertySelect } } },
                    },
                });

                const isHousingRequest =
                    request.source === 'HOUSING' || pendingTenancies.length > 0;

                // Validate explicit one-step tenancy acceptances BEFORE claiming
                // the contact request so any version mismatch or rollback leaves
                // the request open for the tenant to refresh and review.
                const requestedAccepts = new Map<string, number>();
                for (const item of dto.acceptTenancies ?? []) {
                    const existingVersion = requestedAccepts.get(item.id);
                    if (existingVersion !== undefined && existingVersion !== item.expectedVersion) {
                        throw new AppError(
                            'Conflicting versions provided for the same tenancy',
                            400,
                            'VALIDATION_ERROR',
                        );
                    }
                    requestedAccepts.set(item.id, item.expectedVersion);
                }
                if (requestedAccepts.size > 0) {
                    await assertNotGloballyWithdrawn('HOUSING', userId, tx);
                    const pendingById = new Map(pendingTenancies.map((t) => [t.id, t]));
                    for (const [tenancyId, expectedVersion] of requestedAccepts.entries()) {
                        const target = pendingById.get(tenancyId);
                        if (!target || target.version !== expectedVersion) {
                            throw new AppError(
                                'The tenancy terms changed. Refresh and review the latest details before accepting.',
                                409,
                                'TENANCY_CHANGED',
                            );
                        }
                    }
                }

                // Resolve target workspace: housing-sourced requests default to
                // the recipient's active Personal workspace when workspaceId is
                // omitted; ordinary contact requests still require an explicit choice.
                let targetWorkspaceId = dto.workspaceId;
                if (!targetWorkspaceId) {
                    if (!isHousingRequest) {
                        throw new AppError(
                            'Choose which workspace to share',
                            400,
                            'VALIDATION_ERROR',
                        );
                    }
                    const personalWorkspace = await tx.workspace.findFirst({
                        where: { ownerId: userId, type: 'PERSONAL', isActive: true },
                        select: { id: true },
                    });
                    if (!personalWorkspace) {
                        throw new AppError(
                            'Choose which workspace to share',
                            400,
                            'PERSONAL_WORKSPACE_REQUIRED',
                        );
                    }
                    targetWorkspaceId = personalWorkspace.id;
                }

                if (request.requesterWorkspaceId === targetWorkspaceId) {
                    throw new AppError(
                        "Choose a different workspace from the requester's",
                        400,
                        'SAME_WORKSPACE',
                    );
                }

                await this.assertCanShareWorkspace(tx, targetWorkspaceId, userId);

                // If this business workspace is already connected to the requester
                // through a different signatory, accepting a tenancy with it would
                // route tenancy access and rent receipts to that other person.
                // Ask the tenant to accept with their personal workspace instead
                // (before claiming, so the request stays open to retry immediately).
                const pair = canonicalPair(request.requesterWorkspaceId, targetWorkspaceId);
                const existingLink = await tx.contactLink.findUnique({
                    where: { workspaceAId_workspaceBId: pair },
                    include: { request: true },
                });
                if (
                    pendingTenancies.length > 0 &&
                    existingLink?.state === ContactLinkState.ACTIVE &&
                    existingLink.request
                ) {
                    const existingSignatory =
                        existingLink.request.requesterWorkspaceId === request.requesterWorkspaceId
                            ? existingLink.request.recipientUserId
                            : existingLink.request.requesterUserId;
                    if (existingSignatory && existingSignatory !== userId) {
                        throw new AppError(
                            'This business workspace is already connected through another team member. Accept with your Personal workspace instead so your tenancy and rent receipts go directly to you.',
                            409,
                            'WORKSPACE_LINKED_TO_OTHER_USER',
                        );
                    }
                }

                // Materialise the profile from what is already known — the
                // workspace name, and the owner's account email — before judging
                // it. Most workspaces are therefore shareable without anyone
                // filling in a form; the gate below is left in place for the case
                // where even that is not enough (an owner with no usable email, or
                // details someone deliberately cleared).
                const profile = await ensureWorkspaceProfile(tx, targetWorkspaceId);

                const completeness = checkProfileCompleteness(profile);
                if (!completeness.isComplete) {
                    throw new WorkspaceProfileIncompleteError(
                        targetWorkspaceId,
                        completeness.missing,
                    );
                }

                // Same treatment for the requester, so the mirror contact created
                // on the accepter's side is not left blank just because the
                // requester's workspace predates profiles.
                const requesterProfile = await ensureWorkspaceProfile(
                    tx,
                    request.requesterWorkspaceId,
                );

                const explicitType = dto.type as ContactType | undefined;
                const recipientType =
                    explicitType ??
                    (isHousingRequest
                        ? ContactType.PERSONAL
                        : inverseContactType(request.requestedType));

                // Claim the request BEFORE building anything on it.
                const claimed = await tx.contactLinkRequest.updateMany({
                    where: { id: request.id, status: ContactLinkRequestStatus.PENDING },
                    data: {
                        status: ContactLinkRequestStatus.ACCEPTED,
                        recipientWorkspaceId: targetWorkspaceId,
                        recipientType,
                        respondedAt: new Date(),
                    },
                });
                if (claimed.count === 0) {
                    throw new AppError('This request was already answered', 409, 'INVALID_STATUS');
                }

                const link = await tx.contactLink.upsert({
                    where: { workspaceAId_workspaceBId: pair },
                    create: { ...pair, requestId: request.id, state: ContactLinkState.ACTIVE },
                    update: {
                        // When reconnecting a previously revoked link, adopt the
                        // new accepted request so its signatory becomes authoritative.
                        ...(existingLink?.state !== ContactLinkState.ACTIVE
                            ? { requestId: request.id }
                            : {}),
                        state: ContactLinkState.ACTIVE,
                        revokedAt: null,
                        revokedByWorkspaceId: null,
                    },
                });

                // Requester's side: their record of the accepter. For housing-sourced
                // invites the landlord did not choose requestedType manually, so keep
                // any existing contact's saved type (e.g. VENDOR) intact.
                const requesterContact = await this.upsertLinkedContact(tx, {
                    workspaceId: request.requesterWorkspaceId,
                    linkedWorkspaceId: targetWorkspaceId,
                    linkId: link.id,
                    type: request.requestedType,
                    preserveExistingType: request.source === 'HOUSING',
                    preferredContactId: request.requesterContactId,
                    profile,
                });

                // Accepter's side: the mirror, defaulting to PERSONAL for housing
                // or the inverse role for ordinary requests — while preserving an
                // existing contact's saved type (e.g. CUSTOMER for invoicing) when
                // the recipient did not explicitly override it.
                const recipientContact = await this.upsertLinkedContact(tx, {
                    workspaceId: targetWorkspaceId,
                    linkedWorkspaceId: request.requesterWorkspaceId,
                    linkId: link.id,
                    type: recipientType,
                    preserveExistingType: explicitType === undefined,
                    preferredContactId: null,
                    profile: requesterProfile,
                });

                await tx.auditLog.createMany({
                    data: [
                        {
                            userId,
                            workspaceId: targetWorkspaceId,
                            action: AuditAction.CONTACT_LINK_ACCEPTED,
                            resource: 'contact_link',
                            resourceId: link.id,
                            details: {
                                requestId: request.id,
                                contactId: recipientContact.id,
                            } as any,
                        },
                        {
                            userId,
                            workspaceId: request.requesterWorkspaceId,
                            action: AuditAction.CONTACT_LINK_ACCEPTED,
                            resource: 'contact_link',
                            resourceId: link.id,
                            details: {
                                requestId: request.id,
                                contactId: requesterContact.id,
                            } as any,
                        },
                    ],
                });

                const housingWithdrawn =
                    pendingTenancies.length > 0
                        ? await isGloballyWithdrawn('HOUSING', userId, tx)
                        : false;

                const heldUnits =
                    housingWithdrawn && pendingTenancies.length > 0
                        ? pendingTenancies.map((t) => housingLabel(t.unit)).join(', ')
                        : null;

                queued.push({
                    userId: request.requesterUserId,
                    workspaceId: request.requesterWorkspaceId,
                    type: NotificationType.CONTACT_LINK_DECIDED,
                    title: `${profile!.displayName} accepted your request`,
                    body: heldUnits
                        ? `Their contact details are now on ${requesterContact.name}. Housing is temporarily unavailable, so the tenancy invitation for ${heldUnits} was held — use Resend invite on the tenancy once Housing returns.`
                        : `Their contact details are now on ${requesterContact.name}.`,
                    entityType: NotificationEntityType.CONTACT_LINK_REQUEST,
                    entityId: request.id,
                });

                const linkedTenancies: Array<{
                    id: string;
                    propertyName: string;
                    unitName: string;
                }> = [];
                const acceptedTenancies: Array<{
                    id: string;
                    propertyName: string;
                    unitName: string;
                }> = [];
                if (pendingTenancies.length > 0) {
                    const resolvedRecipient = await entryRecipient(
                        tx,
                        requesterContact.id,
                        request.requesterWorkspaceId,
                    );
                    if (resolvedRecipient !== userId) {
                        throw new AppError(
                            'This business workspace is already connected through another team member. Accept with your Personal workspace instead so your tenancy and rent receipts go directly to you.',
                            409,
                            'WORKSPACE_LINKED_TO_OTHER_USER',
                        );
                    }
                }

                for (const tenancy of pendingTenancies) {
                    const acceptNow = !housingWithdrawn && requestedAccepts.has(tenancy.id);
                    const updatedTenancy = await tx.housingTenancy.update({
                        where: { id: tenancy.id },
                        data: {
                            contactId: requesterContact.id,
                            tenantUserId: userId,
                            invitationStatus: acceptNow ? 'ACCEPTED' : 'PENDING',
                            pendingContactLinkRequestId: null,
                            version: { increment: 1 },
                        },
                    });
                    await tx.auditLog.create({
                        data: {
                            userId,
                            workspaceId: request.requesterWorkspaceId,
                            action: 'HOUSING_TENANT_INVITED',
                            resource: 'housing',
                            resourceId: tenancy.id,
                            details: {
                                contactId: requesterContact.id,
                                viaContactLinkRequestId: request.id,
                                ...(housingWithdrawn ? { invitationHeld: true } : {}),
                            } as any,
                        },
                    });
                    if (acceptNow) {
                        await tx.auditLog.create({
                            data: {
                                userId,
                                workspaceId: request.requesterWorkspaceId,
                                action: 'HOUSING_INVITATION_DECIDED',
                                resource: 'housing',
                                resourceId: tenancy.id,
                                details: {
                                    accept: true,
                                    viaContactLinkRequestId: request.id,
                                } as any,
                            },
                        });
                        await rentalNotify(
                            tx,
                            tenancy.workspace.ownerId,
                            {
                                type: 'HOUSING_UPDATED',
                                entityType: 'HOUSING_TENANCY',
                                entityId: tenancy.id,
                                title: 'Tenant accepted invitation',
                                body: `${tenancy.tenantName} responded to the tenancy for ${housingLabel(tenancy.unit)}.`,
                                groupKey: `tenancy:${tenancy.id}:decision:${updatedTenancy.version}`,
                            },
                            request.requesterWorkspaceId,
                        );
                        acceptedTenancies.push({
                            id: tenancy.id,
                            propertyName: tenancy.unit.property.name,
                            unitName: tenancy.unit.name,
                        });
                    } else if (!housingWithdrawn) {
                        // Hold tenancy email, in-app notification, and UI CTA while
                        // Housing is rolled back / hidden platform-wide so we never
                        // send users into a blocked page. The landlord notification
                        // above instructs them to resend once Housing returns.
                        await rentalNotify(tx, userId, {
                            type: 'HOUSING_INVITATION',
                            entityType: 'HOUSING_TENANCY',
                            entityId: tenancy.id,
                            title: 'Review your housing tenancy',
                            body: `You have been assigned ${housingLabel(tenancy.unit)}. Review the dates and rent in My tenancies.`,
                            groupKey: `tenancy:${tenancy.id}:invite:${updatedTenancy.version}`,
                        });
                        linkedTenancies.push({
                            id: tenancy.id,
                            propertyName: tenancy.unit.property.name,
                            unitName: tenancy.unit.name,
                        });
                    }
                }

                // Detach any non-active or already-accepted tenancies that still referenced this request.
                await tx.housingTenancy.updateMany({
                    where: { pendingContactLinkRequestId: request.id },
                    data: { pendingContactLinkRequestId: null },
                });

                return {
                    link,
                    requesterContact,
                    recipientContact,
                    linkedTenancies,
                    acceptedTenancies,
                    senderName: requesterProfile.displayName,
                    queued,
                };
            },
            { label: 'contact-link-accept' },
        );

        // Dispatched only once the transaction commits — a notification for a
        // rolled-back acceptance would be a lie the requester acts on.
        for (const job of result.queued) NotificationsService.dispatch(job);

        if (result.linkedTenancies.length > 0) {
            const recipient = await this.prisma.user.findUnique({
                where: { id: userId },
                select: { firstName: true, email: true, emailVerified: true },
            });
            if (recipient?.emailVerified) {
                const appUrl = config.APP_URL.replace(/\/+$/, '');
                for (const t of result.linkedTenancies) {
                    sendEmail({
                        to: recipient.email,
                        subject: `Review your tenancy for ${t.propertyName} · ${t.unitName} on ${config.APP_NAME}`,
                        html: housingTenancyAssignedEmailTemplate({
                            recipientName: recipient.firstName,
                            senderName: result.senderName,
                            propertyName: t.propertyName,
                            unitName: t.unitName,
                            reviewUrl: `${appUrl}/rental-notices/${t.id}`,
                        }),
                    }).catch((err) =>
                        logger.error('Failed to send bridged tenancy email', {
                            tenancyId: t.id,
                            err,
                        }),
                    );
                }
            }
        }

        return {
            link: result.link,
            requesterContact: result.requesterContact,
            recipientContact: result.recipientContact,
            linkedTenancies: result.linkedTenancies,
            acceptedTenancies: result.acceptedTenancies,
        };
    }

    async declineRequest(requestId: string, userId: string, dto: DeclineContactLinkRequestDto) {
        const meta = await this.prisma.contactLinkRequest.findUnique({
            where: { id: requestId },
            select: { id: true, requesterWorkspaceId: true, recipientEmail: true },
        });
        if (!meta) throw new NotFoundError('Contact request');

        const declined = await withFinancialTransaction(
            this.prisma,
            async (tx) => {
                await lockContactLinkEmail(tx, meta.requesterWorkspaceId, meta.recipientEmail);
                await tx.$queryRaw`SELECT id FROM contact_link_requests WHERE id = ${requestId}::uuid FOR UPDATE`;

                const request = await tx.contactLinkRequest.findUnique({
                    where: { id: requestId },
                });
                if (!request) throw new NotFoundError('Contact request');
                if (request.recipientUserId !== userId) {
                    throw new AuthorizationError('Only the recipient can respond to this request');
                }
                if (request.status !== ContactLinkRequestStatus.PENDING) {
                    throw new AppError(
                        `This request is already ${request.status.toLowerCase()}`,
                        400,
                        'INVALID_STATUS',
                    );
                }

                await tx.$queryRaw`SELECT id FROM housing_tenancies WHERE pending_contact_link_request_id = ${requestId}::uuid ORDER BY id ASC FOR UPDATE`;

                const claimed = await tx.contactLinkRequest.updateMany({
                    where: { id: requestId, status: ContactLinkRequestStatus.PENDING },
                    data: {
                        status: ContactLinkRequestStatus.DECLINED,
                        declinedReason: dto.reason,
                        respondedAt: new Date(),
                    },
                });
                if (claimed.count === 0) {
                    throw new AppError('This request was already answered', 409, 'INVALID_STATUS');
                }

                const affectedTenancies = await tx.housingTenancy.findMany({
                    where: {
                        workspaceId: request.requesterWorkspaceId,
                        pendingContactLinkRequestId: requestId,
                        status: 'ACTIVE',
                        OR: [{ invitationStatus: null }, { invitationStatus: { not: 'ACCEPTED' } }],
                    },
                    orderBy: { id: 'asc' },
                    include: {
                        unit: { include: { property: { select: propertySelect } } },
                    },
                });

                // Keep pendingContactLinkRequestId pointing at the declined request on
                // active unaccepted tenancies so the landlord sees the decline trace on
                // TenancyDetail; write an audit record and notify the landlord per unit.
                for (const tenancy of affectedTenancies) {
                    await tx.auditLog.create({
                        data: {
                            userId,
                            workspaceId: request.requesterWorkspaceId,
                            action: 'HOUSING_TENANT_INVITE_DECLINED',
                            resource: 'housing',
                            resourceId: tenancy.id,
                            details: {
                                contactLinkRequestId: requestId,
                                email: request.recipientEmail,
                                reason: dto.reason?.trim() || null,
                            } as any,
                        },
                    });
                    await rentalNotify(
                        tx,
                        request.requesterUserId,
                        {
                            type: 'HOUSING_UPDATED',
                            entityType: 'HOUSING_TENANCY',
                            entityId: tenancy.id,
                            title: 'Tenant declined contact invitation',
                            body: `${request.recipientEmail} declined the contact request for ${housingLabel(tenancy.unit)}.`,
                            groupKey: `tenancy:${tenancy.id}:invite-declined:${requestId}`,
                        },
                        request.requesterWorkspaceId,
                    );
                }

                // Clear the pointer only on non-active or already-accepted tenancies.
                await tx.housingTenancy.updateMany({
                    where: {
                        pendingContactLinkRequestId: requestId,
                        NOT: { id: { in: affectedTenancies.map((t) => t.id) } },
                    },
                    data: { pendingContactLinkRequestId: null },
                });

                await tx.auditLog.create({
                    data: {
                        userId,
                        workspaceId: request.requesterWorkspaceId,
                        action: AuditAction.CONTACT_LINK_DECLINED,
                        resource: 'contact_link_request',
                        resourceId: requestId,
                    },
                });

                return request;
            },
            { label: 'contact-link-decline' },
        );

        this.notify({
            userId: declined.requesterUserId,
            workspaceId: declined.requesterWorkspaceId,
            type: NotificationType.CONTACT_LINK_DECIDED,
            title: 'Contact request declined',
            body: dto.reason?.trim() || 'Your request to connect was declined.',
            entityType: NotificationEntityType.CONTACT_LINK_REQUEST,
            entityId: requestId,
        });

        return { id: requestId, status: ContactLinkRequestStatus.DECLINED };
    }

    // ─── Disconnecting ─────────────────────────────────

    /**
     * Stop sharing, both ways.
     *
     * The details each side already holds stay exactly where they are — they
     * are that workspace's own business records, and invoices and entries
     * point at them — but the rows become ordinary local contacts again and no
     * further updates flow in either direction. Symmetric on purpose: consent
     * withdrawn by one side is not consent the other still has.
     */
    async unlinkContact(workspaceId: string, contactId: string, userId: string) {
        return this.prisma.$transaction(async (tx) => {
            const contact = await tx.contact.findFirst({
                where: { id: contactId, workspaceId },
            });
            if (!contact) throw new NotFoundError('Contact');
            if (!contact.contactLinkId) {
                throw new AppError('This contact is not a connection', 400, 'NOT_LINKED');
            }

            const linkId = contact.contactLinkId;
            const connectedContacts = await tx.contact.findMany({
                where: { contactLinkId: linkId },
                select: { id: true },
            });

            await tx.contactLink.update({
                where: { id: linkId },
                data: {
                    state: ContactLinkState.REVOKED,
                    revokedByWorkspaceId: workspaceId,
                    revokedAt: new Date(),
                },
            });

            await tx.contact.updateMany({
                where: { contactLinkId: linkId },
                data: {
                    linkedWorkspaceId: null,
                    contactLinkId: null,
                    linkedSnapshot: Prisma.DbNull,
                    linkedSyncedAt: null,
                },
            });

            await tx.sharedEntry.updateMany({
                where: {
                    sourceContactId: { in: connectedContacts.map((c) => c.id) },
                    status: 'PENDING',
                },
                data: {
                    status: 'CANCELLED',
                    respondedAt: new Date(),
                    responseReason: 'The contact connection was disconnected.',
                },
            });

            await tx.auditLog.create({
                data: {
                    userId,
                    workspaceId,
                    action: AuditAction.CONTACT_LINK_REVOKED,
                    resource: 'contact_link',
                    resourceId: linkId,
                    details: { contactId } as any,
                },
            });

            return { contactId, linkId, state: ContactLinkState.REVOKED };
        });
    }

    // ─── Propagation ───────────────────────────────────

    /**
     * Push a workspace's edited profile out to everyone who holds it as a
     * contact. Static so the profile service can reach it without the two
     * modules importing each other — the same shape entries.service uses for
     * PeerLinksService.
     */
    static async onProfileUpdated(tx: Prisma.TransactionClient, workspaceId: string) {
        const profile = await tx.workspaceProfile.findUnique({ where: { workspaceId } });
        if (!profile) return;

        const linkedContacts = await tx.contact.findMany({
            where: {
                linkedWorkspaceId: workspaceId,
                contactLink: { state: ContactLinkState.ACTIVE },
            },
        });

        for (const contact of linkedContacts) {
            await applyProfileToContact(tx, contact, profile);
        }
    }

    // ─── Internals ─────────────────────────────────────

    private async upsertLinkedContact(
        tx: Prisma.TransactionClient,
        params: {
            workspaceId: string;
            linkedWorkspaceId: string;
            linkId: string;
            type: ContactType;
            preserveExistingType?: boolean;
            preferredContactId: string | null;
            profile: ProfileLike | null;
        },
    ) {
        const {
            workspaceId,
            linkedWorkspaceId,
            linkId,
            type,
            preserveExistingType = false,
            preferredContactId,
            profile,
        } = params;

        // Already connected to this workspace: that row wins, whatever else
        // was suggested. The unique index guarantees there is at most one.
        let contact = await tx.contact.findFirst({ where: { workspaceId, linkedWorkspaceId } });

        // Then the row the requester picked (or we matched by email) at request
        // time — only if still active, unattached, and never a STAFF row.
        if (!contact && preferredContactId) {
            contact = await tx.contact.findFirst({
                where: {
                    id: preferredContactId,
                    workspaceId,
                    isActive: true,
                    contactLinkId: null,
                    type: { not: ContactType.STAFF },
                },
            });
        }

        // Then any active non-STAFF manual contact already recorded under the same email.
        if (!contact && profile?.email) {
            contact = await tx.contact.findFirst({
                where: {
                    workspaceId,
                    isActive: true,
                    contactLinkId: null,
                    type: { not: ContactType.STAFF },
                    email: { equals: profile.email, mode: 'insensitive' },
                },
            });
        }

        if (!contact) {
            // `name` is non-nullable, so a brand-new row has to be seeded here
            // rather than left for the sync to fill. It is recorded in the
            // snapshot at the same time — otherwise the very next sync would
            // read its own handiwork as something a human typed and stop
            // refreshing the name forever.
            const seededName = profile?.displayName ?? 'Connected contact';
            contact = await tx.contact.create({
                data: {
                    workspaceId,
                    type,
                    name: seededName,
                    isActive: true,
                    linkedWorkspaceId,
                    contactLinkId: linkId,
                    linkedSnapshot: { name: seededName } as Prisma.InputJsonValue,
                },
            });
        } else {
            // Reactivate if this workspace's existing linked contact had been soft-deleted.
            // Keep its existing type unless the caller explicitly chose one so an
            // existing Customer/Vendor contact isn't silently downgraded to Personal.
            contact = await tx.contact.update({
                where: { id: contact.id },
                data: {
                    linkedWorkspaceId,
                    contactLinkId: linkId,
                    ...(preserveExistingType ? {} : { type }),
                    isActive: true,
                },
            });
        }

        if (profile) {
            contact = await applyProfileToContact(tx, contact, profile);
        }

        return contact;
    }

    private async assertCanShareWorkspace(
        tx: Prisma.TransactionClient,
        workspaceId: string,
        userId: string,
    ) {
        const workspace = await tx.workspace.findUnique({
            where: { id: workspaceId },
            select: { id: true, ownerId: true, isActive: true },
        });
        if (!workspace || !workspace.isActive) throw new NotFoundError('Workspace');

        // Owners bypass the membership table, matching the route guards.
        if (workspace.ownerId === userId) return;

        const membership = await tx.workspaceMember.findFirst({
            where: { workspaceId, userId },
            select: { role: true },
        });
        if (!membership) {
            throw new AuthorizationError('You are not a member of that workspace');
        }
        if (
            !hasWorkspacePermission(
                membership.role as WorkspaceRole,
                WorkspacePermission.MANAGE_REFERENCE_DATA,
            )
        ) {
            throw new AuthorizationError('You cannot share contact details for that workspace');
        }
    }

    private async assertLinkableContact(
        workspaceId: string,
        contactId: string,
        db: Prisma.TransactionClient | PrismaClient = this.prisma,
    ) {
        const contact = await db.contact.findFirst({
            where: { id: contactId, workspaceId, isActive: true },
        });
        if (!contact) throw new NotFoundError('Contact');
        if (contact.type === ContactType.STAFF) {
            throw new AppError(
                'Staff contacts cannot be linked as external contacts',
                400,
                'INVALID_CONTACT',
            );
        }
        if (contact.contactLinkId) {
            throw new ConflictError('That contact is already connected to another workspace');
        }
        return contact;
    }

    private findContactByEmail(
        workspaceId: string,
        email: string,
        db: Prisma.TransactionClient | PrismaClient = this.prisma,
    ) {
        return db.contact.findFirst({
            where: {
                workspaceId,
                isActive: true,
                contactLinkId: null,
                type: { not: ContactType.STAFF },
                email: { equals: email, mode: 'insensitive' },
            },
            select: { id: true, name: true, email: true, type: true },
        });
    }

    /**
     * An active linked contact in `workspaceId` whose authoritative `entryRecipient`
     * is `userId`. Keeps lookup, invitation, and tenancy acceptance on one rule so
     * a business connected through its owner is never mistaken for another member.
     */
    private async findActiveLinkWithUser(workspaceId: string, userId: string) {
        return findLinkedContactForRecipient(this.prisma, workspaceId, userId);
    }

    private notify(job: NotificationJobData) {
        NotificationsService.dispatch(job);
    }
}

/**
 * Write a counterparty's profile onto the contact that mirrors it, without
 * stepping on anything a person changed by hand.
 *
 * A field is ours to refresh only if we wrote its current value — recorded in
 * `linkedSnapshot` — or if it is empty. Anything else was typed locally and is
 * left exactly as it is, which is what makes linking into an existing
 * hand-built contact safe: on the first sync the snapshot is empty, so only
 * blanks get filled and the name someone chose survives.
 */
async function applyProfileToContact(
    tx: Prisma.TransactionClient,
    contact: {
        id: string;
        name: string;
        email: string | null;
        phone: string | null;
        company: string | null;
        linkedSnapshot: Prisma.JsonValue | null;
    },
    profile: ProfileLike,
) {
    const snapshot = (contact.linkedSnapshot ?? {}) as Record<string, string | null>;
    const data: Record<string, string | null> = {};
    const nextSnapshot: Record<string, string | null> = {};

    for (const field of Object.keys(CONTACT_FIELD_SOURCES) as ContactField[]) {
        const incoming = CONTACT_FIELD_SOURCES[field](profile);
        const current = (contact as Record<string, any>)[field] as string | null;
        const isEmpty = current === null || current === undefined || current === '';
        const weWroteIt = field in snapshot && current === snapshot[field];

        if (isEmpty || weWroteIt) {
            // `name` is non-nullable; never blank it out on a profile that has
            // since dropped the field.
            if (field === 'name' && !incoming) {
                nextSnapshot[field] = snapshot[field] ?? null;
                continue;
            }
            data[field] = incoming;
            nextSnapshot[field] = incoming;
        }
        // Otherwise: a human owns this field now. It is not written, and it is
        // not recorded in the snapshot, so it stays theirs permanently.
    }

    const updated = await tx.contact.update({
        where: { id: contact.id },
        data: {
            ...data,
            linkedSnapshot: nextSnapshot as Prisma.InputJsonValue,
            linkedSyncedAt: new Date(),
        },
    });

    // Billing details ride along on the CustomerProfile that invoices already
    // read, so nothing downstream needs to know a connection exists.
    const billingAddress = buildBillingAddress(profile);
    const hasBilling = profile.taxId || billingAddress;
    if (hasBilling) {
        const existing = await tx.customerProfile.findUnique({ where: { contactId: contact.id } });
        if (!existing) {
            await tx.customerProfile.create({
                data: {
                    contactId: contact.id,
                    taxId: profile.taxId,
                    billingAddress: (billingAddress ?? Prisma.DbNull) as Prisma.InputJsonValue,
                },
            });
        } else {
            await tx.customerProfile.update({
                where: { contactId: contact.id },
                data: {
                    taxId: existing.taxId ?? profile.taxId,
                    billingAddress: (existing.billingAddress ??
                        billingAddress ??
                        Prisma.DbNull) as Prisma.InputJsonValue,
                },
            });
        }
    }

    return updated;
}

function buildBillingAddress(profile: ProfileLike) {
    const parts = {
        line1: profile.addressLine1,
        line2: profile.addressLine2,
        city: profile.city,
        state: profile.state,
        postalCode: profile.postalCode,
        country: profile.country,
    };
    return Object.values(parts).some(Boolean) ? parts : null;
}

/**
 * Hand a brand-new account the contact invites already waiting for its address.
 *
 * Someone can be invited before they have ever heard of the app: the request is
 * filed against their email and sits there. This is the moment it becomes
 * theirs — the row gains a `recipientUserId`, which is what puts it in their
 * inbox to accept or decline exactly like a request from an existing user.
 *
 * Expired invites are deliberately left alone: `getIncoming` filters them out,
 * and rewriting them here would only obscure that they were never answered.
 *
 * Runs inside the signup transaction. A failure here would roll back the
 * account itself, which is why it does nothing that can fail on bad data —
 * only a scoped update of rows already keyed on this exact address.
 */
export async function claimPendingContactInvites(
    tx: Prisma.TransactionClient,
    userId: string,
    email: string,
): Promise<number> {
    const { count } = await tx.contactLinkRequest.updateMany({
        where: {
            recipientEmail: email.trim().toLowerCase(),
            recipientUserId: null,
            status: ContactLinkRequestStatus.PENDING,
        },
        data: { recipientUserId: userId },
    });
    return count;
}
