import { Prisma } from '@prisma/client';
import { checkWorkspaceFeature } from '../../core/features/feature-access';

/** A connection's signatory is authoritative; never guess an organisation's
 * recipient from a billing email or fan a private payment out to its members. */
export async function entryRecipient(tx: Prisma.TransactionClient, contactId: string, workspaceId: string) {
    const contact = await tx.contact.findFirst({
        where: { id: contactId, workspaceId, isActive: true, type: { not: 'STAFF' } },
        include: { contactLink: { include: { request: true } } },
    });
    if (!contact) return null;
    let userId = contact.userId;
    if (contact.contactLinkId || contact.linkedWorkspaceId) {
        const link = contact.contactLink;
        const request = link?.request;
        if (link?.state !== 'ACTIVE' || !request || request.status !== 'ACCEPTED') return null;
        userId = request.requesterWorkspaceId === workspaceId
            ? request.recipientUserId : request.requesterUserId;
        if (!userId || !contact.linkedWorkspaceId) return null;
        const representedWorkspace = await tx.workspace.findFirst({
            where: {
                id: contact.linkedWorkspaceId, isActive: true,
                OR: [{ ownerId: userId }, { type: 'BUSINESS', members: { some: { userId } } }],
            },
            select: { id: true },
        });
        if (!representedWorkspace) return null;
    }
    // Email-only matching requires a verified address. A name or phone is
    // insufficient, and an unverified signup must not receive financial data.
    const matches = await tx.user.findMany({
        where: {
            isActive: true, deletedAt: null,
            ...(userId ? { id: userId } : {
                email: { equals: contact.email?.trim() || '', mode: 'insensitive' as const },
                emailVerified: true,
            }),
        },
        select: { id: true },
        take: 2,
    });
    // Legacy case-variant email duplicates must not pick a recipient at random.
    const user = matches.length === 1 ? matches[0] : null;
    if (user && !contact.contactLinkId) {
        const disconnected = await tx.contactLink.findFirst({
            where: { state: 'REVOKED', request: { OR: [
                { requesterWorkspaceId: workspaceId, recipientUserId: user.id },
                { recipientWorkspaceId: workspaceId, requesterUserId: user.id },
            ] } },
            select: { id: true },
        });
        if (disconnected) return null;
    }
    return user?.id ?? null;
}

/**
 * Find an active, non-STAFF linked contact in `workspaceId` whose authoritative
 * `entryRecipient` is `userId`.
 *
 * Keeps contact lookup, housing tenancy invitation, and tenancy acceptance on
 * the exact same signatory rule: a business connected through its owner does
 * not match a different staff member of that business.
 */
export async function findLinkedContactForRecipient(
    tx: Prisma.TransactionClient,
    workspaceId: string,
    userId: string,
): Promise<{ contactId: string; linkId: string } | null> {
    const candidates = await tx.contact.findMany({
        where: {
            workspaceId,
            isActive: true,
            type: { not: 'STAFF' },
            contactLinkId: { not: null },
            contactLink: {
                state: 'ACTIVE',
                request: {
                    status: 'ACCEPTED',
                    OR: [
                        { requesterWorkspaceId: workspaceId, recipientUserId: userId },
                        { recipientWorkspaceId: workspaceId, requesterUserId: userId },
                    ],
                },
            },
        },
        select: { id: true, contactLinkId: true },
    });

    for (const candidate of candidates) {
        if ((await entryRecipient(tx, candidate.id, workspaceId)) === userId) {
            return { contactId: candidate.id, linkId: candidate.contactLinkId! };
        }
    }

    return null;
}

/** Called within the source financial transaction, after its book is locked.
 * Only manual entry creation starts delivery; edits refresh existing offers or
 * deliver a newly attached contact. Accepted/declined offers never reopen. */
export async function syncSharedEntry(tx: Prisma.TransactionClient, entryId: string) {
    const entry = await tx.entry.findUniqueOrThrow({
        where: { id: entryId },
        include: {
            cashbook: { include: { workspace: { include: { profile: true } } } },
            obligation: { select: { peerLinkId: true } },
            receivedSharedEntry: { select: { id: true } },
            createdBy: { select: { isActive: true, deletedAt: true, firstName: true, lastName: true } },
        },
    });
    // Imported entries must never bounce back. Linked loans already have a
    // settlement inbox, while API/inventory/ticket writes have their own flow.
    const eligible = entry.status === 'POSTED' && !entry.isDeleted && entry.contactId
        && entry.createdBy.isActive && !entry.createdBy.deletedAt
        && entry.cashbook.workspace.isActive && !entry.integrationApiKeyId
        && !entry.obligation?.peerLinkId && !entry.receivedSharedEntry;
    // Outbound sharing is the sender workspace's Shared Entries capability.
    // With it off no new offer is made, and pending ones are cancelled on
    // the next edit/reversal like any other entry that stopped qualifying.
    // Reversals, journals and inventory never depend on this.
    const sharingOn = eligible
        && (await checkWorkspaceFeature(
            entry.cashbook.workspaceId, 'CASHBOOKS.SHARED_ENTRIES', null, { db: tx },
        )).enabled;
    const recipientId = sharingOn
        ? await entryRecipient(tx, entry.contactId!, entry.cashbook.workspaceId) : null;
    const recipient = recipientId === entry.createdById ? null : recipientId;

    await tx.sharedEntry.updateMany({
        where: {
            sourceEntryId: entry.id, status: 'PENDING',
            ...(recipient ? { recipientUserId: { not: recipient } } : {}),
        },
        data: { status: 'CANCELLED', respondedAt: new Date(), responseReason: 'The source entry or its contact is no longer available for sharing.' },
    });
    if (!recipient) return;
    const snapshot = {
        sourceVersion: entry.version,
        sourceContactId: entry.contactId!,
        sourceWorkspaceId: entry.cashbook.workspaceId,
        senderName: entry.cashbook.workspace.profile?.displayName
            || (entry.cashbook.workspace.type === 'PERSONAL'
                ? `${entry.createdBy.firstName} ${entry.createdBy.lastName}`.trim() : null)
            || entry.cashbook.workspace.name,
        type: entry.type === 'INCOME' ? 'EXPENSE' as const : 'INCOME' as const,
        amount: entry.amount,
        currency: entry.cashbook.currency,
        description: entry.description,
        entryDate: entry.entryDate,
    };
    const existing = await tx.sharedEntry.findUnique({
        where: { sourceEntryId_recipientUserId: { sourceEntryId: entry.id, recipientUserId: recipient } },
    });
    if (!existing) {
        await tx.sharedEntry.create({ data: { sourceEntryId: entry.id, recipientUserId: recipient, ...snapshot } });
    } else if (existing.status === 'PENDING') {
        await tx.sharedEntry.updateMany({ where: { id: existing.id, status: 'PENDING' }, data: snapshot });
    }
}
