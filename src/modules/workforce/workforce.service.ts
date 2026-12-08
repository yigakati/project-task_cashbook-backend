import { inject, injectable } from 'tsyringe';
import { Prisma, PrismaClient } from '@prisma/client';
import { z } from 'zod';
import {
    AppError,
    ConflictError,
    NotFoundError,
    AuthorizationError,
} from '../../core/errors/AppError';
import { WorkspacePermission as P } from '../../core/types/workspace-permissions';
import { WorkspaceRole } from '../../core/types';
import {
    replayOperation,
    recordOperation,
    authorize,
    workerAccess,
    engagementAccess,
    checkVersion,
    audit,
    newToken,
    tokenHash,
    today,
    workforceToday,
    json,
    notify,
} from './workforce-access';
import * as dto from './workforce.dto';

@injectable()
export class WorkforceService {
    constructor(@inject('PrismaClient') private prisma: PrismaClient) {}

    async settings(workspaceId: string, userId: string) {
        await authorize(this.prisma, workspaceId, userId);
        const settings = await this.prisma.workforceSettings.findUnique({ where: { workspaceId } });
        if (settings) return settings;
        const profile = await this.prisma.workspaceProfile.findUnique({ where: { workspaceId } });
        return {
            workspaceId,
            version: 0,
            issuerName: profile?.legalName || profile?.displayName || '',
            address: [profile?.addressLine1, profile?.addressLine2, profile?.city, profile?.country]
                .filter(Boolean)
                .join(', '),
            contact: [profile?.email, profile?.phone].filter(Boolean).join(' · '),
            businessNature: '',
            signatories: [],
            presets: [],
            contractTemplates: [],
            retentionBasis: '',
            retentionReviewAt: today(),
            legalHold: false,
        };
    }

    async saveSettings(
        workspaceId: string,
        userId: string,
        input: z.infer<typeof dto.settingsSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            await authorize(tx, workspaceId, userId, P.MANAGE_WORKFORCE_SETTINGS, true);
            const existing = await tx.workforceSettings.findUnique({ where: { workspaceId } });
            checkVersion(existing?.version ?? 0, input.version);
            for (const signatory of input.signatories)
                await authorize(tx, workspaceId, signatory.userId, P.ISSUE_WORKER_DOCUMENTS);
            const { version, ...rest } = input;
            const data = {
                ...rest,
                retentionReviewAt: new Date(rest.retentionReviewAt),
                signatories: json(rest.signatories),
                presets: json(rest.presets),
                version: version + 1,
            };
            const result = await tx.workforceSettings.upsert({
                where: { workspaceId },
                create: { workspaceId, ...data },
                update: data,
            });
            await audit(tx, workspaceId, userId, workspaceId, 'SETTINGS_CHANGED', {
                version: result.version,
                legalHold: result.legalHold,
            });
            return result;
        });
    }

    async list(workspaceId: string, userId: string, query: z.infer<typeof dto.pageSchema>) {
        const role = await authorize(this.prisma, workspaceId, userId);
        const asOf = await workforceToday(this.prisma, workspaceId);
        const hiddenUsers =
            role === WorkspaceRole.HR
                ? [
                      (
                          await this.prisma.workspace.findUniqueOrThrow({
                              where: { id: workspaceId },
                              select: { ownerId: true },
                          })
                      ).ownerId,
                      ...(
                          await this.prisma.workspaceMember.findMany({
                              where: { workspaceId, role: { not: 'MEMBER' } },
                              select: { userId: true },
                          })
                      ).map((m) => m.userId),
                  ]
                : [];
        const where: Prisma.WorkerProfileWhereInput = {
            workspaceId,
            ...(hiddenUsers.length
                ? { OR: [{ userId: null }, { userId: { notIn: hiddenUsers } }] }
                : {}),
            ...(query.search ? { name: { contains: query.search, mode: 'insensitive' } } : {}),
            ...(query.status === 'former'
                ? { engagements: { some: { endDate: { not: null } }, none: { endDate: null } } }
                : {}),
            ...(query.status === 'current'
                ? {
                      engagements: {
                          some: { endDate: null, startDate: { lte: new Date(asOf) } },
                      },
                  }
                : {}),
            ...(query.status === 'unconfirmed'
                ? { engagements: { some: { startDate: null } } }
                : {}),
        };
        const [total, data] = await Promise.all([
            this.prisma.workerProfile.count({ where }),
            this.prisma.workerProfile.findMany({
                where,
                orderBy: [{ name: 'asc' }, { id: 'asc' }],
                skip: (query.page - 1) * query.limit,
                take: query.limit,
                select: {
                    id: true,
                    name: true,
                    employeeNumber: true,
                    userId: true,
                    version: true,
                    engagements: {
                        select: {
                            id: true,
                            kind: true,
                            country: true,
                            startDate: true,
                            endDate: true,
                            positions: { orderBy: { effectiveFrom: 'desc' }, take: 1 },
                        },
                    },
                },
            }),
        ]);
        return { data, total, page: query.page, limit: query.limit };
    }

    async create(workspaceId: string, userId: string, input: z.infer<typeof dto.workerSchema>) {
        return this.prisma.$transaction(async (tx) => {
            await authorize(tx, workspaceId, userId, P.MANAGE_WORKER_RECORDS, true);
            const { operationId, ...data } = input;
            const previous = await replayOperation(
                tx,
                workspaceId,
                userId,
                operationId,
                'CREATE_WORKER',
                data,
            );
            if (previous) return tx.workerProfile.findUniqueOrThrow({ where: { id: previous } });
            const worker = await tx.workerProfile.create({
                data: {
                    workspaceId,
                    ...data,
                    employeeNumberKey: input.employeeNumber?.toLowerCase() ?? null,
                },
            });
            await recordOperation(
                tx,
                workspaceId,
                userId,
                operationId,
                'CREATE_WORKER',
                data,
                worker.id,
                worker.id,
            );
            await audit(tx, workspaceId, userId, worker.id, 'WORKER_CREATED');
            return worker;
        });
    }

    async detail(workspaceId: string, userId: string, workerId: string) {
        const worker = await workerAccess(this.prisma, workspaceId, userId, workerId);
        const engagements = await this.prisma.workerEngagement.findMany({
            where: { workerId, workspaceId },
            orderBy: { createdAt: 'desc' },
            include: {
                positions: { orderBy: { effectiveFrom: 'asc' } },
                documents: {
                    orderBy: { createdAt: 'desc' },
                    select: {
                        id: true,
                        serial: true,
                        kind: true,
                        status: true,
                        issuedAt: true,
                        version: true,
                    },
                },
                requests: { orderBy: { createdAt: 'desc' } },
            },
        });
        const membership = worker.userId
            ? await this.prisma.workspaceMember.findUnique({
                  where: { workspaceId_userId: { workspaceId, userId: worker.userId } },
                  select: { role: true },
              })
            : null;
        return { ...worker, engagements, access: membership };
    }

    async update(
        workspaceId: string,
        userId: string,
        workerId: string,
        input: z.infer<typeof dto.workerPatchSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const worker = await workerAccess(
                tx,
                workspaceId,
                userId,
                workerId,
                P.MANAGE_WORKER_RECORDS,
                true,
            );
            checkVersion(worker.version, input.version);
            const { version, ...data } = input;
            const result = await tx.workerProfile.update({
                where: { id: workerId },
                data: {
                    ...data,
                    ...(data.employeeNumber !== undefined
                        ? { employeeNumberKey: data.employeeNumber?.toLowerCase() ?? null }
                        : {}),
                    version: { increment: 1 },
                },
            });
            await audit(tx, workspaceId, userId, workerId, 'WORKER_UPDATED', {
                version: version + 1,
            });
            return result;
        });
    }

    async addEngagement(
        workspaceId: string,
        userId: string,
        workerId: string,
        input: z.infer<typeof dto.engagementSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            await workerAccess(tx, workspaceId, userId, workerId, P.MANAGE_WORKER_RECORDS, true);
            const previous = await replayOperation(
                tx,
                workspaceId,
                userId,
                input.operationId,
                'CREATE_ENGAGEMENT',
                { workerId, input },
            );
            if (previous) return tx.workerEngagement.findUniqueOrThrow({ where: { id: previous } });
            const {
                operationId,
                title,
                department,
                location,
                startDate,
                expectedEndDate,
                continuousFrom,
                ...rest
            } = input;
            const result = await tx.workerEngagement.create({
                data: {
                    workspaceId,
                    workerId,
                    ...rest,
                    startDate: startDate ? new Date(startDate) : null,
                    expectedEndDate: expectedEndDate ? new Date(expectedEndDate) : null,
                    continuousFrom: continuousFrom ? new Date(continuousFrom) : null,
                    positions: {
                        create: {
                            title,
                            department,
                            location,
                            effectiveFrom: startDate ? new Date(startDate) : null,
                        },
                    },
                },
            });
            await recordOperation(
                tx,
                workspaceId,
                userId,
                operationId,
                'CREATE_ENGAGEMENT',
                { workerId, input },
                result.id,
                workerId,
            );
            await audit(tx, workspaceId, userId, result.id, 'ENGAGEMENT_CREATED', {
                startDate,
                title,
                location,
                department,
            });
            return result;
        });
    }

    async endEngagement(
        workspaceId: string,
        userId: string,
        id: string,
        input: z.infer<typeof dto.endSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                id,
                P.MANAGE_WORKER_RECORDS,
                true,
            );
            checkVersion(e.version, input.version);
            if (
                !e.startDate ||
                e.endDate ||
                input.endDate < e.startDate.toISOString().slice(0, 10) ||
                input.endDate > (await workforceToday(tx, workspaceId)) ||
                e.positions.some(
                    (p) => p.effectiveFrom && p.effectiveFrom > new Date(input.endDate),
                )
            )
                throw new ConflictError(
                    'Confirm a valid actual end date after the start and recorded positions. Future dates belong in expected end date.',
                );
            const result = await tx.workerEngagement.update({
                where: { id },
                data: {
                    endDate: new Date(input.endDate),
                    endReason: input.reason,
                    version: { increment: 1 },
                },
            });
            await audit(tx, workspaceId, userId, id, 'ENGAGEMENT_ENDED', {
                endDate: input.endDate,
            });
            await notify(
                tx,
                workspaceId,
                e.worker.userId,
                id,
                `engagement-ended:${id}`,
                'Your engagement record was updated. Review your work history and request a service document from your private library.',
            );
            return result;
        });
    }

    async position(
        workspaceId: string,
        userId: string,
        id: string,
        input: z.infer<typeof dto.positionSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                id,
                P.MANAGE_WORKER_RECORDS,
                true,
            );
            checkVersion(e.version, input.version);
            const effective = new Date(input.effectiveFrom);
            if ((e.startDate && effective < e.startDate) || (e.endDate && effective > e.endDate))
                throw new ConflictError('Position date must fall within this engagement.');
            const { version, ...data } = input;
            await tx.workerPosition.deleteMany({
                where: { engagementId: id, effectiveFrom: null },
            });
            const result = await tx.workerPosition.create({
                data: { ...data, effectiveFrom: effective, engagementId: id, workspaceId },
            });
            await tx.workerEngagement.update({
                where: { id },
                data: {
                    version: { increment: 1 },
                    ...(!e.startDate ? { startDate: effective } : {}),
                },
            });
            await audit(tx, workspaceId, userId, id, 'POSITION_RECORDED', {
                positionId: result.id,
            });
            return result;
        });
    }

    async updateEngagement(
        workspaceId: string,
        userId: string,
        id: string,
        input: z.infer<typeof dto.engagementPatchSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                id,
                P.MANAGE_WORKER_RECORDS,
                true,
            );
            checkVersion(e.version, input.version);
            if (
                (input.expectedEndDate &&
                    e.startDate &&
                    new Date(input.expectedEndDate) < e.startDate) ||
                (input.continuousFrom &&
                    (!e.startDate || new Date(input.continuousFrom) > e.startDate))
            )
                throw new ConflictError(
                    'Expected end must follow the confirmed start; continuity must begin on or before it.',
                );
            const result = await tx.workerEngagement.update({
                where: { id },
                data: {
                    expectedEndDate: input.expectedEndDate ? new Date(input.expectedEndDate) : null,
                    continuousFrom: input.continuousFrom ? new Date(input.continuousFrom) : null,
                    attendanceTracked: input.attendanceTracked,
                    version: { increment: 1 },
                },
            });
            await audit(tx, workspaceId, userId, id, 'ENGAGEMENT_DETAILS_CORRECTED', {
                reason: input.reason,
                before: {
                    expectedEndDate: e.expectedEndDate,
                    continuousFrom: e.continuousFrom,
                    attendanceTracked: e.attendanceTracked,
                },
                after: input,
            });
            return result;
        });
    }

    async unlink(
        workspaceId: string,
        userId: string,
        workerId: string,
        input: z.infer<typeof dto.unlinkSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            // Correcting an identity link can remove access to private records, so reserve it for owners/admins.
            await authorize(tx, workspaceId, userId, P.MANAGE_WORKFORCE_SETTINGS, true);
            const worker = await workerAccess(
                tx,
                workspaceId,
                userId,
                workerId,
                P.MANAGE_WORKER_RECORDS,
            );
            checkVersion(worker.version, input.version);
            await tx.workerLinkInvitation.updateMany({
                where: { workerId, revokedAt: null },
                data: { revokedAt: new Date() },
            });
            await tx.workerDocumentShare.updateMany({
                where: { document: { engagement: { workerId } }, revokedAt: null },
                data: { revokedAt: new Date() },
            });
            await tx.workerProfile.update({
                where: { id: workerId },
                data: { userId: null, version: { increment: 1 } },
            });
            await audit(tx, workspaceId, userId, workerId, 'ACCOUNT_LINK_REVOKED', {
                previousUserId: worker.userId,
                reason: input.reason,
            });
            await notify(
                tx,
                workspaceId,
                worker.userId,
                workerId,
                `worker-unlinked:${workerId}:${worker.version}`,
                'A business corrected your work-record account link. Contact the business if this was unexpected.',
            );
            return { unlinked: true };
        });
    }

    async inviteLink(workspaceId: string, userId: string, workerId: string, email: string) {
        const token = newToken();
        await this.prisma.$transaction(async (tx) => {
            const worker = await workerAccess(
                tx,
                workspaceId,
                userId,
                workerId,
                P.MANAGE_WORKER_RECORDS,
                true,
            );
            if (worker.userId) throw new ConflictError('This worker already has a linked account.');
            await tx.workerLinkInvitation.updateMany({
                where: { workerId, acceptedAt: null, revokedAt: null },
                data: { revokedAt: new Date() },
            });
            await tx.workerLinkInvitation.create({
                data: {
                    workspaceId,
                    workerId,
                    email: email.toLowerCase(),
                    tokenHash: tokenHash(token),
                    expiresAt: new Date(Date.now() + 7 * 86400000),
                },
            });
            await audit(tx, workspaceId, userId, workerId, 'LINK_INVITED');
        });
        return { token, expiresInDays: 7 };
    }

    async acceptLink(userId: string, token: string) {
        return this.prisma.$transaction(async (tx) => {
            const probe = await tx.workerLinkInvitation.findUnique({
                where: { tokenHash: tokenHash(token) },
            });
            if (!probe) throw new NotFoundError('Invitation');
            await tx.$queryRaw`SELECT id FROM workspaces WHERE id = ${probe.workspaceId}::uuid FOR UPDATE`;
            await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${`workforce:${probe.workspaceId}`}, 0))`;
            const invite = await tx.workerLinkInvitation.findUniqueOrThrow({
                where: { id: probe.id },
                include: { worker: { include: { workspace: { select: { isActive: true } } } } },
            });
            const user = await tx.user.findUniqueOrThrow({ where: { id: userId } });
            if (
                !user.emailVerified ||
                !user.isActive ||
                !invite.worker.workspace.isActive ||
                invite.email !== user.email.toLowerCase() ||
                invite.revokedAt ||
                invite.expiresAt < new Date()
            )
                throw new AuthorizationError(
                    'This invitation is unavailable for your verified email address.',
                );
            if (invite.acceptedAt && invite.worker.userId === userId) return { linked: true };
            if (invite.worker.userId) throw new ConflictError('Worker already linked.');
            await tx.workerProfile.update({
                where: { id: invite.workerId },
                data: { userId, version: { increment: 1 } },
            });
            await tx.workerLinkInvitation.update({
                where: { id: invite.id },
                data: { acceptedAt: new Date() },
            });
            await audit(tx, invite.workspaceId, userId, invite.workerId, 'LINK_ACCEPTED');
            return { linked: true };
        });
    }

    async request(
        workspaceId: string | null,
        userId: string,
        engagementId: string,
        input: z.infer<typeof dto.requestSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            if (!workspaceId) {
                const target = await tx.workerEngagement.findFirst({
                    where: { id: engagementId, worker: { userId } },
                    select: { workspaceId: true },
                });
                if (!target) throw new NotFoundError('Engagement');
                await tx.$queryRaw`SELECT id FROM workspaces WHERE id = ${target.workspaceId}::uuid FOR UPDATE`;
                await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${`workforce:${target.workspaceId}`}, 0))`;
            }
            const e = workspaceId
                ? await engagementAccess(
                      tx,
                      workspaceId,
                      userId,
                      engagementId,
                      P.MANAGE_WORKER_RECORDS,
                      true,
                  )
                : await tx.workerEngagement.findFirst({
                      where: { id: engagementId, worker: { userId } },
                      include: { worker: true },
                  });
            if (!e) throw new NotFoundError('Engagement');
            if (
                await tx.workerDocumentRequest.findFirst({
                    where: { engagementId, kind: input.kind, status: 'OPEN' },
                })
            )
                throw new ConflictError('An open request of this type already exists.');
            const result = await tx.workerDocumentRequest.create({
                data: {
                    ...input,
                    channel: workspaceId ? input.channel : 'APP',
                    workspaceId: e.workspaceId,
                    engagementId,
                    requestedById: userId,
                    dueAt:
                        e.country === 'RW' && input.kind === 'SERVICE'
                            ? new Date(Date.now() + 15 * 86400000)
                            : null,
                },
            });
            await audit(tx, e.workspaceId, userId, result.id, 'DOCUMENT_REQUESTED');
            const owner = await tx.workspace.findUniqueOrThrow({
                where: { id: e.workspaceId },
                select: { ownerId: true },
            });
            await notify(
                tx,
                e.workspaceId,
                owner.ownerId,
                result.id,
                `document-request:${result.id}`,
                'A worker requested a document or correction. Review outstanding requests in Team → Workers.',
            );
            return result;
        });
    }

    async respondRequest(
        workspaceId: string,
        userId: string,
        id: string,
        input: z.infer<typeof dto.requestResponseSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const request = await tx.workerDocumentRequest.findFirst({
                where: { id, workspaceId },
            });
            if (!request) throw new NotFoundError('Document request');
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                request.engagementId,
                P.MANAGE_WORKER_RECORDS,
                true,
            );
            const result = await tx.workerDocumentRequest.update({ where: { id }, data: input });
            await audit(tx, workspaceId, userId, id, 'REQUEST_RESPONDED');
            await notify(
                tx,
                workspaceId,
                e.worker.userId,
                id,
                `request-response:${id}:${result.status}`,
                'Your document request has a response. Review it in your private library.',
            );
            return result;
        });
    }
}
