import { Router, RequestHandler } from 'express';
import { container } from 'tsyringe';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import { Prisma } from '@prisma/client';
import { authenticate } from '../../middlewares/authenticate';
import { validate } from '../../middlewares/validate';
import { uuidParams } from '../../middlewares/uuidParam';
import { AuthenticatedRequest } from '../../core/types';
import { AuthenticationError, ConflictError } from '../../core/errors/AppError';
import { WorkforceService } from './workforce.service';
import { WorkforceContractsService } from './workforce-contracts.service';
import { WorkforceDocumentsService } from './workforce-documents.service';
import { WorkforceExportService } from './workforce-export.service';
import { WorkforceAssetsService } from './workforce-assets.service';
import { templates } from './workforce-document';
import * as dto from './workforce.dto';
import { z } from 'zod';

const service = container.resolve(WorkforceService);
const contracts = container.resolve(WorkforceContractsService);
const documents = container.resolve(WorkforceDocumentsService);
const assets = container.resolve(WorkforceAssetsService);
const exportsService = container.resolve(WorkforceExportService);
const param = (r: AuthenticatedRequest, key: string) => r.params[key] as string;
const uid = (r: AuthenticatedRequest) => r.user.userId;
const wid = (r: AuthenticatedRequest) => param(r, 'workspaceId');
const ids = (...keys: string[]) => validate(uuidParams(...keys), 'params');
const handle =
    (fn: (r: AuthenticatedRequest) => Promise<unknown>): RequestHandler =>
    async (req, res, next) => {
        try {
            res.json({ success: true, data: await fn(req as AuthenticatedRequest) });
        } catch (error) {
            if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002')
                return next(
                    new ConflictError(
                        'This employee number, account link, position date or document request already exists. Reload the record before retrying.',
                    ),
                );
            next(error);
        }
    };
const download =
    (
        fn: (
            r: AuthenticatedRequest,
        ) => Promise<{ buffer: Buffer; mimeType: string; fileName: string }>,
    ): RequestHandler =>
    async (req, res, next) => {
        try {
            const result = await fn(req as AuthenticatedRequest);
            res.setHeader('Content-Type', result.mimeType);
            res.attachment(result.fileName);
            res.send(result.buffer);
        } catch (error) {
            next(error);
        }
    };
const privacy: RequestHandler = (_req, res, next) => {
    res.set({
        'Cache-Control': 'no-store',
        'Referrer-Policy': 'no-referrer',
        'X-Robots-Tag': 'noindex, nofollow',
        'X-Content-Type-Options': 'nosniff',
    });
    next();
};
const limiter = rateLimit({
    windowMs: 60000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
});
const issueLimiter = rateLimit({
    windowMs: 60000,
    limit: 90,
    standardHeaders: true,
    legacyHeaders: false,
});
export const workforceRouter = Router({ mergeParams: true });
const ws = workforceRouter;
ws.use(authenticate as RequestHandler, ids('workspaceId'), privacy);
ws.get(
    '/templates',
    handle(async (r) => {
        await service.settings(wid(r), uid(r));
        return templates;
    }),
);
ws.get(
    '/settings',
    handle((r) => service.settings(wid(r), uid(r))),
);
ws.put(
    '/settings',
    validate(dto.settingsSchema),
    handle((r) => service.saveSettings(wid(r), uid(r), r.body)),
);
ws.get(
    '/workers',
    validate(dto.pageSchema, 'query'),
    handle((r) => service.list(wid(r), uid(r), dto.pageSchema.parse(r.query))),
);
ws.post(
    '/workers',
    validate(dto.workerSchema),
    handle((r) => service.create(wid(r), uid(r), r.body)),
);
ws.get('/workers/:id/export', ids('id'), limiter, async (req, res, next) => {
    try {
        const r = req as AuthenticatedRequest;
        const stream = await exportsService.export(wid(r), uid(r), param(r, 'id'));
        res.attachment('worker-records.zip');
        stream.on('error', (error) => {
            if (!res.headersSent) next(error);
            else res.destroy();
        });
        res.on('close', () => stream.destroy());
        stream.pipe(res);
    } catch (error) {
        next(error);
    }
});
ws.delete(
    '/workers/:id',
    ids('id'),
    validate(z.object({ confirmation: z.string().min(1).max(200) }).strict()),
    handle((r) => exportsService.remove(wid(r), uid(r), param(r, 'id'), r.body.confirmation)),
);
ws.get(
    '/workers/:id',
    ids('id'),
    handle((r) => service.detail(wid(r), uid(r), param(r, 'id'))),
);
ws.patch(
    '/workers/:id',
    ids('id'),
    validate(dto.workerPatchSchema),
    handle((r) => service.update(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.post(
    '/workers/:id/link',
    ids('id'),
    validate(dto.linkSchema),
    handle((r) => service.inviteLink(wid(r), uid(r), param(r, 'id'), r.body.email)),
);
ws.post(
    '/workers/:id/engagements',
    ids('id'),
    validate(dto.engagementSchema),
    handle((r) => service.addEngagement(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.delete(
    '/workers/:id/link',
    ids('id'),
    validate(dto.unlinkSchema),
    handle((r) => service.unlink(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.patch(
    '/engagements/:id',
    ids('id'),
    validate(dto.engagementPatchSchema),
    handle((r) => service.updateEngagement(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.post(
    '/engagements/:id/end',
    ids('id'),
    validate(dto.endSchema),
    handle((r) => service.endEngagement(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.post(
    '/engagements/:id/positions',
    ids('id'),
    validate(dto.positionSchema),
    handle((r) => service.position(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.post(
    '/engagements/:id/requests',
    ids('id'),
    validate(dto.requestSchema),
    handle((r) => service.request(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.patch(
    '/requests/:id',
    ids('id'),
    validate(dto.requestResponseSchema),
    handle((r) => service.respondRequest(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.get(
    '/workers/:id/contracts',
    ids('id'),
    handle((r) => contracts.list(wid(r), uid(r), param(r, 'id'))),
);
ws.post(
    '/engagements/:id/contracts',
    ids('id'),
    validate(dto.contractSchema),
    handle((r) => contracts.create(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.post(
    '/contracts/:id/revisions',
    ids('id'),
    validate(dto.revisionSchema),
    handle((r) => contracts.revise(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.get(
    '/revisions/:id/pdf',
    ids('id'),
    download((r) => contracts.download(wid(r), uid(r), param(r, 'id'))),
);
ws.post(
    '/revisions/:id/action',
    ids('id'),
    validate(dto.contractActionSchema),
    handle((r) => contracts.action(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.post(
    '/revisions/:id/evidence',
    ids('id'),
    validate(dto.evidenceSchema),
    handle((r) => contracts.evidence(wid(r), uid(r), param(r, 'id'), r.body)),
);
ws.post(
    '/workers/:id/assets',
    ids('id'),
    limiter,
    multer({
        storage: multer.memoryStorage(),
        limits: { fileSize: 10 * 1024 * 1024, files: 1, fields: 1 },
    }).single('file'),
    validate(
        z.object({ purpose: z.enum(['CONTRACT', 'SIGNED_CONTRACT', 'SERVICE_ORIGINAL']) }).strict(),
    ),
    handle((r) => assets.upload(wid(r), uid(r), param(r, 'id'), r.body.purpose, r.file!)),
);
ws.get(
    '/assets/:id',
    ids('id'),
    download((r) => assets.download(wid(r), uid(r), param(r, 'id'))),
);
ws.post(
    '/documents/preview',
    validate(dto.documentSchema),
    handle((r) => documents.preview(wid(r), uid(r), r.body)),
);
ws.post(
    '/documents/preview.pdf',
    validate(dto.documentSchema),
    download(async (r) => ({
        buffer: await documents.previewPdf(wid(r), uid(r), r.body),
        mimeType: 'application/pdf',
        fileName: 'work-document-preview.pdf',
    })),
);
ws.post(
    '/documents',
    issueLimiter,
    validate(dto.issueSchema),
    handle((r) => documents.issue(wid(r), uid(r), r.body)),
);
ws.post(
    '/documents/:id/retry',
    ids('id'),
    handle((r) => documents.retry(wid(r), uid(r), param(r, 'id'))),
);
ws.get(
    '/documents/:id',
    ids('id'),
    handle((r) => documents.detail(wid(r), uid(r), param(r, 'id'))),
);
ws.post(
    '/documents/:id/revoke',
    ids('id'),
    validate(dto.revokeSchema),
    handle((r) => documents.revoke(wid(r), uid(r), param(r, 'id'), r.body.version, r.body.reason)),
);

export const workforceMeRouter = Router();
const me = workforceMeRouter;
me.use(authenticate as RequestHandler, privacy, async (req, _res, next) => {
    try {
        const db = container.resolve<import('@prisma/client').PrismaClient>('PrismaClient');
        const user = await db.user.findUnique({
            where: { id: uid(req as AuthenticatedRequest) },
            select: { isActive: true, deletedAt: true },
        });
        if (!user?.isActive || user.deletedAt)
            throw new AuthenticationError('Account access ended.');
        next();
    } catch (error) {
        next(error);
    }
});
me.get(
    '/work-documents/notifications',
    validate(dto.pageSchema, 'query'),
    handle((r) => {
        const q = dto.pageSchema.parse(r.query);
        return documents.notifications(uid(r), q.page, q.limit);
    }),
);
me.get(
    '/work-history',
    validate(dto.pageSchema, 'query'),
    handle((r) => {
        const q = dto.pageSchema.parse(r.query);
        return documents.history(uid(r), q.page, q.limit);
    }),
);
me.get(
    '/work-documents',
    validate(dto.pageSchema, 'query'),
    handle((r) => {
        const q = dto.pageSchema.parse(r.query);
        return documents.library(uid(r), q.page, q.limit);
    }),
);
me.post(
    '/work-history/link',
    validate(dto.tokenSchema),
    handle((r) => service.acceptLink(uid(r), r.body.token)),
);
me.post(
    '/work-history/:id/requests',
    ids('id'),
    validate(dto.requestSchema),
    handle((r) => service.request(null, uid(r), param(r, 'id'), r.body)),
);
me.get(
    '/work-documents/revisions/:id/pdf',
    ids('id'),
    download((r) => contracts.download(null, uid(r), param(r, 'id'))),
);
me.post(
    '/work-documents/revisions/:id/acknowledge',
    ids('id'),
    validate(dto.acknowledgementSchema),
    handle((r) => contracts.acknowledge(uid(r), param(r, 'id'), r.body.decision)),
);
me.get(
    '/work-documents/assets/:id',
    ids('id'),
    download((r) => assets.download(null, uid(r), param(r, 'id'))),
);
me.get(
    '/work-documents/:id',
    ids('id'),
    handle((r) => documents.detail(null, uid(r), param(r, 'id'))),
);
me.post(
    '/work-documents/:id/shares',
    ids('id'),
    validate(dto.shareSchema),
    handle((r) => documents.share(uid(r), param(r, 'id'), r.body.days)),
);
me.delete(
    '/work-documents/shares/:id',
    ids('id'),
    handle((r) => documents.unshare(uid(r), param(r, 'id'))),
);

// Tokens travel in POST bodies, never query strings or server access logs.
export const workforcePublicRouter = Router();
workforcePublicRouter.use(privacy, limiter);
workforcePublicRouter.post(
    '/verify',
    validate(dto.tokenSchema),
    handle((r) => documents.verify(r.body.token)),
);
workforcePublicRouter.post(
    '/share',
    validate(dto.tokenSchema),
    handle((r) => documents.verify(r.body.token, true)),
);
