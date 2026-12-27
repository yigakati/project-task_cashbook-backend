import { NextFunction, RequestHandler, Response, Router } from 'express';
import { container } from 'tsyringe';
import { StatusCodes } from 'http-status-codes';
import { authenticate } from '../../middlewares/authenticate';
import { requireWorkspaceMember } from '../../middlewares/authorize';
import { validate } from '../../middlewares/validate';
import { uuidParams } from '../../middlewares/uuidParam';
import { uploadImageMemory } from '../../middlewares/uploadImage';
import { WorkspacePermission } from '../../core/types/workspace-permissions';
import { AuthenticatedRequest } from '../../core/types';
import { AppError } from '../../core/errors/AppError';
import { toBranding, WorkspaceBrandingService } from './workspace-branding.service';
import { updateWorkspaceBrandingSchema } from './workspace-branding.dto';

/**
 * Core workspace branding: the logo and accent colour printed on payment
 * receipts and invoices.
 *
 * Gated by UPDATE_WORKSPACE, not by any invoicing permission — a workspace
 * keeps its receipt branding whether or not it issues invoices. Mounted at
 * /workspaces/:workspaceId/branding, a literal segment the workspaces router's
 * own `/:workspaceId` routes cannot swallow.
 */
export const workspaceBrandingRouter = Router({ mergeParams: true });

const service = () => container.resolve(WorkspaceBrandingService);
const handle =
    (fn: (req: AuthenticatedRequest) => Promise<unknown>, message?: string): RequestHandler =>
    async (req, res: Response, next: NextFunction) => {
        try {
            const data = await fn(req as AuthenticatedRequest);
            res.status(StatusCodes.OK).json({
                success: true,
                ...(message ? { message } : {}),
                data,
            });
        } catch (error) {
            next(error);
        }
    };
const workspaceId = (req: AuthenticatedRequest) => req.params.workspaceId as string;
const update = requireWorkspaceMember(WorkspacePermission.UPDATE_WORKSPACE) as RequestHandler;

workspaceBrandingRouter.use(
    authenticate as RequestHandler,
    validate(uuidParams('workspaceId'), 'params'),
);

workspaceBrandingRouter.get(
    '/',
    requireWorkspaceMember(WorkspacePermission.VIEW_WORKSPACE) as RequestHandler,
    handle((req) => service().get(workspaceId(req))),
);

workspaceBrandingRouter.patch(
    '/',
    update,
    validate(updateWorkspaceBrandingSchema),
    handle(
        (req) =>
            service().updateAccentColor(workspaceId(req), req.user.userId, req.body.accentColor),
        'Branding updated',
    ),
);

workspaceBrandingRouter.post(
    '/logo',
    update,
    uploadImageMemory.single('file') as unknown as RequestHandler,
    handle(async (req) => {
        if (!req.file) throw new AppError('No file uploaded', 400, 'NO_FILE');
        return toBranding(await service().uploadLogo(workspaceId(req), req.user.userId, req.file));
    }, 'Logo uploaded successfully'),
);

workspaceBrandingRouter.delete(
    '/logo',
    update,
    handle(
        async (req) => toBranding(await service().removeLogo(workspaceId(req), req.user.userId)),
        'Logo removed',
    ),
);
