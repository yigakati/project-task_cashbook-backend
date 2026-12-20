import { NextFunction, RequestHandler, Response, Router } from 'express';
import { container } from 'tsyringe';
import { StatusCodes } from 'http-status-codes';
import { authenticate } from '../../middlewares/authenticate';
import { requireWorkspaceMember } from '../../middlewares/authorize';
import { requestFeatureActor } from '../../middlewares/requireFeature';
import { validate } from '../../middlewares/validate';
import { uuidParams } from '../../middlewares/uuidParam';
import { WorkspacePermission } from '../../core/types/workspace-permissions';
import { AuthenticatedRequest } from '../../core/types';
import { WorkspaceFeaturesService } from './workspace-features.service';
import {
    SetupCatalogQueryDto,
    setupCatalogQuerySchema,
    updateWorkspaceFeaturesSchema,
} from './workspace-features.dto';

const service = () => container.resolve(WorkspaceFeaturesService);
const handle =
    (fn: (req: AuthenticatedRequest) => Promise<unknown>, message?: string): RequestHandler =>
    async (req, res: Response, next: NextFunction) => {
        try {
            const data = await fn(req as AuthenticatedRequest);
            res.status(StatusCodes.OK).json({ success: true, ...(message ? { message } : {}), data });
        } catch (error) {
            next(error);
        }
    };

/** The caller as the resolver sees them, superadmin status re-read from the DB. */
const actorOf = async (req: AuthenticatedRequest) => {
    const actor = await requestFeatureActor(req);
    return { userId: req.user.userId, isSuperAdmin: actor.isSuperAdmin };
};

/**
 * Workspace Settings → Features & Modules (docs §5.2). Mounted at
 * /workspaces/:workspaceId/features — a literal segment the workspaces
 * router's own `/:workspaceId` routes cannot swallow.
 */
export const workspaceFeaturesRouter = Router({ mergeParams: true });
workspaceFeaturesRouter.use(authenticate as RequestHandler);
workspaceFeaturesRouter.use(validate(uuidParams('workspaceId'), 'params'));

workspaceFeaturesRouter.get(
    '/',
    requireWorkspaceMember() as RequestHandler,
    handle(async (req) =>
        service().getWorkspaceFeatures(req.params.workspaceId as string, await actorOf(req)),
    ),
);

// Owner/Admin on Business, the owner on Personal (requireWorkspaceMember's
// personal-owner bypass).
workspaceFeaturesRouter.patch(
    '/',
    requireWorkspaceMember(WorkspacePermission.UPDATE_WORKSPACE) as RequestHandler,
    validate(updateWorkspaceFeaturesSchema),
    handle(
        async (req) =>
            service().updateWorkspaceFeatures(
                req.params.workspaceId as string,
                await actorOf(req),
                req.body,
            ),
        'Features updated',
    ),
);

/** GET /features/setup-catalog — the picker for a workspace not created yet (§5.3). */
export const featuresRouter = Router();
featuresRouter.use(authenticate as RequestHandler);
featuresRouter.get(
    '/setup-catalog',
    validate(setupCatalogQuerySchema, 'query'),
    handle(async (req) =>
        service().setupCatalog(
            setupCatalogQuerySchema.parse(req.query as unknown as SetupCatalogQueryDto).workspaceType,
            await actorOf(req),
        ),
    ),
);
