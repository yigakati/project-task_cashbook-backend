import { Router } from 'express';
import { container } from 'tsyringe';
import { PlatformController } from './platform.controller';
import { storagePlatformRouter } from '../storage/storage.routes';
import { accountDeletionPlatformRouter } from '../account-deletion/account-deletion.routes';
import { supportPlatformRouter } from '../support/support.routes';
import { authenticate } from '../../middlewares/authenticate';
import { requireSuperAdmin } from '../../middlewares/authorize';
import { validate } from '../../middlewares/validate';
import { uuidParams } from '../../middlewares/uuidParam';
import {
    platformAnalyticsQuerySchema,
    setWorkspaceFeatureSchema,
    setReferralAgentSchema,
    updatePlatformFeatureSchema,
    updatePlatformSettingsSchema,
} from './platform.dto';
import { PlatformFeaturesService } from './platform-features.service';
import { AuthenticatedRequest } from '../../core/types';
import { NextFunction, RequestHandler, Response } from 'express';

const router = Router();
const controller = container.resolve(PlatformController);

router.use(authenticate as any);
router.use(requireSuperAdmin() as any);

router.get('/stats', controller.getStats.bind(controller) as any);
router.get(
    '/analytics',
    validate(platformAnalyticsQuerySchema, 'query'),
    controller.getAnalytics.bind(controller) as any,
);

router.get('/users', controller.listUsers.bind(controller) as any);
router.patch('/users/:userId/toggle-status', controller.toggleUserStatus.bind(controller) as any);

router.get('/workspaces', controller.listWorkspaces.bind(controller) as any);

// ─── Feature catalog (docs §5.4) ───────────────────────
const features = () => container.resolve(PlatformFeaturesService);
const handle =
    (fn: (req: AuthenticatedRequest) => Promise<unknown>, message?: string): RequestHandler =>
    async (req, res: Response, next: NextFunction) => {
        try {
            const data = await fn(req as AuthenticatedRequest);
            res.json({ success: true, ...(message ? { message } : {}), data });
        } catch (error) {
            next(error);
        }
    };

router.get(
    '/workspaces/:workspaceId/features',
    validate(uuidParams('workspaceId'), 'params'),
    handle((req) => features().getWorkspaceFeatures(req.params.workspaceId as string)),
);

// A platform override on one organisation's feature: `{ featureKey,
// adminOverride, reason? }` for any toggleable feature, or the legacy
// `{ feature: 'TICKETING', enabled }` format retained for older clients.
router.patch(
    '/workspaces/:workspaceId/features',
    validate(uuidParams('workspaceId'), 'params'),
    validate(setWorkspaceFeatureSchema),
    controller.setWorkspaceFeature.bind(controller) as any,
);

router.get('/features', handle(() => features().listPlatformFeatures()));
router.patch(
    '/features/:featureKey',
    validate(updatePlatformFeatureSchema),
    handle(
        (req) =>
            features().updatePlatformFeature(
                req.params.featureKey as string,
                req.body,
                req.user.userId,
            ),
        'Feature updated',
    ),
);

// ─── Platform-wide settings ────────────────────────────
//
// Applies to every workspace at once, unlike the per-organisation feature
// grants above.
router.get('/settings', controller.getSettings.bind(controller) as any);
router.patch(
    '/settings',
    validate(updatePlatformSettingsSchema),
    controller.updateSettings.bind(controller) as any,
);

// ─── Referral agents ───────────────────────────────────
//
// Appointing is a platform act, not a workspace one: an agent brings people to
// the product, not to any one organisation.
router.get('/referral-agents', controller.listReferralAgents.bind(controller) as any);
router.get(
    '/referral-agents/:agentId/referrals',
    validate(uuidParams('agentId'), 'params'),
    controller.listAgentReferrals.bind(controller) as any,
);
router.patch(
    '/users/:userId/referral-agent',
    validate(uuidParams('userId'), 'params'),
    validate(setReferralAgentSchema),
    controller.setReferralAgent.bind(controller) as any,
);

// ─── Storage allowances ────────────────────────────────
// Requests for more space, and every workspace's usage, fullest first.
router.use('/storage', storagePlatformRouter);

// ─── Account deletions & contact messages ──────────────
router.use('/account-deletions', accountDeletionPlatformRouter);
router.use('/support', supportPlatformRouter);

router.get('/audit-logs', controller.listAuditLogs.bind(controller) as any);

// Read-only: the env var is the source of truth, so there is no grant/revoke
// endpoint. `reconcile` re-applies it without waiting for a restart.
router.get('/super-admins', controller.listSuperAdmins.bind(controller) as any);
router.post('/super-admins/reconcile', controller.reconcileSuperAdmins.bind(controller) as any);

export default router;
