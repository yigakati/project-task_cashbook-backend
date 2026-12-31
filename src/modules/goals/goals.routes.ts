import { Router } from 'express';
import { container } from 'tsyringe';
import { GoalsController } from './goals.controller';
import { authenticate } from '../../middlewares/authenticate';
import { requireFeature } from '../../middlewares/requireFeature';
import { requireWorkspaceMember } from '../../middlewares/authorize';
import { validate } from '../../middlewares/validate';
import { uuidParams } from '../../middlewares/uuidParam';
import { WorkspacePermission } from '../../core/types/workspace-permissions';
import {
    addGoalTargetSchema,
    checkInListQuerySchema,
    createCheckInSchema,
    createGoalSchema,
    createMilestoneSchema,
    goalListQuerySchema,
    linkedTargetsActionSchema,
    restoreGoalSchema,
    updateCheckInSchema,
    updateGoalSchema,
    updateMilestoneSchema,
} from './goals.dto';

const controller = container.resolve(GoalsController);

/**
 * /workspaces/:workspaceId/goals
 *
 * The same access as targets. Any member may read: the service shows each
 * person only what they may see (their own goals, or every goal if they can
 * see every book). Changing goals takes MANAGE_TARGETS.
 *
 * Ticking a milestone and recording check-ins are open to any member at the
 * route; the service allows the person the goal is for and managers.
 */
const router = Router({ mergeParams: true });
router.use(authenticate as any);
router.use(validate(uuidParams('workspaceId'), 'params'));
router.use(requireFeature('GOALS') as any);

const manage = requireWorkspaceMember(WorkspacePermission.MANAGE_TARGETS) as any;
const member = requireWorkspaceMember() as any;
const goalParam = validate(uuidParams('goalId'), 'params');
const targetParams = validate(uuidParams('goalId', 'targetId'), 'params');
const milestoneParams = validate(uuidParams('goalId', 'milestoneId'), 'params');
const checkInParams = validate(uuidParams('goalId', 'checkInId'), 'params');

router.get('/', member, validate(goalListQuerySchema, 'query'), controller.list.bind(controller) as any);
router.post('/', manage, validate(createGoalSchema), controller.create.bind(controller) as any);
router.get('/:goalId', member, goalParam, controller.get.bind(controller) as any);
router.patch('/:goalId', manage, goalParam, validate(updateGoalSchema), controller.update.bind(controller) as any);
router.post('/:goalId/archive', manage, goalParam, validate(linkedTargetsActionSchema),
    controller.archive.bind(controller) as any);
router.post('/:goalId/restore', manage, goalParam, validate(restoreGoalSchema), controller.restore.bind(controller) as any);
router.delete('/:goalId', manage, goalParam, validate(linkedTargetsActionSchema), controller.remove.bind(controller) as any);

router.post('/:goalId/targets', manage, goalParam, validate(addGoalTargetSchema), controller.addTarget.bind(controller) as any);
router.delete('/:goalId/targets/:targetId', manage, targetParams, controller.unlinkTarget.bind(controller) as any);

router.post('/:goalId/milestones', manage, goalParam, validate(createMilestoneSchema),
    controller.addMilestone.bind(controller) as any);
router.post('/:goalId/milestones/generate-quartiles', manage, goalParam, controller.generateQuartiles.bind(controller) as any);
router.patch('/:goalId/milestones/:milestoneId', member, milestoneParams, validate(updateMilestoneSchema),
    controller.updateMilestone.bind(controller) as any);
router.delete('/:goalId/milestones/:milestoneId', manage, milestoneParams, controller.removeMilestone.bind(controller) as any);

router.get('/:goalId/check-ins', member, goalParam, validate(checkInListQuerySchema, 'query'),
    controller.listCheckIns.bind(controller) as any);
router.post('/:goalId/check-ins', member, goalParam, validate(createCheckInSchema),
    controller.recordCheckIn.bind(controller) as any);
router.patch('/:goalId/check-ins/:checkInId', member, checkInParams, validate(updateCheckInSchema),
    controller.updateCheckIn.bind(controller) as any);
router.delete('/:goalId/check-ins/:checkInId', member, checkInParams, controller.deleteCheckIn.bind(controller) as any);

export default router;
