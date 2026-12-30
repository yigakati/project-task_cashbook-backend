import { injectable } from 'tsyringe';
import { Response, NextFunction } from 'express';
import { StatusCodes } from 'http-status-codes';
import { GoalsService } from './goals.service';
import { Viewer } from '../targets/targets.service';
import { AuthenticatedRequest } from '../../core/types';

const viewer = (req: AuthenticatedRequest): Viewer => ({
    userId: req.user.userId,
    role: req.workspaceRole,
});
const param = (req: AuthenticatedRequest, name: string) => req.params[name] as string;

@injectable()
export class GoalsController {
    constructor(private service: GoalsService) { }

    async list(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const result = await this.service.list(param(req, 'workspaceId'), viewer(req), req.query as never);
            res.status(StatusCodes.OK).json({ success: true, message: 'Goals retrieved', ...result });
        } catch (error) { next(error); }
    }

    async get(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.get(param(req, 'workspaceId'), param(req, 'goalId'), viewer(req));
            res.status(StatusCodes.OK).json({ success: true, message: 'Goal retrieved', data });
        } catch (error) { next(error); }
    }

    async create(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.create(param(req, 'workspaceId'), viewer(req), req.body);
            res.status(StatusCodes.CREATED).json({ success: true, message: 'Goal created', data });
        } catch (error) { next(error); }
    }

    async update(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.update(param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.body);
            res.status(StatusCodes.OK).json({ success: true, message: 'Goal updated', data });
        } catch (error) { next(error); }
    }

    async archive(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.archive(
                param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.body.linkedTargetsAction,
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Goal archived', data });
        } catch (error) { next(error); }
    }

    async restore(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.restore(
                param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.body.restoreLinkedTargets,
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Goal restored', data });
        } catch (error) { next(error); }
    }

    async remove(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            await this.service.remove(
                param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.body.linkedTargetsAction,
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Goal deleted' });
        } catch (error) { next(error); }
    }

    async addTarget(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.addTarget(param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.body);
            res.status(StatusCodes.CREATED).json({ success: true, message: 'Target added to the goal', data });
        } catch (error) { next(error); }
    }

    async unlinkTarget(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.unlinkTarget(
                param(req, 'workspaceId'), param(req, 'goalId'), param(req, 'targetId'), viewer(req),
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Target unlinked', data });
        } catch (error) { next(error); }
    }

    async addMilestone(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.addMilestone(param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.body);
            res.status(StatusCodes.CREATED).json({ success: true, message: 'Step added', data });
        } catch (error) { next(error); }
    }

    async generateQuartiles(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.generateQuartiles(param(req, 'workspaceId'), param(req, 'goalId'), viewer(req));
            res.status(StatusCodes.OK).json({ success: true, message: 'Checkpoints ready', data });
        } catch (error) { next(error); }
    }

    async updateMilestone(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.updateMilestone(
                param(req, 'workspaceId'), param(req, 'goalId'), param(req, 'milestoneId'), viewer(req), req.body,
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Step updated', data });
        } catch (error) { next(error); }
    }

    async removeMilestone(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            await this.service.removeMilestone(
                param(req, 'workspaceId'), param(req, 'goalId'), param(req, 'milestoneId'), viewer(req),
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Step deleted' });
        } catch (error) { next(error); }
    }

    async listCheckIns(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const result = await this.service.listCheckIns(
                param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.query as never,
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Check-ins retrieved', ...result });
        } catch (error) { next(error); }
    }

    async recordCheckIn(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.recordCheckIn(param(req, 'workspaceId'), param(req, 'goalId'), viewer(req), req.body);
            res.status(StatusCodes.CREATED).json({ success: true, message: 'Check-in recorded', data });
        } catch (error) { next(error); }
    }

    async updateCheckIn(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            const data = await this.service.updateCheckIn(
                param(req, 'workspaceId'), param(req, 'goalId'), param(req, 'checkInId'), viewer(req), req.body,
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Check-in updated', data });
        } catch (error) { next(error); }
    }

    async deleteCheckIn(req: AuthenticatedRequest, res: Response, next: NextFunction) {
        try {
            await this.service.deleteCheckIn(
                param(req, 'workspaceId'), param(req, 'goalId'), param(req, 'checkInId'), viewer(req),
            );
            res.status(StatusCodes.OK).json({ success: true, message: 'Check-in deleted' });
        } catch (error) { next(error); }
    }
}
