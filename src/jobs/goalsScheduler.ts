/**
 * Notices goals their targets have carried to 100%, and deadlines coming up.
 *
 * Hourly, like the targets scheduler beside it, and safe on every replica:
 * each piece of news is claimed with a conditional update before it is sent.
 * Behind-pace alerts and reminders to record belong to the target and stay
 * with its scheduler.
 */
import { container } from 'tsyringe';
import { GoalsService } from '../modules/goals/goals.service';
import { logger } from '../utils/logger';

const INTERVAL_MS = 60 * 60 * 1000;

async function run(): Promise<void> {
    try {
        const { achieved, deadlineSoon } = await container.resolve(GoalsService).processScheduled();
        if (achieved > 0 || deadlineSoon > 0) logger.info('[Goals] Scheduled pass', { achieved, deadlineSoon });
    } catch (error) {
        logger.error('[Goals] Scheduled pass failed', { error: (error as Error).message });
    }
}

export function startGoalsScheduler(): NodeJS.Timeout {
    logger.info('[Goals] Starting goals scheduler (interval: 60 min)');
    void run();
    return setInterval(run, INTERVAL_MS);
}
