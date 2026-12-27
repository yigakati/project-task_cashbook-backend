/**
 * When a task is overdue, or due soon.
 *
 * A due date is a calendar day with no time, stored as that day at
 * 00:00:00.000Z. Comparing it with the current instant called a task due today
 * overdue from the first minute of the day. So the comparison is between days:
 * the due day against today's date where the workspace is.
 *
 *   overdue   due before today; a task due today still has all of today
 *   due soon  due today or tomorrow
 *
 * A finished task is neither, which is the caller's status filter to apply.
 */
import { WorkspaceClock, toDateColumn } from './workspace-clock';
import { DEFAULT_TIME_ZONE, isValidTimeZone } from './zones';

export interface TaskDueBounds {
    /** Overdue is strictly before this. */
    startOfToday: Date;
    startOfTomorrow: Date;
    /** Due soon runs from the start of today to here, inclusive. */
    endOfTomorrow: Date;
}

/**
 * The days that matter in `timeZone` at `now`, as stored due dates.
 *
 * An unusable zone falls back to the default instead of throwing: the deadline
 * scan covers every workspace at once, and one bad row must not stop it.
 */
export function taskDueBounds(timeZone: string | null | undefined, now = new Date()): TaskDueBounds {
    const clock = new WorkspaceClock({
        timezone: timeZone && isValidTimeZone(timeZone) ? timeZone : DEFAULT_TIME_ZONE,
        dayBoundaryMinutes: 0,
    });
    const today = clock.localDate(now);
    return {
        startOfToday: toDateColumn(today),
        startOfTomorrow: toDateColumn(clock.addLocalDays(today, 1)),
        endOfTomorrow: new Date(toDateColumn(clock.addLocalDays(today, 2)).getTime() - 1),
    };
}
