/**
 * Task deadlines are days, not instants. The bug this pins: a task due today
 * was called overdue from the first minute of the day.
 */
import { describe, expect, it } from 'vitest';
import { taskDueBounds } from './task-due';

const due = (day: string) => new Date(`${day}T00:00:00.000Z`);
const overdue = (day: string, zone: string, now: string) =>
    due(day) < taskDueBounds(zone, new Date(now)).startOfToday;
const dueSoon = (day: string, zone: string, now: string) => {
    const { startOfToday, endOfTomorrow } = taskDueBounds(zone, new Date(now));
    return due(day) >= startOfToday && due(day) <= endOfTomorrow;
};

describe('a task due 25 December', () => {
    // First and last minute of 25 December in each place.
    const days: Array<[string, string, string]> = [
        ['Africa/Kampala', '2026-12-24T21:00:00Z', '2026-12-25T20:59:59.999Z'],
        ['UTC', '2026-12-25T00:00:00Z', '2026-12-25T23:59:59.999Z'],
        ['America/New_York', '2026-12-25T05:00:00Z', '2026-12-26T04:59:59.999Z'],
    ];

    it.each(days)('has all of the 25th in %s, and is overdue the moment it ends', (zone, first, last) => {
        for (const now of [first, last]) {
            expect(overdue('2026-12-25', zone, now), now).toBe(false);
            expect(dueSoon('2026-12-25', zone, now), now).toBe(true);
        }
        const next = new Date(new Date(last).getTime() + 1).toISOString();
        expect(overdue('2026-12-25', zone, next)).toBe(true);
        expect(dueSoon('2026-12-25', zone, next)).toBe(false);
    });

    it('is judged by the day where the workspace is, not by the UTC day', () => {
        // 26 December in Kampala, still the 25th in New York.
        const now = '2026-12-25T22:00:00Z';
        expect(overdue('2026-12-25', 'Africa/Kampala', now)).toBe(true);
        expect(overdue('2026-12-25', 'America/New_York', now)).toBe(false);
    });
});

describe('due soon', () => {
    it('covers today and tomorrow, and nothing either side', () => {
        const now = '2026-12-25T09:00:00Z';
        const soon = ['2026-12-24', '2026-12-25', '2026-12-26', '2026-12-27'].map((day) =>
            dueSoon(day, 'Africa/Kampala', now),
        );
        expect(soon).toEqual([false, true, true, false]);
    });

    it('includes a due date saved with a time of day, as the API still allows', () => {
        const { endOfTomorrow } = taskDueBounds('Africa/Kampala', new Date('2026-12-25T09:00:00Z'));
        expect(endOfTomorrow.toISOString()).toBe('2026-12-26T23:59:59.999Z');
    });
});

describe('calendar edges', () => {
    it('counts days, not 24-hour steps, when the clocks change', () => {
        // 1 November 2026 is 25 hours long in New York.
        const bounds = taskDueBounds('America/New_York', new Date('2026-11-01T04:30:00Z'));
        expect(bounds.startOfToday.toISOString()).toBe('2026-11-01T00:00:00.000Z');
        expect(bounds.startOfTomorrow.toISOString()).toBe('2026-11-02T00:00:00.000Z');
    });

    it('crosses the year end', () => {
        const bounds = taskDueBounds('Africa/Kampala', new Date('2026-12-31T21:30:00Z'));
        expect(bounds.startOfToday.toISOString()).toBe('2027-01-01T00:00:00.000Z');
    });

    it.each([null, undefined, '', 'Not/AZone', 'EST'])('uses the default zone for %s', (zone) => {
        const now = new Date('2026-12-25T21:30:00Z');
        expect(taskDueBounds(zone, now)).toEqual(taskDueBounds('Africa/Kampala', now));
    });
});
