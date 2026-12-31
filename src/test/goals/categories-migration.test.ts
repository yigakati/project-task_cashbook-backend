import { afterEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { testPrisma as db } from '../setup';

const schemas: string[] = [];
afterEach(async () => {
    for (const schema of schemas.splice(0)) await db.$executeRawUnsafe(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
});

/** Feed SQL over stdin; credentials never appear in command arguments/logs. */
async function sql(schema: string, source: string): Promise<void> {
    const url = new URL(process.env.DATABASE_URL!);
    const env = {
        ...process.env,
        PGHOST: url.hostname,
        PGPORT: url.port || '5432',
        PGUSER: decodeURIComponent(url.username),
        PGPASSWORD: decodeURIComponent(url.password),
        PGDATABASE: decodeURIComponent(url.pathname.slice(1)),
    };
    return new Promise((resolve, reject) => {
        const child = spawn('psql', ['-X', '-q', '-v', 'ON_ERROR_STOP=1'], { env, stdio: ['pipe', 'pipe', 'pipe'] });
        let errors = '';
        child.stdout.resume();
        child.stderr.on('data', (chunk) => { errors += chunk.toString(); });
        child.on('error', reject);
        child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(errors))));
        child.stdin.end(`SET search_path TO "${schema}", public;\n${source}`);
    });
}

/** The goals table exactly as 0046 made it, in a schema of its own. */
async function before(): Promise<string> {
    const schema = `goal_categories_${randomUUID().replace(/-/g, '')}`;
    schemas.push(schema);
    await db.$executeRawUnsafe(`CREATE SCHEMA "${schema}"`);
    const old = await readFile('prisma/migrations/0046_goals/migration.sql', 'utf8');
    await sql(schema, [...old.match(/^CREATE TYPE .*;$/gm)!, old.match(/CREATE TABLE "goals" \([\s\S]*?\n\);/)![0]].join('\n'));
    return schema;
}
const upgrade = async (schema: string) =>
    sql(schema, await readFile('prisma/migrations/0047_goal_custom_categories/migration.sql', 'utf8'));

type Row = Record<string, unknown> & { title: string; category: string };
const rowsIn = async (schema: string) => (await db.$queryRawUnsafe<Array<{ goal: Row }>>(
    `SELECT to_jsonb(g) AS goal FROM "${schema}".goals g ORDER BY title`,
)).map(({ goal }) => goal);
const insert = (schema: string, title: string, category?: string) => sql(schema, `
    INSERT INTO goals (id, workspace_id, title, ${category ? 'category, ' : ''}tracking_mode, start_date, created_by_id, updated_at)
    VALUES ('${randomUUID()}', '${randomUUID()}', '${title}', ${category ? `'${category}', ` : ''}'MILESTONE', '2026-01-01', '${randomUUID()}', now());
`);

const NAMES = {
    SAVINGS: 'Savings', PURCHASE: 'Purchase', BUSINESS: 'Business', HEALTH: 'Health',
    LEARNING: 'Learning', PERSONAL: 'Personal', CUSTOM: 'Other',
};

describe('custom goal categories migration', () => {
    it('gives every goal its category in words, and changes nothing else about it', async () => {
        const schema = await before();
        for (const old of Object.keys(NAMES)) await insert(schema, `Was ${old}`, old);
        await insert(schema, 'Was never given one');
        const old = await rowsIn(schema);
        expect(old).toHaveLength(8);

        await upgrade(schema);
        expect(await rowsIn(schema)).toEqual(old.map((goal) => ({ ...goal, category: NAMES[goal.category as keyof typeof NAMES] })));
    });

    it('leaves a column for any words up to 60 characters, "Other" when there are none', async () => {
        const schema = await before();
        await upgrade(schema); // with no goals yet
        await insert(schema, 'Plot', 'Real Estate');
        await insert(schema, 'Something');
        await insert(schema, 'Wordy', 'x'.repeat(60));
        expect((await rowsIn(schema)).map(({ category }) => category)).toEqual(['Real Estate', 'Other', 'x'.repeat(60)]);
        await expect(insert(schema, 'Too wordy', 'x'.repeat(61))).rejects.toThrow('value too long');
        await expect(sql(schema, 'UPDATE goals SET category = NULL;')).rejects.toThrow('not-null');

        expect(await db.$queryRawUnsafe(`
            SELECT to_regtype('"${schema}"."GoalCategory"')::text AS type,
                (SELECT indexdef FROM pg_indexes WHERE schemaname = '${schema}' AND indexname = 'goals_workspace_id_lower_category_idx') AS index
        `)).toEqual([{ type: null, index: expect.stringMatching(/\(workspace_id, lower\(\(category\)::text\)\)$/) }]);
    });
});
