import { afterEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { testPrisma as db } from '../setup';

const schemas: string[] = [];
afterEach(async () => {
    for (const schema of schemas.splice(0))
        await db.$executeRawUnsafe(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
});
async function sql(schema: string, source: string) {
    const url = new URL(process.env.DATABASE_URL!);
    await new Promise<void>((resolve, reject) => {
        const child = spawn('psql', ['-X', '-q', '-v', 'ON_ERROR_STOP=1'], {
            env: {
                ...process.env,
                PGHOST: url.hostname,
                PGPORT: url.port || '5432',
                PGUSER: decodeURIComponent(url.username),
                PGPASSWORD: decodeURIComponent(url.password),
                PGDATABASE: decodeURIComponent(url.pathname.slice(1)),
            },
            stdio: ['pipe', 'pipe', 'pipe'],
        });
        let error = '';
        child.stdout.resume();
        child.stderr.on('data', (data) => {
            error += data;
        });
        child.on('error', reject);
        child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(error))));
        child.stdin.end(`SET search_path TO "${schema}", public;\n${source}`);
    });
}
describe('workforce migration', () => {
    it.each([false, true])(
        'preserves existing accounts, access, attachments and balances (populated=%s)',
        async (populated) => {
            const schema = `workforce_migration_${randomUUID().replace(/-/g, '')}`;
            schemas.push(schema);
            await db.$executeRawUnsafe(`CREATE SCHEMA "${schema}"`);
            const user = randomUUID(),
                workspace = randomUUID(),
                attachment = randomUUID();
            await sql(
                schema,
                `
            CREATE TYPE "NotificationType" AS ENUM ('GENERAL');
            CREATE TYPE "NotificationEntityType" AS ENUM ('WORKSPACE');
            CREATE TABLE users (id UUID PRIMARY KEY);
            CREATE TABLE workspaces (id UUID PRIMARY KEY);
            CREATE TABLE workspace_members (id UUID PRIMARY KEY, workspace_id UUID REFERENCES workspaces(id), user_id UUID REFERENCES users(id));
            CREATE TABLE financial_history (id UUID PRIMARY KEY, workspace_id UUID REFERENCES workspaces(id), amount NUMERIC(20,4));
            CREATE TABLE attachments (id UUID PRIMARY KEY, workspace_id UUID REFERENCES workspaces(id), cashbook_id UUID, task_id UUID, task_report_id UUID, expense_claim_id UUID, housing_unit_id UUID,
                CONSTRAINT attachments_exactly_one_owner CHECK (num_nonnulls(cashbook_id, task_id, task_report_id, expense_claim_id, housing_unit_id) = 1));
            ${populated ? `INSERT INTO users VALUES ('${user}'); INSERT INTO workspaces VALUES ('${workspace}'); INSERT INTO workspace_members VALUES ('${randomUUID()}', '${workspace}', '${user}'); INSERT INTO financial_history VALUES ('${randomUUID()}', '${workspace}', 123.125); INSERT INTO attachments(id, workspace_id, cashbook_id) VALUES ('${attachment}', '${workspace}', '${randomUUID()}');` : ''}
        `,
            );
            await sql(
                schema,
                await readFile('prisma/migrations/0042_workforce_documents/migration.sql', 'utf8'),
            );
            expect(
                await db.$queryRawUnsafe(`SELECT amount::text FROM "${schema}".financial_history`),
            ).toEqual(populated ? [{ amount: '123.1250' }] : []);
            expect(await db.$queryRawUnsafe(`SELECT id FROM "${schema}".attachments`)).toEqual(
                populated ? [{ id: attachment }] : [],
            );
            expect(
                await db.$queryRawUnsafe(
                    `SELECT count(*)::int AS count FROM "${schema}".worker_profiles`,
                ),
            ).toEqual([{ count: 0 }]);
            expect(
                await db.$queryRawUnsafe(
                    `SELECT count(*)::int AS count FROM "${schema}".workspace_members`,
                ),
            ).toEqual([{ count: populated ? 1 : 0 }]);
        },
    );
});
