import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createServer, Server } from 'node:net';
import {
    buildSnapshot,
    renderWorkforcePdf,
    DocumentSnapshot,
} from '../../modules/workforce/workforce-document';
import { documentSchema } from '../../modules/workforce/workforce.dto';
import {
    inspectWorkforceFile,
    scanWorkforceFile,
} from '../../modules/workforce/workforce-assets.service';
import { randomUUID } from 'node:crypto';

const source = {
    startDate: new Date('2026-01-01'),
    endDate: new Date('2026-01-28'),
    country: 'KE',
    region: null,
    legalEmployer: 'Sample business',
    continuousFrom: null,
    positions: [{ title: 'Cashier', location: 'Nairobi', effectiveFrom: new Date('2026-01-01') }],
    worker: { name: 'Amina', address: 'Private address' },
};
const issuer = {
    issuerName: 'Sample business',
    address: 'Postal address',
    contact: 'Business contact',
    businessNature: 'Retail',
};
const signatory = { name: 'Director', title: 'Employer representative' };
const input = () =>
    documentSchema.parse({
        engagementId: randomUUID(),
        kind: 'SERVICE',
        template: 'formal',
        language: 'English',
        title: 'Certificate',
    });
let scanner: Server | undefined;
const previousPort = process.env.WORKFORCE_CLAMD_PORT;
afterEach(async () => {
    if (scanner) {
        await new Promise<void>((r) => scanner!.close(() => r()));
        scanner = undefined;
    }
    if (previousPort === undefined) delete process.env.WORKFORCE_CLAMD_PORT;
    else process.env.WORKFORCE_CLAMD_PORT = previousPort;
});
async function fakeScanner(reply: string, receive?: (buffer: Buffer) => void) {
    scanner = createServer((socket) => {
        let pending = Buffer.alloc(0);
        let started = false;
        const parts: Buffer[] = [];
        socket.on('data', (chunk) => {
            pending = Buffer.concat([pending, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
            if (!started) {
                if (pending.length < 10) return;
                expect(pending.subarray(0, 10).toString()).toBe('zINSTREAM\0');
                pending = pending.subarray(10);
                started = true;
            }
            while (pending.length >= 4) {
                const size = pending.readUInt32BE();
                if (pending.length < size + 4) return;
                if (!size) {
                    receive?.(Buffer.concat(parts));
                    socket.end(reply);
                    return;
                }
                parts.push(pending.subarray(4, size + 4));
                pending = pending.subarray(size + 4);
            }
        });
    });
    await new Promise<void>((resolve) => scanner!.listen(0, '127.0.0.1', resolve));
    process.env.WORKFORCE_CLAMD_PORT = String((scanner.address() as { port: number }).port);
}

describe('country-specific document rules', () => {
    it('distinguishes the Kenya 28-day threshold without blocking voluntary certificates', () => {
        expect(buildSnapshot(input(), source, issuer, signatory).eligibility).toContain(
            'section 51',
        );
        expect(
            buildSnapshot(
                input(),
                { ...source, endDate: new Date('2026-01-27') },
                issuer,
                signatory,
            ).eligibility,
        ).toContain('Voluntary');
    });
    it('restricts Rwanda content to dates and positions', () => {
        const result = buildSnapshot(input(), { ...source, country: 'RW' }, issuer, signatory);
        expect(result.paragraphs).toEqual([
            'Amina: entry 2026-01-01; exit 2026-01-28.',
            'From 2026-01-01: Cashier.',
        ]);
        expect(() =>
            buildSnapshot(
                { ...input(), finalWages: 'Secret wages' },
                { ...source, country: 'RW' },
                issuer,
                signatory,
            ),
        ).toThrow('excludes wages');
    });
    it.each(['MAINLAND', 'ZANZIBAR'])(
        'does not claim a generated statutory form for Tanzania %s',
        (region) => {
            expect(() =>
                buildSnapshot(input(), { ...source, country: 'TZ', region }, issuer, signatory),
            ).toThrow(/prescribed form|Zanzibar/);
            const recorded = buildSnapshot(
                {
                    ...input(),
                    originalAssetId: randomUUID(),
                    evidence: 'Reviewed prescribed form and complete particulars',
                    language: 'Kiswahili',
                },
                { ...source, country: 'TZ', region },
                issuer,
                signatory,
            );
            expect(recorded.shareable).toBe(false);
            expect(recorded.ruleVersion).toContain('externally-prepared');
        },
    );
    it('requires factual review and prevents inappropriate content and future completion claims', () => {
        expect(() =>
            buildSnapshot({ ...input(), wording: 'Excellent employee' }, source, issuer, signatory),
        ).toThrow('separate recommendation');
        expect(() =>
            buildSnapshot({ ...input(), template: 'classic' }, source, issuer, signatory),
        ).toThrow('Formal Letterhead');
        expect(() =>
            buildSnapshot({ ...input(), kind: 'CONFIRMATION' }, source, issuer, signatory),
        ).toThrow('current engagement');
        expect(() =>
            buildSnapshot(
                {
                    ...input(),
                    kind: 'TRAINING',
                    template: 'classic',
                    eventDate: '2099-01-01',
                    activity: 'Safety',
                    criteria: 'Passed exam',
                    evidence: 'Reviewed',
                    wording: 'Completed',
                },
                source,
                issuer,
                signatory,
            ),
        ).toThrow('future');
        expect(() =>
            buildSnapshot(
                {
                    ...input(),
                    kind: 'RECOMMENDATION',
                    wording: 'Reviewed reference',
                    evidence: 'Specific work examples',
                },
                source,
                issuer,
                signatory,
            ),
        ).toThrow('worker’s request');
    });
    it('does not mislabel untranslated generated text', () => {
        expect(() =>
            buildSnapshot({ ...input(), language: 'French' }, source, issuer, signatory),
        ).toThrow('reviewed English');
    });
});

describe('original file inspection and malware scanning', () => {
    it('inspects valid PDFs and rejects malformed, unsupported or oversized uploads', async () => {
        const snapshot = buildSnapshot(input(), source, issuer, signatory);
        const buffer = await renderWorkforcePdf(snapshot, 'TEST-SERIAL', '2026-11-09T12:00:00Z');
        expect(await inspectWorkforceFile(buffer)).toBe('application/pdf');
        await expect(inspectWorkforceFile(Buffer.from('%PDF-corrupt'))).rejects.toMatchObject({
            code: 'INVALID_PDF',
        });
        await expect(
            inspectWorkforceFile(Buffer.from('<script>bad</script>')),
        ).rejects.toMatchObject({ code: 'INVALID_DOCUMENT' });
        await expect(inspectWorkforceFile(Buffer.alloc(11 * 1024 * 1024))).rejects.toMatchObject({
            code: 'INVALID_DOCUMENT',
        });
    });
    it('streams original bytes unchanged to the scanner', async () => {
        const buffer = Buffer.alloc(160000, 17);
        let received: Buffer | undefined;
        await fakeScanner('stream: OK\0', (bytes) => {
            received = bytes;
        });
        await scanWorkforceFile(buffer);
        expect(received).toEqual(buffer);
    });
    it('fails closed for malware and scanner errors', async () => {
        await fakeScanner('stream: Eicar-Test-Signature FOUND\0');
        await expect(scanWorkforceFile(Buffer.from('test'))).rejects.toMatchObject({
            code: 'UNSAFE_DOCUMENT',
        });
    });
    it('rejects a scanner response that did not finish inspection', async () => {
        await fakeScanner('INSTREAM size limit exceeded. ERROR\0');
        await expect(scanWorkforceFile(Buffer.from('test'))).rejects.toMatchObject({
            code: 'SCANNER_UNAVAILABLE',
        });
    });
});

describe('all document layouts', () => {
    it.each(['formal', 'clean', 'classic', 'modern', 'recognition'] as const)(
        'renders and inspects the %s layout including long text',
        async (template) => {
            const snapshot: DocumentSnapshot = {
                title:
                    template === 'formal' || template === 'clean'
                        ? 'Factual work summary'
                        : 'Certificate of appreciation',
                kind: 'APPRECIATION',
                language: 'English',
                template,
                font: 'serif',
                accent: '#174c66',
                issuer: {
                    name: 'Example Business Ltd',
                    address: 'Kampala, Uganda',
                    contact: 'office@example.com · +256 700 000 000',
                },
                recipient: 'Amina Nakato',
                signatory: { name: 'Alex Kato', title: 'Managing Director' },
                paragraphs: [
                    'Presented to Amina Nakato in recognition of her contribution to the customer service programme.',
                    'The business recognizes the care, diligence and teamwork demonstrated during the programme completed on 31 August 2026.',
                ],
                ruleVersion: 'test',
                eligibility: 'Reviewed contribution',
                asOf: '2026-11-09',
                shareable: true,
            };
            const buffer = await renderWorkforcePdf(
                snapshot,
                'WF-SAMPLE-001',
                '2026-11-09T10:00:00Z',
                'a'.repeat(64),
            );
            expect(await inspectWorkforceFile(buffer)).toBe('application/pdf');
            const fs = await import('node:fs/promises');
            const { execFile } = await import('node:child_process');
            const { promisify } = await import('node:util');
            const dir = await fs.mkdtemp('/tmp/workforce-page-test-');
            try {
                await fs.writeFile(`${dir}/sample.pdf`, buffer);
                const { stdout } = await promisify(execFile)('pdfinfo', [`${dir}/sample.pdf`]);
                expect(stdout).toMatch(/^Pages:\s+1$/m);
                const text = await promisify(execFile)('pdftotext', [`${dir}/sample.pdf`, '-']);
                expect(text.stdout).toContain('WF-SAMPLE-001');
                expect(text.stdout).toContain('Status verification code:');
            } finally {
                await fs.rm(dir, { recursive: true, force: true });
            }
            const long = await renderWorkforcePdf(
                {
                    ...snapshot,
                    recipient: 'Amina '.repeat(25),
                    paragraphs: Array.from(
                        { length: 18 },
                        (_, n) =>
                            `Section ${n + 1}. ${'Reviewed work and contribution with clear factual evidence. '.repeat(12)}`,
                    ),
                },
                'WF-LONG-SAMPLE',
                '2026-11-09T10:00:00Z',
                'b'.repeat(64),
            );
            expect(await inspectWorkforceFile(long)).toBe('application/pdf');
            if (process.env.WORKFORCE_PDF_QA === '1') {
                const fs = await import('node:fs/promises');
                await fs.mkdir('/tmp/workforce-pdf-qa', { recursive: true });
                await fs.writeFile(`/tmp/workforce-pdf-qa/${template}.pdf`, buffer);
                await fs.writeFile(`/tmp/workforce-pdf-qa/${template}-long.pdf`, long);
            }
        },
    );
});
