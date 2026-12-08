import PDFDocument from 'pdfkit';
import { join } from 'node:path';
import { DocumentInput } from './workforce.dto';
import { AppError } from '../../core/errors/AppError';
import QRCode from 'qrcode';
import { config } from '../../config';
import { day, today } from './workforce-access';

export const templates = [
    { id: 'formal', name: 'Formal Letterhead', usage: 'letters' },
    { id: 'clean', name: 'Clean Statement', usage: 'letters' },
    { id: 'classic', name: 'Classic Border', usage: 'awards' },
    { id: 'modern', name: 'Modern Brand', usage: 'awards' },
    { id: 'recognition', name: 'Recognition Seal', usage: 'awards' },
] as const;
export type DocumentSnapshot = {
    title: string;
    kind: string;
    language: string;
    template: string;
    font: string;
    accent: string;
    issuer: { name: string; address: string; contact: string };
    recipient: string;
    signatory: { name: string; title: string };
    paragraphs: string[];
    ruleVersion: string;
    eligibility: string;
    asOf: string;
    shareable: boolean;
    logoBase64?: string;
};
type Source = {
    startDate: Date | null;
    endDate: Date | null;
    country: string;
    region: string | null;
    legalEmployer: string;
    continuousFrom: Date | null;
    positions: { title: string; location: string; effectiveFrom: Date | null }[];
    worker: { name: string; address: string | null };
};
type Issuer = { issuerName: string; address: string; contact: string; businessNature: string };
const requireField = (condition: unknown, message: string) => {
    if (!condition) throw new AppError(message, 400, 'DOCUMENT_PARTICULARS_REQUIRED');
};
export function buildSnapshot(
    input: DocumentInput,
    source: Source,
    settings: Issuer,
    signatory: DocumentSnapshot['signatory'],
    requested = false,
    asOf = today(),
): DocumentSnapshot {
    const { kind } = input;
    requireField(
        input.originalAssetId || input.language.trim().toLowerCase() === 'english',
        'Generated documents currently use reviewed English wording. Upload a reviewed translated original for another language.',
    );
    requireField(
        source.startDate && source.positions.length,
        'Confirm the actual start date and position before issuing documents.',
    );
    requireField(
        source.startDate! <= new Date(asOf),
        'Documents cannot attest work that has not started.',
    );
    requireField(
        source.legalEmployer === settings.issuerName,
        'The legal employer differs from the configured issuer. Review the employer identity before issuing.',
    );
    const positions = source.positions.filter(
        (p): p is typeof p & { effectiveFrom: Date } => p.effectiveFrom !== null,
    );
    const current = positions.filter((p) => day(p.effectiveFrom) <= asOf).at(-1);
    requireField(current, 'Record a position effective on or before today.');
    const start = day(source.startDate!);
    const end = source.endDate ? day(source.endDate) : null;
    const factual = ['SERVICE', 'CONFIRMATION', 'SUMMARY'].includes(kind);
    if (factual)
        requireField(
            ['formal', 'clean'].includes(input.template),
            'Choose Formal Letterhead or Clean Statement for factual documents.',
        );
    if (kind === 'CONFIRMATION')
        requireField(
            !end,
            'Current employment confirmation is only available during a current engagement.',
        );
    if (kind !== 'SERVICE')
        requireField(
            !input.finalWages && !input.requestedReason,
            'Wages and requested termination reasons belong only in a private service certificate.',
        );
    if (factual)
        requireField(
            !input.wording,
            'Factual document wording is generated from verified records. Use a separate recommendation for evaluations.',
        );
    let ruleVersion = 'general-factual-2026-11-09';
    let eligibility = 'Based on confirmed work records';
    let paragraphs = [
        `${source.worker.name} ${end ? 'worked' : 'has worked'} with ${settings.issuerName} from ${start}${end ? ` to ${end}` : `, continuing as of ${asOf}`}.`,
        ...positions
            .filter((p) => day(p.effectiveFrom) <= (end || asOf))
            .map((p) => `From ${day(p.effectiveFrom)}: ${p.title}. Place of work: ${p.location}.`),
    ];
    if (kind === 'SERVICE' && !input.originalAssetId) {
        requireField(end, 'A service certificate requires a confirmed actual end date.');
        requireField(
            source.country !== 'TZ',
            source.region === 'ZANZIBAR'
                ? 'The Zanzibar statutory rule set is not available. Record an externally prepared certificate or issue a clearly labelled work summary.'
                : 'The Tanzania prescribed form has not been verified. Record an externally prepared certificate or issue a clearly labelled work summary.',
        );
        requireField(
            ['UG', 'KE', 'RW'].includes(source.country),
            'This country has no reviewed statutory certificate rule set. Use a factual work summary or an externally prepared certificate.',
        );
        ruleVersion = `${source.country}-service-2026-11-09`;
        if (source.country === 'UG') {
            requireField(
                requested,
                'Record the worker’s request for a Ugandan service certificate.',
            );
            requireField(
                source.worker.address && input.finalWages,
                'Ugandan service certificates require the worker address and final wages payable.',
            );
            paragraphs.push(
                `Worker address: ${source.worker.address}.`,
                `Nature of business: ${settings.businessNature}.`,
                `Continuous service: ${day(source.continuousFrom || source.startDate!)} to ${end}. Final capacity: ${current!.title}.`,
                `Wages payable at termination: ${input.finalWages}.`,
            );
            if (input.requestedReason)
                paragraphs.push(
                    `Reason included at the worker’s explicit request: ${input.requestedReason}.`,
                );
            eligibility = 'Requested certificate of service · Uganda section 60';
        } else {
            requireField(
                !input.finalWages && !input.requestedReason,
                'This service certificate excludes wages and termination commentary.',
            );
            if (source.country === 'KE') {
                const days =
                    Math.floor(
                        (source.endDate!.getTime() - source.startDate!.getTime()) / 86400000,
                    ) + 1;
                eligibility =
                    days >= 28
                        ? 'Certificate of service · Kenya section 51'
                        : 'Voluntary certificate · fewer than four consecutive weeks';
            } else {
                paragraphs = [
                    `${source.worker.name}: entry ${start}; exit ${end}.`,
                    ...positions.map((p) => `From ${day(p.effectiveFrom)}: ${p.title}.`),
                ];
                eligibility = 'Certificate of rendered services · Rwanda article 34';
            }
        }
    }
    if (input.originalAssetId) {
        requireField(
            kind === 'SERVICE' && end,
            'Externally prepared service certificates require a completed engagement.',
        );
        requireField(
            input.evidence,
            'Record the review of the externally prepared service certificate and applicable form.',
        );
        paragraphs = [
            'Externally prepared certificate of service. Download the preserved original for its complete particulars.',
        ];
        ruleVersion = 'externally-prepared-reviewed-original-2026-11-09';
        eligibility =
            'External original recorded; statutory form compliance is the issuer’s responsibility';
    }
    if (kind === 'TRAINING') {
        requireField(
            input.activity && input.eventDate && input.criteria && input.evidence && input.wording,
            'Training certificates require the activity, completion date, criteria, evidence and reviewed wording.',
        );
        requireField(input.eventDate! <= asOf, 'Completion date cannot be in the future.');
        paragraphs = [
            `${source.worker.name} completed ${input.activity} on ${input.eventDate}.`,
            `Completion criteria: ${input.criteria}`,
            input.wording!,
            'This document records the issuer’s completion review; it does not claim external accreditation.',
        ];
    }
    if (['APPRECIATION', 'RECOMMENDATION'].includes(kind)) {
        requireField(
            input.wording && input.evidence,
            'Provide the reviewed wording and supporting evidence for this recognition.',
        );
        if (kind === 'RECOMMENDATION')
            requireField(requested, 'Record the worker’s request before issuing a recommendation.');
        paragraphs = [input.wording!];
    }
    return {
        title:
            kind === 'SERVICE'
                ? source.country === 'RW'
                    ? 'Certificate of rendered services'
                    : 'Certificate of service'
                : kind === 'SUMMARY'
                  ? 'Factual work summary'
                  : kind === 'CONFIRMATION'
                    ? 'Current employment confirmation'
                    : input.title,
        kind,
        template: input.template,
        accent: input.accent,
        font: input.font,
        language: input.language,
        issuer: { name: settings.issuerName, address: settings.address, contact: settings.contact },
        recipient: source.worker.name,
        signatory,
        paragraphs,
        ruleVersion,
        eligibility,
        asOf: asOf,
        shareable: ['SUMMARY', 'TRAINING', 'APPRECIATION', 'RECOMMENDATION'].includes(kind),
    };
}

/** Preview and issued output share this renderer; original signed uploads never pass through it. */
export async function renderWorkforcePdf(
    snapshot: DocumentSnapshot,
    serial: string,
    issuedAt: string,
    verificationToken?: string,
): Promise<Buffer> {
    const verificationUrl = verificationToken
        ? `${config.APP_URL}/work-document#verify=${verificationToken}`
        : null;
    const qr = verificationUrl
        ? await QRCode.toBuffer(verificationUrl, {
              width: 180,
              margin: 1,
              errorCorrectionLevel: 'M',
          })
        : null;
    return new Promise((resolve, reject) => {
        const award = ['classic', 'modern', 'recognition'].includes(snapshot.template);
        const doc = new PDFDocument({
            size: 'A4',
            layout: award ? 'landscape' : 'portrait',
            margins: { top: 60, bottom: 70, left: 64, right: 64 },
            bufferPages: true,
            info: {
                Title: snapshot.title,
                Author: snapshot.issuer.name,
                CreationDate: new Date(issuedAt),
            },
        });
        const chunks: Buffer[] = [];
        doc.on('data', (chunk: Buffer) => chunks.push(chunk));
        doc.on('end', () => resolve(Buffer.concat(chunks)));
        doc.on('error', reject);
        try {
            doc.registerFont(
                'Regular',
                join(__dirname, '../entries/assets/LiberationSans-Regular.ttf'),
            );
            doc.registerFont('Bold', join(__dirname, '../entries/assets/LiberationSans-Bold.ttf'));
            doc.registerFont(
                'SerifBold',
                join(__dirname, '../entries/assets/LiberationSerif-Bold.ttf'),
            );
            const width = doc.page.width - 128;
            const frame = () => {
                if (snapshot.template === 'classic')
                    doc.rect(26, 26, doc.page.width - 52, doc.page.height - 52)
                        .lineWidth(2)
                        .strokeColor(snapshot.accent)
                        .stroke();
                if (snapshot.template === 'modern')
                    doc.rect(0, 0, 18, doc.page.height).fill(snapshot.accent);
                if (snapshot.template === 'recognition') {
                    doc.circle(doc.page.width - 64, 55, 18)
                        .lineWidth(2)
                        .strokeColor(snapshot.accent)
                        .stroke();
                    doc.circle(doc.page.width - 64, 55, 12)
                        .lineWidth(0.6)
                        .stroke();
                }
            };
            frame();
            doc.on('pageAdded', frame);
            if (snapshot.logoBase64) {
                doc.image(Buffer.from(snapshot.logoBase64, 'base64'), 64, 48, { fit: [80, 42] });
                doc.y = 102;
            }
            doc.font('Bold')
                .fontSize(16)
                .fillColor('#152737')
                .text(snapshot.issuer.name, { width });
            doc.font('Regular')
                .fontSize(9)
                .text(
                    [snapshot.issuer.address, snapshot.issuer.contact].filter(Boolean).join(' · '),
                    { width },
                );
            if (snapshot.template === 'formal') {
                const ruleY = doc.y + 12;
                doc.moveTo(64, ruleY)
                    .lineTo(doc.page.width - 64, ruleY)
                    .lineWidth(1.5)
                    .strokeColor(snapshot.accent)
                    .stroke();
            }
            doc.moveDown(1.8);
            doc.font(snapshot.font === 'serif' ? 'SerifBold' : 'Bold')
                .fontSize(award ? 26 : 20)
                .text(snapshot.title, { width, align: award ? 'center' : 'left' });
            doc.moveDown(0.7);
            if (award || ['RECOMMENDATION', 'CONTRACT'].includes(snapshot.kind))
                doc.font('Bold')
                    .fontSize(award ? 20 : 12)
                    .text(snapshot.recipient, { width, align: award ? 'center' : 'left' })
                    .moveDown();
            doc.font('Regular').fontSize(11);
            for (const paragraph of snapshot.paragraphs)
                doc.text(paragraph, { width, lineGap: 4 }).moveDown();
            if (doc.y > doc.page.height - (qr ? 265 : 170)) doc.addPage();
            doc.moveDown()
                .font('Bold')
                .fontSize(11)
                .text(snapshot.signatory.name)
                .font('Regular')
                .text(snapshot.signatory.title)
                .fontSize(9)
                .text(`Issued ${issuedAt.slice(0, 10)} · ${snapshot.language}`);
            if (qr && verificationUrl) {
                if (doc.y > doc.page.height - 185) doc.addPage();
                const qrY = doc.y + 12;
                doc.image(qr, 64, qrY, { width: 72, height: 72 });
                doc.font('Regular')
                    .fontSize(8)
                    .text(
                        'Scan to check issuer, serial and current status. Personal details require a separate worker-created share link.',
                        148,
                        qrY + 10,
                        { width: width - 84, link: verificationUrl },
                    );
            }
            const pages = doc.bufferedPageRange();
            for (let i = 0; i < pages.count; i++) {
                doc.switchToPage(i);
                // Footer text sits inside the reserved bottom margin. Prevent
                // PDFKit's text flow from creating a new page for each footer.
                const bottomMargin = doc.page.margins.bottom;
                doc.page.margins.bottom = 0;
                doc.font('Regular')
                    .fontSize(8)
                    .fillColor('#475569')
                    .text(`${serial} · ${i + 1}/${pages.count}`, 64, doc.page.height - 51, {
                        width,
                        lineBreak: false,
                    });
                if (verificationToken)
                    doc.fontSize(6).text(
                        `Status verification code: ${verificationToken}`,
                        64,
                        doc.page.height - 38,
                        { width, lineBreak: false },
                    );
                doc.page.margins.bottom = bottomMargin;
            }
            doc.end();
        } catch (error) {
            reject(error);
            doc.end();
        }
    });
}
