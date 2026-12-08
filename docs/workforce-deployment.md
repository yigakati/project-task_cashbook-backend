# Workforce records, contracts and certificates

## Release and configuration

Deploy migration `0042_workforce_documents`, then the backend, then the frontend.
Migrations through `0042_invoice_artwork` are unchanged. The migration is additive: existing members,
financial data and attachments retain their identities. It deliberately creates no
employment history from workspace invitations or membership dates.

Use the existing PostgreSQL, private object storage and `APP_URL` configuration.
`APP_URL` must be the public frontend origin: generated QR status links use it.
Install Poppler (`pdfinfo`); the backend Docker image includes `poppler-utils`.

External uploads require a reachable ClamAV daemon configured with
`WORKFORCE_CLAMD_HOST` and `WORKFORCE_CLAMD_PORT` (default port 3310). Run it on a
private network, update its signatures regularly, and configure its stream limit
for at least 10 MB. An unavailable scanner refuses new uploads with an actionable
503; no unscanned file is released. Never expose the unauthenticated ClamAV TCP
port publicly. Generated PDFs do not depend on ClamAV.

Document preparation uses a derived `JWT_REFRESH_SECRET` key to encrypt the
pending verification capability. Drain PREPARING documents before rotating this
secret. Issued documents retain only its hash and are unaffected by later secret
rotation. A bounded scheduler retries interrupted preparations, and the record
screen offers manual retry. On deployment, monitor PREPARING/FAILED documents and
scanner/storage failures. No workforce jobs send external email automatically.

## Business workflow

1. Open **Team → Worker records**. Adding a worker grants no workspace access;
   existing collaborators are not automatically employees.
2. Configure **Workforce issuer & templates** with the actual legal employer,
   business address/contact, named authorized signatories, and a reviewed retention
   basis/date. Business identity initially prefills from the workspace profile.
   The invoice logo is optional and its bytes are frozen when a document is issued.
3. Add the worker's engagement, country/region, actual dates, position/location and
   attendance policy. An unknown legacy start stays unconfirmed until reviewed.
   Rehires use new engagements. Actual end and access removal are separate actions.
4. Create structured contracts or attach existing originals, using saved business
   clauses where appropriate. Issue a revision to release it privately. Each issued
   structured PDF, issuer snapshot and original is retained; edits create a later
   revision. Externally signed copies keep their original bytes and SHA-256 hash.
   Acknowledgement records receipt or refusal only; it is not electronic signing.
5. Prepare a factual document or award, review its contents, and issue. Documents
   carry a serial, rule/template version, immutable PDF and hash. Corrections use
   replacement documents; revocation preserves history and notifies the worker.
6. A verified person may accept a seven-day account-link invitation. The private
   **Profile → Work history & documents** library remains available after workspace
   removal. Sharing is off by default. Only approved summaries, awards and
   recommendations receive optional expiring (1–90 day) share links.

Worker, engagement and contract create requests accept `operationId`; the UI
retains the original key/payload during uncertain retries. Document issuance
requires it and a matching `previewHash`. An altered reuse is a 409. Retention
removal leaves operation tombstones so old requests cannot recreate deleted data.
Private drafts are held in memory, not browser persistent storage. Keep the page
open during an interrupted save; after reopening, inspect the worker history
before deliberately creating another record. Version conflicts require reload
and review. Issued/preparing document records survive browser closure.

Batch awards select up to 50 named recipients with a separate engagement, review,
serial and operation ID for each. Retry skips completed recipients. Starting a
new selection clears the prior selection. Uncertain outcomes must be recovered
before abandoning the batch; failed rows can be deliberately prepared again.

## Country and document boundaries

Generated documents currently use English. A reviewed externally prepared service
original may use the worker's understood language; its bytes remain unchanged.
Country selection describes entered employment facts and does not decide legal
classification or calculate statutory entitlements.

- **Uganda:** generated service certificates require completed work and a recorded
  worker request, employer/worker addresses, business nature, final position,
  continuous-service information and final wages. A termination reason is included
  only with the matching explicit worker request. These copies remain private.
- **Kenya:** certificates distinguish the 28-inclusive-day threshold from shorter
  voluntary service certificates. Performance opinions stay out of factual copies.
- **Rwanda:** service content is restricted to dates and work/positions. Requests
  and follow-up dates are recorded; a reminder does not extend the duty to issue.
- **Tanzania:** region is required. The Mainland prescribed certificate form was
  not verified in the research, and Zanzibar's rule set is unavailable. Generated
  statutory certificates are therefore blocked. Record a reviewed externally
  prepared original, or use a clearly labeled factual summary/award.
- Other countries can store contracts/work history and issue factual summaries or
  discretionary awards; statutory generation requires a reviewed rule set.

Business contract templates are reviewed text, not jurisdiction-certified legal
forms. There is no signing-provider integration, accredited-qualification claim,
public worker directory, rating, blacklist, payroll or automated termination.
Five built-in layouts and constrained appearance presets support readable print
output. A freeform HTML/canvas editor and collective team display certificates
are outside this version; batch awards issue individual records.

## Access, retention and operations

Owners/admins configure issuer settings and retention controls. HR manages offline
workers and ordinary members; records linked to an owner, administrator or other
privileged role require an owner/admin. Finance and general management permissions
alone do not open confidential HR data. Self-access always checks the linked
identity, including downloads, shares and acknowledgements.

Contracts, private service details and evidence use existing storage quotas and
private downloads. Generic storage lists omit HR filenames/metadata. Exports
contain a worker record JSON plus original files, without verification capabilities.
An owner/admin can permanently remove a record only after all engagements have
ended, the retention review date is due, and no legal hold applies, with a matching
full-name confirmation. The UI asks for an export first. No retention scheduler
silently deletes records. Retention basis/date is a workspace policy in this
release: explicitly record the applicable country/document obligations in it and
review each worker's case before deletion; category-specific policy automation is
not implemented.

Account-link correction revokes pending invitations and shares without deleting
history or membership. Scheduling account deletion immediately revokes existing
shares; cancellation does not restore them. Workforce legal hold blocks owned
workspace purge. Workers' records held by another employer follow that business's
reviewed retention obligations, not automatic deletion with the worker's account.
Object cleanup has a 24-hour orphan grace period to protect uploads in flight.

Verification URLs keep tokens in fragments and send them in POST bodies. The public
page has no account providers/analytics, no-store/noindex/no-referrer headers, and
a restrictive CSP. Production hosting must preserve those headers (Vercel settings
are included). If overriding `VITE_API_BASE_URL` to another origin, update the
verification page's `connect-src` to that exact trusted API origin. The default
same-origin API proxy needs no CSP change. Status verification exposes issuer,
serial, type, hash and status; personal content requires a separate active share.
A record match is an issuer assertion, not independent proof of employer legitimacy.

## Verification

Run tests with one worker on constrained machines. Test tooling also uses `psql`,
Poppler (`pdfinfo`, `pdftotext`) and `unzip` to validate migration, PDF and export files:

```sh
# Backend
npx vitest run --maxWorkers=1 --minWorkers=1 --no-file-parallelism
npm run build
npx prisma validate
npm run format:workforce:check

# Frontend, in its repository
npx vitest run --maxWorkers=1 --minWorkers=1 --no-file-parallelism
npx tsc --noEmit
npm run build
npx eslint src/pages/Workforce src/lib/authReturn.ts
npm run format:workforce:check
```

The backend tests use a separate database URL and migrated isolated databases;
never point `DATABASE_URL_TEST` at development or production. Workforce tests cover
country rules, external file inspection/scanning, preserved bytes, permission
boundaries, identity links, retries, immutable revisions, retention, migration
preservation, reminders, offboarding and historical attendance. Frontend tests
cover review/retry, error recovery, workspace changes, private library boundaries
and authentication returns. PDF QA can be enabled with `WORKFORCE_PDF_QA=1`; test
samples are written under `/tmp/workforce-pdf-qa` for visual review.

Release verification on 9 November 2026 passed the complete backend suite (1,306
tests), complete frontend suite (102 tests), both TypeScript checks, production
builds, Prisma validation, workforce formatting, scoped frontend lint and Git
whitespace checks. All 58 workforce backend tests passed again after the final
export and PDF adjustments. Browser smoke
testing used a temporary database and disposable identities: contract draft save,
summary review/issuance, issuer/design settings, keyboard template selection,
390-pixel mobile layout, the private library without workspace membership, public
share isolation, and invalid-share errors. Five PDF layouts and long-document
pagination were rendered and visually checked. No production data was modified.

The dependency audit still reports 34 findings in the existing dependency graph;
the newly added QR and ZIP dependencies are not listed as vulnerable. This feature
does not claim a clean dependency audit. Review those existing findings separately
before deployment, including changes that require major dependency upgrades.
