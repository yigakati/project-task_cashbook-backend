# Worker records, contracts, and certificates

Research and implementation design, 9 November 2026.

Status: implemented in the current backend/frontend working trees; not deployed.
Migration `0042_workforce_documents` adds independent worker records without converting
access memberships into employment. See [deployment and operating notes](workforce-deployment.md)
for configuration, supported country behavior, retention review, and release checks.

## Confirmed direction

- Support several countries from the start, with initial tailored document rules for
  Uganda, Kenya, Tanzania, and Rwanda.
- Allow workspace membership and work without a contract file in the application.
- Create or upload contracts, retain externally signed copies, and track receipt
  acknowledgements. Electronic signing through a provider is outside this first version.
- Preserve former workers and separate periods of employment when someone returns.
- Provide business-branded certificates and optional references usable in future job
  applications, with worker-controlled sharing.
- Reuse existing UI, business identity, storage, permissions, and document infrastructure.

Not having a contract **record in this app** is distinct from not having a contract
of employment or a legal obligation to provide written particulars. The application
must not imply that optional uploads waive employment rights or employer obligations.

## Recommended product model

Keep four concepts separate:

1. **Workspace access:** what a signed-in user can do in this business today.
2. **Worker engagement:** the actual working relationship, its dates, positions, and
   country of work. It survives removal of workspace access.
3. **Contract record:** optional documents and revisions associated with an engagement.
4. **Issued document:** a fixed factual statement or award made by an authorized issuer.

An accountant invited to help with a business is not automatically its employee. A
contractor may work for multiple businesses. A worker may have no app account. A person
who rejoins has a new engagement, while their earlier documents and dates remain intact.

Example: Amina works as a cashier from March to August, receives a service certificate,
and leaves. Her workspace access ends; her private document library remains available.
If rehired in November, create another engagement and explicitly grant fresh access.
The March-August certificate continues to describe that period. November access must
not silently restore old cashbook or project grants.

## What the existing app does

| Area               | Observed behavior                                                                                                      | Required integration                                                                                                            |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Membership         | `WorkspaceMember` is unique per workspace/user and is hard-deleted on removal. Owners can have no membership row.      | Do not make worker history a child of membership. Resolve the actual workspace owner.                                           |
| Employment dates   | Start/end dates and `attendanceTracked` live on membership; absence rollups read current memberships.                  | Move the authoritative historical bounds to engagements without inventing hire dates. Keep attendance working during migration. |
| Invitations/import | An accepted invitation or owner-driven import grants access.                                                           | Do not treat either as employment acceptance or import contracts from another business.                                         |
| Roles and jobs     | Nine permission roles exist. `staffTag` is descriptive except `TICKETING`, which grants desk access.                   | Store job title and department separately. A job change must never grant finance or ticketing access.                           |
| Offboarding        | Removes cashbook grants, closes an open attendance session, then removes membership.                                   | Separate access removal from ending an engagement. Review project grants, timers, and assignments in an offboarding checklist.  |
| Historical work    | Work sessions, time entries, reports, claims, tasks, and audit records retain user/workspace identities.               | Keep those records and financial references; do not cascade them through an employment record.                                  |
| Business identity  | `WorkspaceProfile` holds names, address, contacts, and registration details. Invoice settings hold a replaceable logo. | Prefill issuer details and snapshot issued document identity and logo bytes.                                                    |
| Files              | Private MinIO objects, a shared `Attachment` model, ownership checks, and storage quota locks exist.                   | Extend the same storage infrastructure with contract/credential owners and dedicated authorization.                             |
| Account deletion   | Accounts are anonymized; owned workspaces can be purged; other businesses' records can survive.                        | Revoke shares immediately and apply explicit retention/legal-hold decisions to employment records.                              |
| Team UI            | `TeamPage` and `MemberInfoPage` are access-oriented. The employee-ID button has no handler.                            | Add a worker record and real employee-number field; keep access controls in their own panel.                                    |
| Personal profile   | Account and security settings; no employment portfolio.                                                                | Add a private document library independent of active workspace membership.                                                      |

Relevant backend files: `prisma/schema.prisma`, `src/modules/members/`,
`src/modules/invites/invites.service.ts`, `src/modules/attendance/rollup.service.ts`,
`src/modules/time-tracking/time-tracking.service.ts`, `src/modules/files/`,
`src/modules/storage/`, `src/modules/account-deletion/account-deletion.service.ts`,
and `src/modules/invoicing/`.

Relevant frontend files in `/home/r/Documents/INCHANGE_CLIENT`: `src/components/TeamPage.tsx`,
`src/components/MemberInfoPage.tsx`, `src/hooks/useMembers.ts`,
`src/pages/profile/profilepage.tsx`, `src/types/workspacePermissions.ts`,
`src/components/ui/`, `src/lib/print.ts`, and `src/lib/download.ts`.

## Country research and its consequences

These are researched product requirements, not certification of compliance with every
employment situation. Use versioned, effective-dated rule sets and record the applicable
rule version on each issued document. Country of work, legal employer, document language,
and any relevant region must be explicit; do not infer them from currency, timezone,
nationality, or the account's email address.

### Uganda

The current [ULII consolidated Employment Act, Chapter 226, version 5 June 2026][ug-act]
contains written particulars in section 58 and certificates of service in section 60.
Older editions use different section numbering; do not hard-code the old section 61
reference into newly generated documents.

Section 60 provides for a certificate on termination when requested by the employee.
Its particulars include employer/employee names and addresses, the nature of the business,
continuous employment length, final capacity, and wages payable at termination. Reasons
for termination are included where the employee requests them. Evaluation belongs in a
separate document; the certificate should, so far as practicable, use an understood language.

Section 58 addresses written employment particulars, a twelve-week period for providing
them, written notice of agreed changes, and keeping copies. The Act's definition of a
contract of service includes oral, written, express, and implied contracts.

Product consequence: a private Ugandan service certificate needs wage/address fields even
when there is no uploaded contract. Request final verified particulars explicitly. Never
publish those fields automatically. Provide a separate issuer-approved factual work
summary for career sharing; do not label that reduced summary a complete statutory copy.

### Kenya

The [Kenya Law Employment Act, version 26 April 2024][ke-act], section 51, requires a
service certificate on termination except where employment lasted less than four
consecutive weeks. Required particulars include employer name/postal address, worker
name, commencement/cessation dates, and nature/usual place of employment. Section 51(3)
separately addresses character/performance references: the service-certificate duty is
not a general duty to give a recommendation.

Sections 9-10 address written contracts for the relevant three-month-or-longer work and
employment particulars. This makes a universal "contracts are optional" compliance message
incorrect even though a document upload remains optional in the software.

Product consequence: distinguish **required**, **available voluntarily**, and **needs
review**. Being below the statutory threshold should not prevent a truthful voluntary
document. Use reviewed date-boundary examples for the four-week calculation. Never
require a favorable performance review to produce factual proof of service.

### Tanzania

The [Office of the Solicitor General's Employment and Labour Relations Act, Chapter 366,
R.E. 2023][tz-act] displays the termination certificate duty at section 45(2), with an
old-section annotation `[s. 44]`. It calls for a **prescribed certificate of service**.
Section 16 addresses written particulars, changes, explanation in an understood manner,
and retaining the particulars for five years after termination.

The [Association of Tanzania Employers lists a certificate form][tz-form], but this
review did not retrieve and verify that form or establish the latest applicable
prescribing instrument. Do not replace it with a decorative generic award and claim
it satisfies the prescribed format. This is an unresolved requirement for shipping a
tailored statutory generator, not a reason to block contract storage or factual summaries.

Tanzania Mainland and Zanzibar have distinct employment legislation. Require region
selection for Tanzania. This research does not establish Zanzibar certificate requirements;
its statutory generator must remain explicitly unavailable pending that rule set. Uploaded
documents, private worker records, and clearly labeled non-statutory awards can still work.

### Rwanda

[Law 66/2018 regulating labour][rw-act], article 34, provides a certificate of rendered
services when the employment contract expires. Its employment content is limited to
entry/exit dates and the nature of the work or positions occupied. The article addresses
refusal to issue within fifteen days after a written request, with a remedy for the worker.
Do not present fifteen days as permission to ignore the initial duty at the end of work.

Article 11 allows written or unwritten contracts, but limits unwritten contracts to ninety
consecutive days. Article 12 addresses written contracts for foreign employees. Article 35
separately addresses apprenticeships and an apprenticeship certificate; do not treat
ordinary appreciation awards as equivalent to recognized vocational qualifications.

The [2023 amending law][rw-amendment] reviewed changes articles concerning protection of
pregnancy, working hours, and leave; it does not amend article 34. This is not an exhaustive
review of every subsequent implementing order. The certificate text was checked on both
pages 50-51 of the original three-language Gazette because the webpage omitted later text.

Product consequence: keep commentary, wages, and performance grades out of the Rwandan
service certificate. Record written request timestamps and send internal reminders for
outstanding documents. Keep recommendations separate.

### References, privacy, and credential standards

[Acas guidance][references] distinguishes factual and detailed references, requires fair
and accurate statements, and says opinions need supporting evidence. Its advice about
permission before approaching a current employer is a useful design benchmark, not a
substitute for the selected countries' laws.

The [Uganda PDPO privacy notice][pdpo] describes confidentiality, purpose-based retention,
legal retention needs, and rights including access, correction, erasure, and objection to
solely automated decisions. The product should provide these controls intentionally.
That notice describes PDPO's own processing; it is not a complete multi-country retention
schedule. National privacy registration, lawful bases, cross-border hosting, and processor
terms need country-specific review before production rollout of this HR module.

[1EdTech Open Badges][badges] models the issuer, recipient, achievement, criteria, and
optional evidence. That is a useful structure for training/achievement records. Open
Badges 3.0 also requires digitally signed credentials and associated interoperability:
a PDF with a QR code alone must not be marketed as Open Badges compliance.

## Worker and contract flow

### Add a worker

From **Team**, choose **Add worker** or **Invite collaborator**. The second remains an
access-only action. Workers can be employees, contractors, interns, apprentices, volunteers,
or another explicitly described engagement category. Those labels describe entered records;
they do not determine a person's legal employment status automatically.

Capture name, job title, employee number if used, legal employer, country/region, work
location, actual start date, expected end date if known, and attendance participation.
Use **Start date needs confirmation** for imported legacy records. Do not substitute the
membership acceptance date. Contract status begins as **No contract recorded**.

App access is a separate invitation. A worker without an account can receive a printed
document. Securely link an account only after an expiring invitation is accepted by the
intended authenticated person; never match historical workers solely by a typed email.
Existing owner imports grant access only and must not copy private HR records between firms.

### Create and manage a contract

Choose **Create from business template** or **Upload existing contract**. A structured
editor can prefill parties, position, place of work, dates, currency, pay frequency, hours,
leave/notice sections, and reviewed business clauses. These are document contents; they
do not silently alter payroll, attendance schedules, permissions, or ledger balances.

Contract state is distinct from engagement state:

- Draft: editable and private to authorized HR staff.
- Issued: an immutable revision is available to the worker.
- Withdrawn: an unexecuted revision is no longer offered; history remains.
- Superseded: a later revision replaces it, linked explicitly.
- Ended: records the document's end event without deciding legal consequences automatically.

Track **signature evidence** separately: none recorded or externally signed copy recorded,
including the actual document, supplied signing date, uploader, source, and content hash.
Track acknowledgement separately for each revision: requested, acknowledged, declined, or
not received. Record the exact acknowledgement wording and authenticated actor/time.
"I acknowledge receipt of this revision" must not say "signed" or "agreed".

An original digitally signed PDF must retain its exact bytes; re-encoding, flattening,
watermarking, or replacing it would break its signature evidence. Changes create a new
revision and a new acknowledgement request. A changed salary or end date must not overwrite
the earlier signed terms. Renewal/end reminders are idempotent and refer to a specific
revision. A date passing produces a reminder or derived expiry indicator, not automatic
termination, access deletion, or a certificate claiming someone has left.

No bank details, government ID, birth date, sex, or other sensitive fields are required
globally merely because a particular country's contract form may need them. Collect only
applicable required particulars privately; never copy them into career sharing.

### Leaving and returning

Provide two explicit actions:

- **Remove workspace access:** revoke operational grants; employment dates remain unchanged.
- **End engagement:** record the actual end date and private supporting reason where needed,
  then review access removal, handover, outstanding work, and available service documents.

Default the access step to removal, but require the existing access-management authority.
An HR document permission cannot be used to remove an administrator. An outstanding
approval task should route to the owner without blocking factual service-document handling.
An owner must transfer ownership before removing their own ownership access.

Use **Former workers** when there is a completed engagement and no current one. For mixed
histories, show current status plus past periods. Prefer this neutral label to "terminated
workers". Rehiring creates a new engagement and explicit new access grants. Legal continuous
service may differ from the sum of separate records: retain a reviewed continuous-service
date and evidence rather than deriving legal entitlements from membership joins.

Do not delete work reports, invoices, receipts, expenses, completed assignments, or audit
history on departure. Financial settlement and payroll are separate workflows. Outstanding
debts, missing property returns, or a refused contract acknowledgement must not become
automatic barriers to required service documents.

## Certificate eligibility and issuing

Document type determines the content and eligibility. Visual design is a separate choice.

| Document                                 | When available                                                          | Required review/evidence                                                                | Contract file required? |
| ---------------------------------------- | ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------- | ----------------------- |
| Current employment confirmation          | During a confirmed current engagement                                   | Issuer verifies title, actual start, employer, and the as-of date                       | No                      |
| Certificate of service/rendered services | At the end of a confirmed engagement, using the applicable country rule | Verified dates/positions and country-required particulars; request where applicable     | No                      |
| Factual work summary                     | Current or past verified work, prepared for selective sharing           | Issuer approves the reduced factual content; labeled separately from statutory copy     | No                      |
| Training/completion certificate          | After recorded participation/completion                                 | Named activity, dates, criteria, approving person, and supporting evidence              | No                      |
| Appreciation/achievement award           | During or after the relevant contribution                               | Authorized issuer reviews a specific contribution and wording                           | No                      |
| Recommendation/reference                 | Current or former worker requests it and issuer agrees                  | Named author/signatory, their authority, evidence-based text, and worker sharing choice | No                      |

For a team award, select the project/team or workers, review a fixed recipient list, and
generate **one personal certificate per person** with distinct serials. Optionally generate
a collective display certificate named for the team; it does not establish that every
future team member earned the award. Each individual's profile shows only their own award.
Staff tags are current labels, so they cannot prove who belonged to a group last year.
There is currently no independent Team model: use an explicit selection or project scope
first; do not invent historical team membership from tags.

Training completion is not inferred merely from task status `DONE`: managers can set it
directly. Store the actual completion review and criteria. Permit manual documented evidence
for work performed before this app was adopted, showing the true issue date and past event
date separately. Do not backdate issuance or claim platform observation of that work.

Issuing workflow:

1. Select type and person/recipients; explain eligibility or missing data per person.
2. Confirm issuer business identity, required particulars, signatory, and source evidence.
3. Choose an allowed design and wording; preview the exact final document.
4. An authorized issuer approves and issues it. Issuance is idempotent and audited.
5. Store immutable PDF/content snapshots, serial, issue time, template/rule versions, and hash.
6. Make it available privately to the worker. Printing or downloading is explicit; email
   delivery requires a confirmed recipient address and a separate intentional action.

Issued documents cannot be silently edited. Correct by superseding, preserving the old
version and its status. Revoke only through an authorized action with an internal reason,
worker notification, and correction/dispute path. Public status must not disclose dismissal
allegations. Revocation must not be used as retaliation or erase an obligation to provide
an accurate service certificate; prepare a corrected replacement where appropriate.

## Templates and business identity

Use **both built-in designs and controlled customization**:

- Two restrained designs for factual letters: Formal Letterhead and Clean Statement.
- Three award designs: Classic Border, Modern Brand, and Recognition Seal.
- Saved workspace presets for accent color, approved fonts and design, plus reviewed
  business contract text. Orientation, logo placement and signatory presentation are
  fixed by the selected design so required content stays readable.

A statutory document can lock fields/order and limit visual choices. Templates cannot
remove required fields, add an evaluation to a factual certificate, hide the serial, or
replace issuer identity with a platform logo. Do not build a freeform canvas or allow
arbitrary HTML, CSS, scripts, remote images, or unvalidated template expressions initially.

Prefill from the workspace's business profile. Require a real issuer name and the
country-required address/contact particulars before issuing. A business logo is optional;
if absent, use a text business header with a small, clearly labeled platform footer if
desired. Platform branding must never look like the employer or an accreditation authority.
Tax/payment details from invoices are not automatically appropriate on certificates.

Retain an immutable issued logo asset: the existing invoice logo can be replaced and
deleted, so its current URL alone cannot preserve a certificate. Signatory name/title and
authority are required for official issuance. A signature image is optional visual evidence,
not proof of digital signing. Reuse safe image processing for logos; keep originals of
externally signed documents intact.

Reuse the invoice system's structured document DTO, PDFKit/font/asset packaging patterns,
and preview approach, while keeping certificate data and layout separate. Generate preview,
download, and print from the same canonical content. Account for long names, Unicode, page
overflow, high-contrast printing, and language-specific line wrapping. Template updates
affect new drafts, not issued files.

## Private library and selective sharing

Add **Profile → Work history & documents**, accessible after workspace removal. It lists
only that person's linked engagements and released documents. Draft contracts, employer
internal notes, other workers, salaries, addresses, attendance, and disciplinary records
must never leak through this API. A self-reported earlier job is distinguishable from an
issuer-attested one. The worker can request corrections without editing the issuer's text.

All content is private by default. A worker selects an eligible factual summary, award,
or recommendation, previews the exact shared fields, and creates an expiring, revocable
link. Do not provide an employer-searchable directory or silently notify a current employer
that someone viewed or shared a document. Share access must not imply access to the business.

For statutory PDFs containing pay/address or another sensitive particular, keep the full
file in the private library. First-version portfolio sharing uses a separate approved
summary. The worker can deliberately download and deliver their own full copy outside the
portfolio flow. Do not obscure required fields in the original and call it the same record.

Verification has two levels:

- A high-entropy QR/verification capability on a document can confirm serial, issuer,
  issue date, document kind, document hash, and current status. It should reveal no worker
  identity without a separate sharing grant. Possession of the PDF/QR itself is a capability;
  explain that copying it conveys that limited status-check ability.
- An active worker-created share grant displays only the approved recipient/achievement
  fields and any approved downloadable share artifact. Disabling it removes personal
  disclosure without changing the certificate's historical issuance status.

Verification says **Issued by [business]; record found**, not **Verified employee** or
**Accredited qualification**. Online record matching does not independently establish
issuer legitimacy, signatory identity, or truth of every underlying claim. A copied QR
can be pasted onto a forged document: show matching fields and support file-hash comparison.
Offline cryptographic verification can be added later with actual key management.

Use separate random tokens, store their hashes, redact token-bearing routes from logs,
return generic responses for unavailable grants, rate-limit verification, disable caching,
add `noindex` and `Referrer-Policy: no-referrer`, and exclude analytics/third-party assets
from shared HR pages. A QR must contain no salary, email address, user ID, or predictable
employee number. Links can be forwarded; show that limitation when creating them.
Revocation prevents future online access, not recall of downloaded/printed copies.

## Authorization and technical design

Introduce dedicated permissions instead of reusing `VIEW_MEMBERS`:

- `VIEW_WORKER_RECORDS`, `MANAGE_WORKER_RECORDS`
- `VIEW_WORKER_CONTRACTS`, `MANAGE_WORKER_CONTRACTS`
- `ISSUE_WORKER_DOCUMENTS`, `REVOKE_WORKER_DOCUMENTS`
- `MANAGE_WORKFORCE_SETTINGS`

Default owners/admins to management; allow HR to manage employee records and prepare
documents within an explicit HR scope. Keep final issuance/signatory authority separately
assigned by the owner/admin, especially where the issuer and recipient are the same person.
General managers do not automatically receive confidential contracts through their existing
financial access. Project managers may nominate recognition with evidence; accountants
do not gain contract browsing through `MANAGE_SUB_ACCOUNTANTS`. Platform superadmin is
not automatic routine HR-document access. Worker self-access checks linked identity on
every document, even after membership ends, and never grants workspace membership.

Candidate models (names can follow repository conventions):

| Model                                                   | Responsibility and invariants                                                                                                           |
| ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `WorkerProfile`                                         | Workspace-owned worker identity, optional securely linked user, unique normalized employee number, private contact data, version.       |
| `WorkerEngagement`                                      | Worker/workspace relation, category, country/region, actual/expected dates, reviewed continuity date, status, attendance participation. |
| `WorkerPosition`                                        | Effective-dated actual title/department/location history, independent of app roles.                                                     |
| `WorkerContract` / `WorkerContractRevision`             | Document identity plus immutable issued revisions, language, structured sections, content hash, attachment, lifecycle.                  |
| `ContractSignatureEvidence` / `ContractAcknowledgement` | Separately record the signed original and revision-specific receipt acknowledgement.                                                    |
| `WorkerDocumentRequest`                                 | Requested type, request time/channel, optional employee-requested fields, status, due reminders.                                        |
| `WorkerDocument`                                        | Typed immutable claims, issuer/recipient snapshots, template/rule versions, serial, PDF hash, status and replacement links.             |
| `WorkerDocumentShare`                                   | Worker-owned disclosure selection, random token hash, expiry and revocation; independent of certificate validity.                       |
| `WorkforceSettings` / `DocumentTemplateVersion`         | Legal issuer, reviewable country rules, signatory grants, safe template presets and version history.                                    |
| `WorkforceOperation`                                    | Durable idempotency key, normalized request hash, operation kind, result and actor/workspace scope.                                     |

Every child carries workspace identity with compound foreign-key constraints preventing
cross-workspace relationships. Financial/work session IDs remain unchanged. Checks reject
invalid date ranges and duplicate identifiers; pending/legacy dates remain explicitly unknown.
Do not enforce one employer per user globally. Concurrent engagements, when valid, need
distinct scope and must not double-count attendance; handle actual records rather than
assuming a universal legal ban.

Use transactions and a consistent lock order: workspace authorization/settings, worker,
engagement, document/revision, then subordinate records. Use version checks and useful
HTTP 409 responses. Retry the same idempotency key after a timeout; changed payload reuse
fails. No database transaction should wait on email, file conversion, or an external scanner.

For issuance, freeze reviewed inputs and reserve the operation first; produce the final
artifact in a bounded job, then mark issued and enqueue delivery atomically with its result.
An incomplete rendering is **preparing/failed**, never an issued certificate with a broken
download. Retrying reuses the same reserved record/serial. Revalidate issuance authorization
and reviewed source versions before finalization; conflict requires another review rather
than silently rebuilding different content. Clean up failed objects with retryable cleanup.
Batch issuance has per-recipient status and idempotency; retries cannot duplicate successful
awards or notify successful recipients again.

### Files and retention

Extend `Attachment` ownership and the `attachments_exactly_one_owner` database constraint
for the new document owners. Reuse the storage quota lock and cleanup infrastructure.
Preserve original evidence bytes, detect content type, quarantine/scan untrusted uploads,
reject unsupported/password-encrypted documents where they cannot be inspected, and serve
them with explicit download/sandboxed-viewer behavior. Do not reuse the generic image
recompression path for signed evidence. Initial format support should be PDF plus bounded
scanned images; a DOCX authoring/import converter is separate from storing a final contract.

Generic workspace storage lists must not expose HR filenames/context to a role without
HR access. Aggregate quota usage can include confidential bytes without exposing metadata.
Issued or retained evidence cannot be deleted through an ordinary storage-cleanup button.
Prefer authenticated streaming for contracts so former-worker authorization is checked at
request time; where presigned links are necessary, keep them short-lived and explain that
already issued URLs remain usable until expiry.

Separate operational deletion, worker-link revocation, retention expiry, and legal hold.
Record a lawful retention basis and review date per country/document category. Do not
invent a global "keep forever" or universal retention duration. Account deletion revokes
all shares immediately; a business's legally retained record is not necessarily erased at
the same time. Workspace deletion must integrate retention/export obligations and object
cleanup explicitly; the existing catalog-driven purge must not accidentally leave public
verification pointing at nonexistent data or bypass a documented legal hold.

Do not promise perpetual verification after the business/platform deletes records. Support
download/export and communicate unavailable verification separately from issuer revocation.
Public status should not reveal a private legal hold, dispute, or termination allegation.

### API and UI shape

Management routes under `/workspaces/:workspaceId/workforce` cover paginated worker lists,
engagements, positions, contract revisions, document requests, eligibility preview, issuing,
superseding/revocation, templates, and settings. Keep existing membership APIs for access.
Self-service routes under `/me/work-documents` and `/me/work-history` authenticate the
linked worker independently of membership. A small separately rate-limited verification
surface accepts a random capability and returns the allowlisted projection only.

Team navigation: **People / Former workers / Invitations**; role filters stay separate
from employment status. Worker detail: **Overview / Engagements / Contracts / Documents /
Access**. Show data according to permissions, with current and former periods visible.
Replace the inactive employee-ID control with a validated field on the worker profile.
Former workers can have access retained deliberately, so never derive one badge from another.

Reuse `Button`, `Input`, `Textarea`, `Select`, `Tabs`, `Sheet`/`Dialog`, `Table`,
`Pagination`, `Alert`, and `ConfirmationDialog` from the existing UI library. Use real
routes for worker details and documents rather than keeping all navigation in TeamPage's
component state. Keep drafts in component/query state; avoid persisting confidential
contracts in localStorage. On workspace/account change, clear worker-specific state and
partition caches by workspace/user. Preserve edits on validation failures; label invalid
fields, restore focus, and provide keyboard-accessible preview and mobile layouts.

Reuse the native-aware print/download helpers so iOS, Android, and web behave consistently.
Worker invitations, document release, certificate delivery, and reference requests are
separate notifications. In-app messages should link to authenticated documents and avoid
putting pay or termination details in email subjects or push notifications.

## Migration and existing gaps

Migration should introduce new tables without changing applied migrations or existing
financial records. Keep existing memberships working. Offer a review/import of actual
workers; do not declare every ADMIN, accountant, developer, or owner an employee.
Existing explicit employment dates can be suggested with provenance, but membership join
dates are not proof of hire dates. Historical removed workers cannot be reliably recovered
from today's membership table alone: permit a documented manual history import instead of
inventing dates from audit entries. Do not copy HR documents across workspace imports.

Attendance needs a compatible transition: preserve current calculation behavior for
unconverted memberships, then use confirmed engagement intervals for converted workers,
deduplicating users. Test recalculation across departure, absence, rehire, and two periods.
No migration may silently rewrite existing attendance totals or turn missing data into absences.

Integration gaps addressed in this implementation (original findings):

- Removal leaves project grants and task timers behind. Project routes currently require
  workspace membership, but rejoining can revive stale project access. Revoke grants
  explicitly and close/reassign active work without deleting historical reports.
- Removal's attendance close writes gross elapsed time as worked time and does not populate
  presence interval minutes. `closeMyOpenSession` also assumes a later recalculation will
  net breaks, while the inspected rollup aggregates stored worked/break minutes. Consolidate
  closure calculation with the normal clock-out policy and test unpaid breaks and races.
- Onboarding/role changes/removal/clock-in need coordinated locking. The fixes below cover
  removal authorization; they do not constitute a full offboarding concurrency redesign.
- Current membership-only attendance bounds cannot faithfully model departure and rehire.
- Invoice-logo replacement deletes old assets; issued documents need immutable retention.
- Generic file upload logic is not a complete HR evidence quarantine/signature-preservation
  pipeline. Add that before confidential external contract uploads are enabled.
- The Team UI's member type omits several backend fields and the employee-number action is
  inactive. Replace casts/placeholders as the worker screens are introduced.

## Recommended exclusions and reasons

| Leave out initially                                                               | Reason / alternative                                                                                                                                       |
| --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Employer-searchable public employee directory                                     | Discloses employment without the worker choosing to share it. Use private library plus selective links.                                                    |
| Worker ratings, employability scores, blacklists, or automatic recommendations    | Attendance and management records are incomplete context and can produce harmful hiring conclusions. Use reviewed factual claims and voluntary references. |
| Automatic award/denial based on lateness, leave, debt, or exit reason             | Service documents and discretionary awards have different purposes; protected leave or debts must not become an automatic eligibility gate.                |
| Requiring a contract upload to work or receive proof of past work                 | Existing employment and service rights can exist without an uploaded document. Show missing documentation clearly.                                         |
| Typed names presented as legally signed contracts                                 | User chose external signatures/acknowledgements. A later provider needs identity, consent, evidence, webhook, and country analysis.                        |
| Unrestricted template canvas or uploaded executable HTML                          | Creates inaccessible/broken documents and allows required facts or verification marks to be hidden. Use constrained templates/presets.                     |
| Accredited qualifications or platform-verified employers by default               | Workspace creation does not verify accreditation or the legal employer. Identify the actual issuer and scope of verification.                              |
| Blockchain/NFT certificates                                                       | Adds permanent public-data and key-recovery problems without solving the initial workflow. Use immutable records and revocable sharing.                    |
| Full payroll, severance, legal classification, or automatic termination decisions | These are separate country-specific systems. Record facts and reminders without making those decisions.                                                    |
| Full Open Badges wallet interoperability in the initial release                   | Requires real cryptographic issuance, status/key lifecycle, and conformance testing. Preserve a compatible claim structure for a later integration.        |

These exclusions remain outside this release; the implemented alternatives are described above.

## Implementation sequence and acceptance

1. Worker records, engagements/position history, dedicated permissions, former-worker
   navigation, and migration review; fix attendance/offboarding integrations.
2. Contract creation/upload, versioned issuance, private evidence storage, acknowledgements,
   release to workers, reminders, retention, and deletion integration.
3. Eligibility previews, country-specific service documents, five safe visual designs,
   private issuance/downloads, correction/revocation, and team batch issuing.
4. Private career library, linked identity, selective summaries/references, verification,
   worker correction requests, and account/workspace deletion behavior.

Each stage includes backend/frontend behavior and tests; do not ship navigation that only
leads to placeholders. The four-country rollout requires verifying the applicable statutory
formats and current implementing rules, including the Tanzania form/region gap described
above. A generic record or appreciation award must be labeled accordingly.

Acceptance covers:

- No-contract onboarding, access-only collaborators, workers without accounts, secure linking,
  actual dates, separate rehire periods, imported legacy uncertainty, and former-worker access.
- Country/region fields and document-specific required/forbidden fields; all date thresholds;
  Uganda private wages and optional requested reasons; Kenya's four-week boundary; Rwanda's
  restricted factual text and request tracking; verified Tanzania prescribed format.
- Draft/revision immutability, acknowledgement isolation, original signed-byte/hash preservation,
  declined acknowledgement, renewal without access changes, and controlled template content.
- Long/Unicode names, business-profile/logo changes, missing issuer data, multilingual layout,
  PDF pagination, keyboard/mobile use, preview/download/print agreement, and native helpers.
- Cross-workspace/profile/revision/file ID attacks; HR vs accountant/project-manager permissions;
  self-issuance controls; former workers cannot see siblings or management notes.
- Simultaneous offboarding, promotion, clock-in/out, rehire, issue/revoke, and batch retry; durable
  idempotency after timeout and no duplicate serials, emails, records, or financial postings.
- No personal disclosure through verification without a grant; token leakage prevention;
  expiry/revocation/noindex/cache behavior; copied QR/hash mismatch; deletion and offline copies.
- Storage quota races, failed render/upload cleanup, malicious files, scanning unavailability,
  safe downloads, unavailable objects, and retention/legal-hold handling.
- Empty/populated migrations and purges, stable user/work/financial IDs, historical attendance,
  and existing member/receipt/invoice flows.

Run relevant integration tests, both TypeScript checks, scoped lint/format checks, builds,
Prisma validation, migration tests, and a browser smoke test against isolated data when the
feature is implemented. Run resource-heavy commands sequentially, low priority, one test
worker. Keep backend indentation at four spaces, frontend at two, and JSX readable.
Do not stage or commit without a new user instruction.

## Earlier review fixes retained

- Fixed member removal to enforce the existing actor/target role boundary inside the removal
  transaction, lock the relevant membership rows, and protect the actual workspace owner.
- Fixed cashbook attachment URL and delete services to require the attachment's actual
  cashbook to match the cashbook authorized by the route. Other document-owner types cannot
  be reached through this route. Soft-deletion remains scoped and preserves stored objects.
- Added HTTP integration tests for permitted/denied removal, protected ownership, concurrent
  duplicate removal, promotion/removal ordering, cross-book/workspace attachment access,
  non-cashbook documents, deleted files, and unauthorized users.
- Formatted the modified backend source/tests using the repository's four-space formatter.

The feature is implemented with the release boundaries recorded in the deployment notes.
In particular, English generation and reviewed Uganda/Kenya/Rwanda service rules are
available; Tanzania statutory generation remains blocked pending verified prescribed forms.
Externally prepared originals, contracts, factual summaries and awards support all four
selected countries. Retention uses explicit workspace policy and per-worker review rather
than automatic country/category deletion.

## Sources

Sources were accessed on 9 November 2026. Recheck effective versions before releasing
country-specific legal wording. Gazette PDF page references refer to the document's own
printed page numbers where given.

- Uganda: [Employment Act, Chapter 226, consolidated 5 June 2026][ug-act], sections 58-60.
- Kenya: [Employment Act, consolidated 26 April 2024][ke-act], sections 9-10 and 51.
- Tanzania: [OSG source listing][tz-act] and [downloaded Act][tz-pdf], printed page 151,
  section 45(2), old-section annotation 44; written particulars at section 16.
- Tanzania: [ATE certificate listing][tz-form]; listing verified, underlying format not verified.
- Rwanda: [Law 66/2018][rw-act], articles 11-12 and 34-35; certificate text on pages 50-51.
- Rwanda: [Ministry of Justice Gazette, 30 May 2023][rw-amendment], Law 027/2023, pages 2-8.
- [Acas: what employers can say in a reference][references], updated 1 October 2026.
- [PDPO portal privacy notice][pdpo], including purpose, confidentiality, retention, and rights.
- [1EdTech Open Badges overview][badges], including criteria/evidence and digitally signed 3.0 credentials.

[ug-act]: https://ulii.org/en/akn/ug/act/2006/6/eng@2026-06-05
[ke-act]: https://kenyalaw.org/akn/ke/act/2007/11/eng@2024-04-26
[tz-act]: https://elibrary.osg.go.tz/items/fbdcc00a-2c5d-465b-80a9-805531baa9c2/full
[tz-pdf]: https://elibrary.osg.go.tz/bitstreams/e5eadaa6-57ca-4aa5-86e9-a51ca36bf578/download
[tz-form]: https://ate.or.tz/download/certificate-of-service/
[rw-act]: https://rwandalii.org/akn/rw/act/law/2018/66/eng@2018-09-06
[rw-amendment]: https://www.minijust.gov.rw/index.php?eID=dumpFile&t=f&f=69353&token=f50dfcf4a6d18318dc084568ce42d41b10011d67
[references]: https://www.acas.org.uk/providing-a-job-reference/what-employers-can-say-in-a-reference
[pdpo]: https://pdpo.go.ug/
[badges]: https://www.1edtech.org/standards/open-badges
