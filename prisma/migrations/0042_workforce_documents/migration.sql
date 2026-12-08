-- AlterEnum
ALTER TYPE "NotificationType" ADD VALUE 'WORKFORCE_UPDATED';

-- AlterEnum
ALTER TYPE "NotificationEntityType" ADD VALUE 'WORKFORCE';

-- AlterTable
ALTER TABLE "attachments" ADD COLUMN     "worker_asset_id" UUID;

-- CreateTable
CREATE TABLE "worker_profiles" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "user_id" UUID,
    "name" TEXT NOT NULL,
    "email" TEXT,
    "address" TEXT,
    "employee_number" TEXT,
    "employee_number_key" TEXT,
    "version" INTEGER NOT NULL DEFAULT 1,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "worker_profiles_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_link_invitations" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "worker_id" UUID NOT NULL,
    "email" TEXT NOT NULL,
    "token_hash" TEXT NOT NULL,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "accepted_at" TIMESTAMP(3),
    "revoked_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_link_invitations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_engagements" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "worker_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "country" TEXT NOT NULL,
    "region" TEXT,
    "legal_employer" TEXT NOT NULL,
    "start_date" DATE,
    "expected_end_date" DATE,
    "end_date" DATE,
    "continuous_from" DATE,
    "end_reason" TEXT,
    "attendance_tracked" BOOLEAN NOT NULL DEFAULT false,
    "version" INTEGER NOT NULL DEFAULT 1,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_engagements_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_positions" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "engagement_id" UUID NOT NULL,
    "title" TEXT NOT NULL,
    "department" TEXT,
    "location" TEXT NOT NULL,
    "effective_from" DATE NOT NULL,

    CONSTRAINT "worker_positions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_contracts" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "engagement_id" UUID NOT NULL,
    "title" TEXT NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_contracts_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_contract_revisions" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "contract_id" UUID NOT NULL,
    "number" INTEGER NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'DRAFT',
    "language" TEXT NOT NULL,
    "content" JSONB NOT NULL,
    "content_hash" TEXT NOT NULL,
    "original_asset_id" UUID,
    "issued_at" TIMESTAMP(3),
    "created_by_id" UUID NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_contract_revisions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "contract_signature_evidence" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "revision_id" UUID NOT NULL,
    "asset_id" UUID NOT NULL,
    "signed_on" DATE NOT NULL,
    "source" TEXT NOT NULL,
    "recorded_by_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "contract_signature_evidence_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "contract_acknowledgements" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "revision_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "decision" TEXT NOT NULL,
    "wording" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "contract_acknowledgements_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_document_requests" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "engagement_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "note" TEXT,
    "requested_by_id" UUID NOT NULL,
    "channel" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'OPEN',
    "response" TEXT,
    "due_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_document_requests_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_documents" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "engagement_id" UUID NOT NULL,
    "serial" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'PREPARING',
    "snapshot" JSONB NOT NULL,
    "source_hash" TEXT NOT NULL,
    "rule_version" TEXT NOT NULL,
    "template_version" TEXT NOT NULL,
    "verification_hash" TEXT NOT NULL,
    "pdf_hash" TEXT,
    "asset_id" UUID,
    "issued_by_id" UUID NOT NULL,
    "issued_at" TIMESTAMP(3),
    "revoked_at" TIMESTAMP(3),
    "private_reason" TEXT,
    "replaces_id" UUID,
    "version" INTEGER NOT NULL DEFAULT 1,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_documents_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_document_shares" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "document_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "token_hash" TEXT NOT NULL,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "revoked_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_document_shares_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "worker_assets" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "worker_id" UUID NOT NULL,
    "purpose" TEXT NOT NULL,
    "sha256" TEXT NOT NULL,
    "scan_status" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "worker_assets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "workforce_settings" (
    "workspace_id" UUID NOT NULL,
    "issuer_name" TEXT NOT NULL,
    "address" TEXT NOT NULL,
    "contact" TEXT NOT NULL,
    "business_nature" TEXT NOT NULL,
    "signatories" JSONB NOT NULL DEFAULT '[]',
    "presets" JSONB NOT NULL DEFAULT '[]',
    "retention_basis" TEXT NOT NULL,
    "retention_review_at" DATE NOT NULL,
    "legal_hold" BOOLEAN NOT NULL DEFAULT false,
    "version" INTEGER NOT NULL DEFAULT 1,

    CONSTRAINT "workforce_settings_pkey" PRIMARY KEY ("workspace_id")
);

-- CreateTable
CREATE TABLE "workforce_operations" (
    "id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "request_id" UUID NOT NULL,
    "actor_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "payload_hash" TEXT NOT NULL,
    "result" JSONB NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "workforce_operations_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "worker_profiles_workspace_id_name_idx" ON "worker_profiles"("workspace_id", "name");

-- CreateIndex
CREATE UNIQUE INDEX "worker_profiles_id_workspace_id_key" ON "worker_profiles"("id", "workspace_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_profiles_workspace_id_employee_number_key_key" ON "worker_profiles"("workspace_id", "employee_number_key");

-- CreateIndex
CREATE UNIQUE INDEX "worker_profiles_workspace_id_user_id_key" ON "worker_profiles"("workspace_id", "user_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_link_invitations_token_hash_key" ON "worker_link_invitations"("token_hash");

-- CreateIndex
CREATE INDEX "worker_link_invitations_worker_id_idx" ON "worker_link_invitations"("worker_id");

-- CreateIndex
CREATE INDEX "worker_engagements_worker_id_start_date_idx" ON "worker_engagements"("worker_id", "start_date");

-- CreateIndex
CREATE UNIQUE INDEX "worker_engagements_id_workspace_id_key" ON "worker_engagements"("id", "workspace_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_positions_engagement_id_effective_from_key" ON "worker_positions"("engagement_id", "effective_from");

-- CreateIndex
CREATE INDEX "worker_contracts_engagement_id_idx" ON "worker_contracts"("engagement_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_contracts_id_workspace_id_key" ON "worker_contracts"("id", "workspace_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_contract_revisions_id_workspace_id_key" ON "worker_contract_revisions"("id", "workspace_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_contract_revisions_contract_id_number_key" ON "worker_contract_revisions"("contract_id", "number");

-- CreateIndex
CREATE UNIQUE INDEX "contract_signature_evidence_revision_id_asset_id_key" ON "contract_signature_evidence"("revision_id", "asset_id");

-- CreateIndex
CREATE UNIQUE INDEX "contract_acknowledgements_revision_id_key" ON "contract_acknowledgements"("revision_id");

-- CreateIndex
CREATE UNIQUE INDEX "contract_acknowledgements_revision_id_workspace_id_key" ON "contract_acknowledgements"("revision_id", "workspace_id");

-- CreateIndex
CREATE INDEX "worker_document_requests_workspace_id_status_due_at_idx" ON "worker_document_requests"("workspace_id", "status", "due_at");

-- CreateIndex
CREATE UNIQUE INDEX "worker_documents_serial_key" ON "worker_documents"("serial");

-- CreateIndex
CREATE UNIQUE INDEX "worker_documents_verification_hash_key" ON "worker_documents"("verification_hash");

-- CreateIndex
CREATE UNIQUE INDEX "worker_documents_replaces_id_key" ON "worker_documents"("replaces_id");

-- CreateIndex
CREATE INDEX "worker_documents_workspace_id_status_idx" ON "worker_documents"("workspace_id", "status");

-- CreateIndex
CREATE UNIQUE INDEX "worker_documents_id_workspace_id_key" ON "worker_documents"("id", "workspace_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_documents_replaces_id_workspace_id_key" ON "worker_documents"("replaces_id", "workspace_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_document_shares_token_hash_key" ON "worker_document_shares"("token_hash");

-- CreateIndex
CREATE INDEX "worker_document_shares_user_id_idx" ON "worker_document_shares"("user_id");

-- CreateIndex
CREATE INDEX "worker_assets_worker_id_idx" ON "worker_assets"("worker_id");

-- CreateIndex
CREATE UNIQUE INDEX "worker_assets_id_workspace_id_key" ON "worker_assets"("id", "workspace_id");

-- CreateIndex
CREATE UNIQUE INDEX "workforce_operations_workspace_id_request_id_key" ON "workforce_operations"("workspace_id", "request_id");

-- CreateIndex
CREATE UNIQUE INDEX "attachments_worker_asset_id_key" ON "attachments"("worker_asset_id");

-- CreateIndex
CREATE UNIQUE INDEX "attachments_worker_asset_id_workspace_id_key" ON "attachments"("worker_asset_id", "workspace_id");

-- AddForeignKey
ALTER TABLE "attachments" ADD CONSTRAINT "attachments_worker_asset_id_workspace_id_fkey" FOREIGN KEY ("worker_asset_id", "workspace_id") REFERENCES "worker_assets"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_profiles" ADD CONSTRAINT "worker_profiles_workspace_id_fkey" FOREIGN KEY ("workspace_id") REFERENCES "workspaces"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_profiles" ADD CONSTRAINT "worker_profiles_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_link_invitations" ADD CONSTRAINT "worker_link_invitations_worker_id_workspace_id_fkey" FOREIGN KEY ("worker_id", "workspace_id") REFERENCES "worker_profiles"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_engagements" ADD CONSTRAINT "worker_engagements_worker_id_workspace_id_fkey" FOREIGN KEY ("worker_id", "workspace_id") REFERENCES "worker_profiles"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_positions" ADD CONSTRAINT "worker_positions_engagement_id_workspace_id_fkey" FOREIGN KEY ("engagement_id", "workspace_id") REFERENCES "worker_engagements"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_contracts" ADD CONSTRAINT "worker_contracts_engagement_id_workspace_id_fkey" FOREIGN KEY ("engagement_id", "workspace_id") REFERENCES "worker_engagements"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_contract_revisions" ADD CONSTRAINT "worker_contract_revisions_contract_id_workspace_id_fkey" FOREIGN KEY ("contract_id", "workspace_id") REFERENCES "worker_contracts"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_contract_revisions" ADD CONSTRAINT "worker_contract_revisions_original_asset_id_workspace_id_fkey" FOREIGN KEY ("original_asset_id", "workspace_id") REFERENCES "worker_assets"("id", "workspace_id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "contract_signature_evidence" ADD CONSTRAINT "contract_signature_evidence_revision_id_workspace_id_fkey" FOREIGN KEY ("revision_id", "workspace_id") REFERENCES "worker_contract_revisions"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "contract_signature_evidence" ADD CONSTRAINT "contract_signature_evidence_asset_id_workspace_id_fkey" FOREIGN KEY ("asset_id", "workspace_id") REFERENCES "worker_assets"("id", "workspace_id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "contract_acknowledgements" ADD CONSTRAINT "contract_acknowledgements_revision_id_workspace_id_fkey" FOREIGN KEY ("revision_id", "workspace_id") REFERENCES "worker_contract_revisions"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_document_requests" ADD CONSTRAINT "worker_document_requests_engagement_id_workspace_id_fkey" FOREIGN KEY ("engagement_id", "workspace_id") REFERENCES "worker_engagements"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_documents" ADD CONSTRAINT "worker_documents_engagement_id_workspace_id_fkey" FOREIGN KEY ("engagement_id", "workspace_id") REFERENCES "worker_engagements"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_documents" ADD CONSTRAINT "worker_documents_asset_id_workspace_id_fkey" FOREIGN KEY ("asset_id", "workspace_id") REFERENCES "worker_assets"("id", "workspace_id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_documents" ADD CONSTRAINT "worker_documents_replaces_id_workspace_id_fkey" FOREIGN KEY ("replaces_id", "workspace_id") REFERENCES "worker_documents"("id", "workspace_id") ON DELETE NO ACTION ON UPDATE NO ACTION;

-- AddForeignKey
ALTER TABLE "worker_document_shares" ADD CONSTRAINT "worker_document_shares_document_id_workspace_id_fkey" FOREIGN KEY ("document_id", "workspace_id") REFERENCES "worker_documents"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "worker_assets" ADD CONSTRAINT "worker_assets_worker_id_workspace_id_fkey" FOREIGN KEY ("worker_id", "workspace_id") REFERENCES "worker_profiles"("id", "workspace_id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "workforce_settings" ADD CONSTRAINT "workforce_settings_workspace_id_fkey" FOREIGN KEY ("workspace_id") REFERENCES "workspaces"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Access memberships are deliberately not backfilled as employment.
ALTER TABLE attachments DROP CONSTRAINT attachments_exactly_one_owner;
ALTER TABLE attachments ADD CONSTRAINT attachments_exactly_one_owner CHECK (
    num_nonnulls(cashbook_id, task_id, task_report_id, expense_claim_id, housing_unit_id, worker_asset_id) = 1
);
ALTER TABLE worker_engagements ADD CONSTRAINT worker_engagement_dates CHECK (
    (end_date IS NULL OR (start_date IS NOT NULL AND end_date >= start_date)) AND
    (expected_end_date IS NULL OR start_date IS NULL OR expected_end_date >= start_date) AND
    (continuous_from IS NULL OR (start_date IS NOT NULL AND continuous_from <= start_date))
);
ALTER TABLE worker_engagements ADD CONSTRAINT worker_country_region CHECK (
    country ~ '^[A-Z]{2}$' AND (country <> 'TZ' OR (region IS NOT NULL AND region IN ('MAINLAND', 'ZANZIBAR')))
);
ALTER TABLE worker_profiles ADD CONSTRAINT worker_employee_number_normalized CHECK (
    employee_number_key IS NOT DISTINCT FROM NULLIF(lower(btrim(employee_number)), '')
);
ALTER TABLE worker_documents ADD CONSTRAINT worker_document_issued_file CHECK (
    status NOT IN ('ISSUED', 'REVOKED', 'SUPERSEDED') OR (asset_id IS NOT NULL AND pdf_hash IS NOT NULL AND issued_at IS NOT NULL)
);
CREATE FUNCTION workforce_immutable_content() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'worker_contract_revisions' THEN
        IF OLD.status <> 'DRAFT' AND (NEW.content IS DISTINCT FROM OLD.content OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.original_asset_id IS DISTINCT FROM OLD.original_asset_id OR NEW.language <> OLD.language OR NEW.issuer_snapshot IS DISTINCT FROM OLD.issuer_snapshot OR NEW.expires_on IS DISTINCT FROM OLD.expires_on OR NEW.issued_pdf_asset_id IS DISTINCT FROM OLD.issued_pdf_asset_id OR NEW.status = 'DRAFT') THEN
            RAISE EXCEPTION 'Issued contract revisions are immutable';
        END IF;
    ELSE
        IF NEW.reviewed_input IS DISTINCT FROM OLD.reviewed_input OR NEW.snapshot IS DISTINCT FROM OLD.snapshot OR NEW.source_hash <> OLD.source_hash OR NEW.serial <> OLD.serial OR NEW.verification_hash <> OLD.verification_hash OR (OLD.status IN ('ISSUED', 'REVOKED', 'SUPERSEDED') AND (NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.pdf_hash IS DISTINCT FROM OLD.pdf_hash OR NEW.issued_at IS DISTINCT FROM OLD.issued_at)) THEN
            RAISE EXCEPTION 'Issued document contents are immutable';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER workforce_revision_immutable BEFORE UPDATE ON worker_contract_revisions FOR EACH ROW EXECUTE FUNCTION workforce_immutable_content();
CREATE TRIGGER workforce_document_immutable BEFORE UPDATE ON worker_documents FOR EACH ROW EXECUTE FUNCTION workforce_immutable_content();

ALTER TABLE worker_documents ADD COLUMN reviewed_input JSONB NOT NULL;
ALTER TABLE worker_documents ADD COLUMN verification_cipher TEXT;
ALTER TABLE worker_documents ADD COLUMN preparation_started_at TIMESTAMP(3);
ALTER TABLE worker_documents ADD COLUMN lease_id UUID;
ALTER TABLE worker_documents ADD COLUMN failure_code TEXT;
CREATE UNIQUE INDEX worker_open_request ON worker_document_requests(engagement_id, kind) WHERE status = 'OPEN';
ALTER TABLE worker_positions ALTER COLUMN effective_from DROP NOT NULL;

ALTER TABLE workforce_operations ADD CONSTRAINT workforce_operations_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE;
ALTER TABLE worker_documents ADD CONSTRAINT workforce_document_status CHECK (status IN ('PREPARING', 'FAILED', 'ISSUED', 'REVOKED', 'SUPERSEDED'));
ALTER TABLE worker_contract_revisions ADD CONSTRAINT workforce_revision_status CHECK (status IN ('DRAFT', 'ISSUED', 'WITHDRAWN', 'SUPERSEDED', 'ENDED'));
ALTER TABLE worker_document_requests ADD CONSTRAINT workforce_request_status CHECK (status IN ('OPEN', 'RESOLVED'));
ALTER TABLE worker_document_shares ADD CONSTRAINT workforce_share_expiry CHECK (expires_at > created_at);
ALTER TABLE worker_engagements ADD CONSTRAINT workforce_engagement_kind CHECK (kind IN ('EMPLOYEE', 'CONTRACTOR', 'INTERN', 'APPRENTICE', 'VOLUNTEER', 'OTHER'));

ALTER TABLE worker_contract_revisions ADD COLUMN issuer_snapshot JSONB;
ALTER TABLE worker_contract_revisions ADD COLUMN expires_on DATE;
ALTER TABLE workforce_settings ADD COLUMN contract_templates JSONB NOT NULL DEFAULT '[]';

ALTER TABLE worker_contract_revisions ADD COLUMN issued_pdf_asset_id UUID;
ALTER TABLE worker_contract_revisions ADD CONSTRAINT worker_revision_pdf_asset_fkey FOREIGN KEY (issued_pdf_asset_id, workspace_id) REFERENCES worker_assets(id, workspace_id) ON DELETE RESTRICT ON UPDATE CASCADE;
