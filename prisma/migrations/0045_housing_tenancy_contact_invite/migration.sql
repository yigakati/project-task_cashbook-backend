-- AlterTable: track origin on contact_link_requests (e.g. 'HOUSING' vs ordinary contact requests)
ALTER TABLE "contact_link_requests"
ADD COLUMN "source" TEXT;

-- AlterTable: attach optional pending ContactLinkRequest to HousingTenancy
ALTER TABLE "housing_tenancies"
ADD COLUMN "pending_contact_link_request_id" UUID;

-- CreateIndex
CREATE INDEX "housing_tenancies_pending_contact_link_request_id_idx"
ON "housing_tenancies"("pending_contact_link_request_id");

-- AddForeignKey
ALTER TABLE "housing_tenancies"
ADD CONSTRAINT "housing_tenancies_pending_contact_link_request_id_fkey"
FOREIGN KEY ("pending_contact_link_request_id")
REFERENCES "contact_link_requests"("id")
ON DELETE SET NULL
ON UPDATE CASCADE;

-- One-time repair: reactivate any soft-deleted contacts that were attached to an
-- ACTIVE ContactLink before active-only matching was enforced.
UPDATE "contacts" c
SET "is_active" = true
FROM "contact_links" cl
WHERE c."contact_link_id" = cl."id"
  AND cl."state" = 'ACTIVE'
  AND c."is_active" = false;
