-- Add email_verified_at to distinguish unverified accounts from admin-disabled accounts
ALTER TABLE "users" ADD COLUMN "email_verified_at" TIMESTAMP(3);

-- Backfill existing active accounts so future admin deactivation returns USER_INACTIVE
UPDATE "users"
SET "email_verified_at" = "created_at"
WHERE "is_active" = true AND "email_verified_at" IS NULL;
