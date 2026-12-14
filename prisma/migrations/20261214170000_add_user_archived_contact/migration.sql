-- AlterTable
ALTER TABLE "users"
ADD COLUMN IF NOT EXISTS "archived_email" TEXT,
ADD COLUMN IF NOT EXISTS "archived_phone_number" TEXT;
