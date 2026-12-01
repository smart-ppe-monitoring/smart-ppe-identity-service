-- Drop legacy tables previously migrated to smart-ppe-notification-service and smart-ppe-media-service
ALTER TABLE IF EXISTS "email_notifications" DROP CONSTRAINT IF EXISTS "email_notifications_user_id_fkey";
ALTER TABLE IF EXISTS "file_records" DROP CONSTRAINT IF EXISTS "file_records_user_id_fkey";
ALTER TABLE IF EXISTS "notifications" DROP CONSTRAINT IF EXISTS "notifications_user_id_fkey";

DROP TABLE IF EXISTS "email_notifications";
DROP TABLE IF EXISTS "file_records";
DROP TABLE IF EXISTS "notification_templates";
DROP TABLE IF EXISTS "notifications";
