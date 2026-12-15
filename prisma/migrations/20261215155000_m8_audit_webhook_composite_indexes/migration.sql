-- M8 + prior composite indexes alignment for AuditLog, WebhookDelivery, and User lookups
DROP INDEX IF EXISTS "audit_logs_action_idx";
DROP INDEX IF EXISTS "audit_logs_actor_id_idx";
DROP INDEX IF EXISTS "audit_logs_target_type_target_id_idx";
DROP INDEX IF EXISTS "webhook_deliveries_webhook_endpoint_id_idx";

CREATE INDEX IF NOT EXISTS "audit_logs_target_type_target_id_created_at_idx"
  ON "audit_logs"("target_type", "target_id", "created_at" DESC);
CREATE INDEX IF NOT EXISTS "audit_logs_actor_id_created_at_idx"
  ON "audit_logs"("actor_id", "created_at" DESC);
CREATE INDEX IF NOT EXISTS "audit_logs_action_created_at_idx"
  ON "audit_logs"("action", "created_at" DESC);
CREATE INDEX IF NOT EXISTS "users_role_id_is_active_deleted_at_idx"
  ON "users"("role_id", "is_active", "deleted_at");
CREATE INDEX IF NOT EXISTS "users_is_active_deleted_at_idx"
  ON "users"("is_active", "deleted_at");
CREATE INDEX IF NOT EXISTS "webhook_deliveries_webhook_endpoint_id_created_at_idx"
  ON "webhook_deliveries"("webhook_endpoint_id", "created_at" DESC);
