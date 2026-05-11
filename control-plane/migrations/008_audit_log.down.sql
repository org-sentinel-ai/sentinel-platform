DROP INDEX IF EXISTS idx_audit_action;
DROP INDEX IF EXISTS idx_audit_actor;
ALTER TABLE audit_log DROP COLUMN IF EXISTS metadata;
ALTER TABLE audit_log DROP COLUMN IF EXISTS request_id;
