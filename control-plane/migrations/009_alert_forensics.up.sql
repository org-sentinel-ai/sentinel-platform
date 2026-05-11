-- Forensics results returned by the LLM/forensics service are persisted
-- alongside the originating alert so that the Slack notifier and dashboard
-- can render the rich card without re-running the LLM.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS post_mortem_md TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS safe_pin_patch JSONB;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS slack_card JSONB;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS drift BOOLEAN NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS idx_alerts_drift ON alerts(drift);
