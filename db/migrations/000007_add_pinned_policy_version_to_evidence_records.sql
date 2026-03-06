-- Add pinned_policy_version to evidence_records for deterministic replay.
-- Replay must load the exact policy version used during ingestion.
-- NULL for pre-Week-6 records (legacy fallback to latest policy).

ALTER TABLE evidence_records
ADD COLUMN IF NOT EXISTS pinned_policy_version BIGINT;

COMMENT ON COLUMN evidence_records.pinned_policy_version IS
'Policy snapshot version active during event ingestion.
Replay must load this version for deterministic reproduction.
NULL for pre-Week-6 records.';
