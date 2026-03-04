ALTER TABLE evidence_records
ADD COLUMN IF NOT EXISTS temporal_proof JSONB;

COMMENT ON COLUMN evidence_records.temporal_proof IS
'JSON-serialized TemporalProof. Required for chain verification and
 temporal monotonicity enforcement. Null for pre-Week-3 records.';
