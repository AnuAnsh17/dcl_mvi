CREATE INDEX IF NOT EXISTS idx_evidence_chain_segment
ON evidence_records(chain_id, chain_position);

COMMENT ON INDEX idx_evidence_chain_segment IS
'Accelerates chain segment exports and audit queries.';
