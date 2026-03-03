-- UP
ALTER TABLE evidence_records
ALTER COLUMN merkle_root DROP NOT NULL;

ALTER TABLE evidence_records
ALTER COLUMN merkle_inclusion_proof DROP NOT NULL;

-- DOWN
ALTER TABLE evidence_records
ALTER COLUMN merkle_root SET NOT NULL;

ALTER TABLE evidence_records
ALTER COLUMN merkle_inclusion_proof SET NOT NULL;
