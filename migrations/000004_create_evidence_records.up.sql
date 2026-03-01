-- evidence_records: links events to their cryptographic proofs and WORM storage.
--
-- event_hash and previous_hash are raw SHA-256 bytes (32 bytes each).
-- These are the binary hashes from the chain formula:
-- H(eᵢ) = SHA256(serialize(eᵢ) ∥ roughtime_proofᵢ ∥ H(eᵢ₋₁))
--
-- merkle_inclusion_proof is a PostgreSQL array of raw byte hashes (BYTEA[]).
-- Each element is a 32-byte sibling hash from leaf to root in the Merkle tree.
--
-- The UNIQUE constraint on (chain_id, chain_position) enforces that no two
-- events can occupy the same position in a hash chain. Violating this would
-- indicate a fork in the chain, which is a system integrity failure.
--
-- storage_location is the S3 URI pointing to the WORM-locked object in MinIO
-- (e.g., "s3://dcl-evidence/batch-001/evt-0007").
--
-- stored_at uses NOW() intentionally — this is a database audit timestamp
-- recording when the evidence was committed to PostgreSQL, not a business
-- logic timestamp. The clock interface constraint (Critical Constraint 5)
-- applies to Go code only, not to PostgreSQL defaults.
--
-- Serves Invariant 1 (Immutability): the evidence chain is verifiable.

CREATE TABLE evidence_records (
    event_id                 TEXT PRIMARY KEY REFERENCES events(event_id),
    event_hash               BYTEA NOT NULL,
    previous_hash            BYTEA NOT NULL,
    chain_id                 TEXT NOT NULL,
    chain_position           BIGINT NOT NULL,
    merkle_root              BYTEA NOT NULL,
    merkle_inclusion_proof   BYTEA[] NOT NULL,
    storage_location         TEXT NOT NULL,
    worm_lock_until          TIMESTAMPTZ NOT NULL,
    stored_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(chain_id, chain_position)
);

CREATE INDEX idx_evidence_chain_id ON evidence_records(chain_id);
CREATE INDEX idx_evidence_stored_at ON evidence_records(stored_at);
