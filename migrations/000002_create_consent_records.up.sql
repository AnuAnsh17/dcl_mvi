-- consent_records: stores consent state for data subjects.
--
-- CRITICAL (Constraint 3):
-- is_active is for OPERATIONAL use only (e.g., UI dashboards, admin queries).
-- The policy engine and replay engine MUST compute consent validity from
-- granted_at, expires_at, and revoked_at relative to the injected event time.
-- They MUST NEVER read is_active. Reading is_active breaks deterministic
-- replay because it reflects current state, not historical state at event time.
--
-- Column types match the proto ConsentRecord (dcl.v1.ConsentRecord).
-- revoked_at is nullable — NULL means consent has not been revoked.
-- Serves Invariant 3 (Deterministic Replayability) and
-- Invariant 4 (Legal Evidence Readiness).

CREATE TABLE consent_records (
    consent_id            TEXT PRIMARY KEY,
    subject_id            TEXT NOT NULL,
    consent_version       TEXT NOT NULL,
    granted_at            TIMESTAMPTZ NOT NULL,
    expires_at            TIMESTAMPTZ NOT NULL,
    permitted_purposes    TEXT[] NOT NULL,
    permitted_categories  TEXT[] NOT NULL,
    is_active             BOOLEAN NOT NULL DEFAULT true,
    revoked_at            TIMESTAMPTZ
);

CREATE INDEX idx_consent_subject_id ON consent_records(subject_id);
CREATE INDEX idx_consent_granted_at ON consent_records(granted_at);
