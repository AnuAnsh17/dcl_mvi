-- replay_verdicts: stores the output of the deterministic replay engine.
--
-- rule_results stores the array of RuleResult as JSONB. Each entry contains:
--   { "rule": "ConsentValidity", "passed": true, "reason": "..." }
-- This is treated as opaque storage — verdict logic is never derived from
-- JSONB queries.
--
-- verdict_hash is raw SHA-256 bytes (32 bytes). It is the hash of the
-- complete verdict output, proving the verdict was not altered after
-- generation (Invariant 1: Immutability).
--
-- injected_time is the time that was injected into the replay engine during
-- evaluation — NOT the wall-clock time of execution. The replay engine
-- NEVER calls time.Now() (Critical Constraint 2). This field records the
-- exact time used for deterministic evaluation (Invariant 3).
--
-- created_at is the wall-clock time the replay was executed. It is distinct
-- from injected_time. created_at uses NOW() intentionally — this is a
-- database audit timestamp only, not a business logic timestamp.
-- The clock interface constraint applies to Go code, not PostgreSQL defaults.

CREATE TABLE replay_verdicts (
    event_id          TEXT PRIMARY KEY REFERENCES events(event_id),
    verdict           TEXT NOT NULL,
    rule_results      JSONB NOT NULL,
    replay_count      INTEGER NOT NULL,
    all_identical     BOOLEAN NOT NULL,
    verdict_hash      BYTEA NOT NULL,
    engine_version    TEXT NOT NULL,
    injected_time     TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_verdicts_verdict ON replay_verdicts(verdict);
CREATE INDEX idx_verdicts_created_at ON replay_verdicts(created_at);
