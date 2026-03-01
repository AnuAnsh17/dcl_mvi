-- policy_snapshots: stores frozen-in-time captures of DPDP policy rules.
--
-- snapshot_data stores the full PolicySnapshot as JSONB, including the nested
-- role_authorizations and retention_rules arrays. This is treated as opaque
-- storage — no policy logic is derived by querying JSONB fields in SQL.
-- The Go policy engine receives PolicySnapshot structs as parameters.
--
-- policy_hash is raw SHA-256 bytes (32 bytes). It proves the snapshot was
-- not modified after capture (Invariant 1: Immutability).
--
-- CRITICAL (Constraint 4):
-- The policy engine NEVER queries this table during evaluation. Snapshots
-- are loaded once and passed as parameters to pure evaluation functions.
-- This ensures Invariant 3 (Deterministic Replayability) — the engine
-- has no runtime dependency on database state.

CREATE TABLE policy_snapshots (
    policy_version    TEXT PRIMARY KEY,
    policy_hash       BYTEA NOT NULL,
    captured_at       TIMESTAMPTZ NOT NULL,
    regulatory_basis  TEXT NOT NULL,
    snapshot_data     JSONB NOT NULL
);
