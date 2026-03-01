-- events: stores raw events exactly as received from source systems.
--
-- Column types match the proto Event message (dcl.v1.Event) 1:1.
-- event_time uses TIMESTAMPTZ to preserve timezone information — events
-- originate from systems in different timezones, and UTC normalization
-- happens at the application layer, not in storage.
--
-- This table is the source of truth for what happened. The hash chain,
-- Merkle tree, and evidence records reference events by event_id.
-- Serves Invariant 1 (Immutability) and Invariant 4 (Legal Evidence Readiness).

CREATE TABLE events (
    event_id        TEXT PRIMARY KEY,
    event_type      TEXT NOT NULL,
    action          TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    actor_role      TEXT NOT NULL,
    subject_id      TEXT NOT NULL,
    resource_id     TEXT NOT NULL,
    data_category   TEXT NOT NULL,
    event_time      TIMESTAMPTZ NOT NULL,
    access_purpose  TEXT NOT NULL,
    consent_id      TEXT NOT NULL,
    source_system   TEXT NOT NULL,
    denial_reason   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_events_subject_id ON events(subject_id);
CREATE INDEX idx_events_event_time ON events(event_time);
CREATE INDEX idx_events_data_category ON events(data_category);
