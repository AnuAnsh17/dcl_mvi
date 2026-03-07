// Package storage defines the storage contracts for DCL.
//
// These interfaces abstract the persistence layer. Implementations may be
// PostgreSQL (production), in-memory (testing), or any other backend.
//
// TEMPORAL QUERIES:
// All temporal queries use injected time parameters. Implementations MUST NOT
// call time.Now() internally — the caller provides the time. This ensures
// deterministic replayability (Invariant 3, Critical Constraint 2).
//
// CONSENT QUERIES:
// The is_active column is NEVER queried (Critical Constraint 3). Consent
// validity is always computed from granted_at, expires_at, and revoked_at
// relative to the injected time parameter.
package storage

import (
	"context"
	"time"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// EventStore persists and retrieves raw events.
type EventStore interface {
	// InsertEvent stores a raw event exactly as received.
	InsertEvent(ctx context.Context, event *dclv1.Event) error

	// GetEvent retrieves a single event by its unique event_id.
	GetEvent(ctx context.Context, eventID string) (*dclv1.Event, error)

	// ListEventsBySubject returns all events for a given subject, ordered
	// by event_time ASC.
	ListEventsBySubject(ctx context.Context, subjectID string) ([]*dclv1.Event, error)
}

// ConsentStore persists and retrieves consent records.
type ConsentStore interface {
	// InsertConsent stores a consent record.
	InsertConsent(ctx context.Context, consent *dclv1.ConsentRecord) error

	// GetConsent retrieves a consent record by its unique consent_id.
	GetConsent(ctx context.Context, consentID string) (*dclv1.ConsentRecord, error)

	// GetActiveConsentForSubject returns the most recently granted consent
	// that is active at the given time for the specified subject.
	//
	// "Active" means:
	//   - granted_at <= at
	//   - expires_at > at
	//   - (revoked_at IS NULL OR revoked_at > at)
	//
	// This method MUST NOT use the is_active column (Critical Constraint 3).
	// The 'at' time.Time parameter is ALWAYS injected by the caller.
	// Implementations MUST NOT call time.Now() internally.
	GetActiveConsentForSubject(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error)
}

// PolicyStore persists and retrieves frozen policy snapshots.
type PolicyStore interface {
	// InsertPolicy stores a frozen policy snapshot.
	InsertPolicy(ctx context.Context, policy *dclv1.PolicySnapshot) error

	// GetPolicy retrieves a policy snapshot by its version string.
	GetPolicy(ctx context.Context, policyVersion uint64) (*dclv1.PolicySnapshot, error)

	// GetLatestPolicy returns the most recently captured policy snapshot.
	GetLatestPolicy(ctx context.Context) (*dclv1.PolicySnapshot, error)

	// GetPolicyByVersion retrieves a policy snapshot by its numeric version.
	// Used by the replayer to load the exact policy pinned on an EvidenceRecord.
	GetPolicyByVersion(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error)
}

// EvidenceStore persists and retrieves evidence records linking events
// to their cryptographic proofs.
type EvidenceStore interface {
	// InsertEvidence stores an evidence record.
	InsertEvidence(ctx context.Context, evidence *dclv1.EvidenceRecord) error

	// GetEvidence retrieves an evidence record by its event_id.
	GetEvidence(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error)

	// GetChainTip returns the latest evidence record in the chain AND its
	// chain_position. Used by the hash chain builder to determine
	// previous_hash and the next position.
	//
	// Returns nil, -1, nil if the chain is empty (no records for this chain_id).
	GetChainTip(ctx context.Context, chainID string) (*dclv1.EvidenceRecord, int64, error)

	// GetChainSegment returns evidence records for a chain segment.
	// Records are ordered by chain_position ASC.
	GetChainSegment(ctx context.Context, chainID string, from int64, to int64) ([]*dclv1.EvidenceRecord, error)

	// UpdateEvidenceFinalization updates the merkle_root and
	// merkle_inclusion_proof for an existing evidence record.
	// Used by the builder after tree construction.
	UpdateEvidenceFinalization(ctx context.Context, eventID string, root []byte, proof [][]byte) error
}

// VerdictStore persists and retrieves replay verdicts.
type VerdictStore interface {
	// InsertVerdict stores a replay verdict for a given event.
	//
	// eventID is passed separately because ReplayVerdict does NOT contain
	// event_id as a proto field. event_id is a storage-layer foreign key,
	// not an evidence field. This separation is intentional.
	InsertVerdict(ctx context.Context, verdict *dclv1.ReplayVerdict, eventID string) error

	// GetVerdict retrieves a replay verdict by event_id.
	GetVerdict(ctx context.Context, eventID string) (*dclv1.ReplayVerdict, error)
}
