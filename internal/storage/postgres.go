package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// PostgresStore implements all 5 storage interfaces using database/sql.
// It holds only a *sql.DB — no ORM, no query builder, no global state.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore creates a new PostgresStore.
func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

// ---------------------------------------------------------------------------
// EventStore
// ---------------------------------------------------------------------------

// InsertEvent stores a raw event with all 13 columns.
func (s *PostgresStore) InsertEvent(ctx context.Context, event *dclv1.Event) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO events (
			event_id, event_type, action, actor_id, actor_role,
			subject_id, resource_id, data_category, event_time,
			access_purpose, consent_id, source_system, denial_reason
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		event.EventId,
		event.EventType,
		event.Action,
		event.ActorId,
		event.ActorRole,
		event.SubjectId,
		event.ResourceId,
		event.DataCategory,
		event.EventTime.AsTime(),
		event.AccessPurpose,
		event.ConsentId,
		event.SourceSystem,
		event.DenialReason,
	)
	if err != nil {
		return fmt.Errorf("PostgresStore.InsertEvent: %w", err)
	}
	return nil
}

// GetEvent retrieves a single event by event_id.
func (s *PostgresStore) GetEvent(ctx context.Context, eventID string) (*dclv1.Event, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT event_id, event_type, action, actor_id, actor_role,
			subject_id, resource_id, data_category, event_time,
			access_purpose, consent_id, source_system, denial_reason
		FROM events WHERE event_id = $1`, eventID)

	e := &dclv1.Event{}
	var eventTime time.Time
	err := row.Scan(
		&e.EventId, &e.EventType, &e.Action, &e.ActorId, &e.ActorRole,
		&e.SubjectId, &e.ResourceId, &e.DataCategory, &eventTime,
		&e.AccessPurpose, &e.ConsentId, &e.SourceSystem, &e.DenialReason,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.GetEvent: %w", err)
	}
	e.EventTime = timestamppb.New(eventTime)
	return e, nil
}

// ListEventsBySubject returns all events for a subject, ordered by event_time ASC.
func (s *PostgresStore) ListEventsBySubject(ctx context.Context, subjectID string) ([]*dclv1.Event, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT event_id, event_type, action, actor_id, actor_role,
			subject_id, resource_id, data_category, event_time,
			access_purpose, consent_id, source_system, denial_reason
		FROM events WHERE subject_id = $1 ORDER BY event_time ASC`, subjectID)
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.ListEventsBySubject: %w", err)
	}
	defer rows.Close()

	var events []*dclv1.Event
	for rows.Next() {
		e := &dclv1.Event{}
		var eventTime time.Time
		if err := rows.Scan(
			&e.EventId, &e.EventType, &e.Action, &e.ActorId, &e.ActorRole,
			&e.SubjectId, &e.ResourceId, &e.DataCategory, &eventTime,
			&e.AccessPurpose, &e.ConsentId, &e.SourceSystem, &e.DenialReason,
		); err != nil {
			return nil, fmt.Errorf("PostgresStore.ListEventsBySubject: %w", err)
		}
		e.EventTime = timestamppb.New(eventTime)
		events = append(events, e)
	}
	return events, rows.Err()
}

// ---------------------------------------------------------------------------
// ConsentStore
// ---------------------------------------------------------------------------

// InsertConsent stores a consent record. Handles nullable revoked_at.
func (s *PostgresStore) InsertConsent(ctx context.Context, consent *dclv1.ConsentRecord) error {
	var revokedAt *time.Time
	if consent.RevokedAt != nil && consent.RevokedAt.IsValid() {
		t := consent.RevokedAt.AsTime()
		revokedAt = &t
	}

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO consent_records (
			consent_id, subject_id, consent_version, granted_at, expires_at,
			permitted_purposes, permitted_categories, is_active, revoked_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		consent.ConsentId,
		consent.SubjectId,
		consent.ConsentVersion,
		consent.GrantedAt.AsTime(),
		consent.ExpiresAt.AsTime(),
		pq.Array(consent.PermittedPurposes),
		pq.Array(consent.PermittedCategories),
		consent.IsActive,
		revokedAt,
	)
	if err != nil {
		return fmt.Errorf("PostgresStore.InsertConsent: %w", err)
	}
	return nil
}

// GetConsent retrieves a consent record by consent_id. Scans nullable revoked_at.
func (s *PostgresStore) GetConsent(ctx context.Context, consentID string) (*dclv1.ConsentRecord, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT consent_id, subject_id, consent_version, granted_at, expires_at,
			permitted_purposes, permitted_categories, is_active, revoked_at
		FROM consent_records WHERE consent_id = $1`, consentID)

	c := &dclv1.ConsentRecord{}
	var grantedAt, expiresAt time.Time
	var revokedAt *time.Time
	var purposes, categories []string

	err := row.Scan(
		&c.ConsentId, &c.SubjectId, &c.ConsentVersion,
		&grantedAt, &expiresAt,
		pq.Array(&purposes), pq.Array(&categories),
		&c.IsActive, &revokedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.GetConsent: %w", err)
	}

	c.GrantedAt = timestamppb.New(grantedAt)
	c.ExpiresAt = timestamppb.New(expiresAt)
	c.PermittedPurposes = purposes
	c.PermittedCategories = categories
	if revokedAt != nil {
		c.RevokedAt = timestamppb.New(*revokedAt)
	}
	return c, nil
}

// GetActiveConsentForSubject returns the most recently granted consent that is
// active at the given time for the specified subject.
//
// This query NEVER filters on is_active (Critical Constraint 3).
// The 'at' parameter is always injected by the caller — this method
// NEVER calls time.Now() internally.
func (s *PostgresStore) GetActiveConsentForSubject(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
	// ORDER BY granted_at DESC, consent_id ASC ensures deterministic selection
	// when multiple consents share the same granted_at timestamp.
	// consent_id is unique — this tiebreaker eliminates Invariant 3 violations
	// on the fallback consent fetch path.
	row := s.db.QueryRowContext(ctx,
		`SELECT consent_id, subject_id, consent_version, granted_at, expires_at,
			permitted_purposes, permitted_categories, is_active, revoked_at
		FROM consent_records
		WHERE subject_id = $1
		  AND granted_at <= $2
		  AND expires_at > $2
		  AND (revoked_at IS NULL OR revoked_at > $2)
		ORDER BY granted_at DESC, consent_id ASC
		LIMIT 1`, subjectID, at)

	c := &dclv1.ConsentRecord{}
	var grantedAt, expiresAt time.Time
	var revokedAt *time.Time
	var purposes, categories []string

	err := row.Scan(
		&c.ConsentId, &c.SubjectId, &c.ConsentVersion,
		&grantedAt, &expiresAt,
		pq.Array(&purposes), pq.Array(&categories),
		&c.IsActive, &revokedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.GetActiveConsentForSubject: %w", err)
	}

	c.GrantedAt = timestamppb.New(grantedAt)
	c.ExpiresAt = timestamppb.New(expiresAt)
	c.PermittedPurposes = purposes
	c.PermittedCategories = categories
	if revokedAt != nil {
		c.RevokedAt = timestamppb.New(*revokedAt)
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// PolicyStore
// ---------------------------------------------------------------------------

// InsertPolicy stores a frozen policy snapshot.
// The full PolicySnapshot is serialized as JSONB into snapshot_data.
// Scalar fields (policy_version, policy_hash, captured_at, regulatory_basis)
// are also stored as row-level columns for indexing and direct access.
func (s *PostgresStore) InsertPolicy(ctx context.Context, policy *dclv1.PolicySnapshot) error {
	snapshotJSON, err := protojson.Marshal(policy)
	if err != nil {
		return fmt.Errorf("PostgresStore.InsertPolicy: marshal snapshot: %w", err)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO policy_snapshots (
			policy_version, policy_hash, captured_at, regulatory_basis, snapshot_data
		) VALUES ($1,$2,$3,$4,$5)`,
		policy.PolicyVersion,
		policy.PolicyHash,
		policy.CapturedAt.AsTime(),
		policy.RegulatoryBasis,
		snapshotJSON,
	)
	if err != nil {
		return fmt.Errorf("PostgresStore.InsertPolicy: %w", err)
	}
	return nil
}

// GetPolicy retrieves a policy snapshot by version.
//
// Reconstruction logic:
//  1. Scan snapshot_data JSONB → unmarshal into *dclv1.PolicySnapshot.
//     This gives role_authorizations and retention_rules from the JSONB.
//  2. Scan row-level scalar columns: policy_version, policy_hash,
//     captured_at, regulatory_basis.
//  3. Overwrite the unmarshaled proto's scalar fields with row-level values.
//     Row columns are AUTHORITATIVE for scalars; JSONB is authoritative for
//     nested repeated fields.
func (s *PostgresStore) GetPolicy(ctx context.Context, policyVersion uint64) (*dclv1.PolicySnapshot, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT policy_version, policy_hash, captured_at, regulatory_basis, snapshot_data
		FROM policy_snapshots WHERE policy_version = CAST($1 AS TEXT)`, policyVersion)
	return s.scanPolicy(row)
}

// GetLatestPolicy returns the most recently captured policy snapshot.
//
// Uses the same reconstruction logic as GetPolicy:
// row scalars are authoritative, JSONB provides nested repeated fields.
func (s *PostgresStore) GetLatestPolicy(ctx context.Context) (*dclv1.PolicySnapshot, error) {
	// Secondary sort on policy_version ensures deterministic selection
	// when two snapshots share the same captured_at timestamp.
	row := s.db.QueryRowContext(ctx,
		`SELECT policy_version, policy_hash, captured_at, regulatory_basis, snapshot_data
		FROM policy_snapshots ORDER BY captured_at DESC, policy_version DESC LIMIT 1`)
	return s.scanPolicy(row)
}

// scanPolicy reconstructs a PolicySnapshot from a database row.
func (s *PostgresStore) scanPolicy(row *sql.Row) (*dclv1.PolicySnapshot, error) {
	var version uint64
	var regulatoryBasis string
	var policyHash []byte
	var capturedAt time.Time
	var snapshotData []byte

	err := row.Scan(&version, &policyHash, &capturedAt, &regulatoryBasis, &snapshotData)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.scanPolicy: %w", err)
	}

	// Step 1: Unmarshal JSONB → proto (gives nested role_authorizations, retention_rules).
	policy := &dclv1.PolicySnapshot{}
	if err := protojson.Unmarshal(snapshotData, policy); err != nil {
		return nil, fmt.Errorf("PostgresStore.scanPolicy: unmarshal snapshot: %w", err)
	}

	// Steps 2-3: Overwrite scalar fields with row-level values (authoritative).
	policy.PolicyVersion = version
	policy.PolicyHash = policyHash
	policy.CapturedAt = timestamppb.New(capturedAt)
	policy.RegulatoryBasis = regulatoryBasis

	return policy, nil
}

// ---------------------------------------------------------------------------
// EvidenceStore
// ---------------------------------------------------------------------------

// InsertEvidence stores an evidence record.
// stored_at uses database NOW() — audit timestamp only (not business logic time).
//
// EvidenceRecord is immutable once inserted.
// After persistence the following fields must never change:
//
//	EventHash
//	PreviousHash
//	ChainPosition
//	TemporalProof
//	PinnedPolicyVersion
//
// This immutability property is required for forensic integrity
// and deterministic replay guarantees.
func (s *PostgresStore) InsertEvidence(ctx context.Context, evidence *dclv1.EvidenceRecord) error {
	// Convert merkle_inclusion_proof from [][]byte to a format pq.Array can handle.
	proofBytes := make([][]byte, len(evidence.MerkleInclusionProof))
	copy(proofBytes, evidence.MerkleInclusionProof)

	if evidence.ChainPosition > math.MaxInt64 {
		return fmt.Errorf("storage: chain_position overflow: exceeds int64 range")
	}
	chainPos := int64(evidence.ChainPosition)

	// TemporalProof is stored as JSONB using protojson encoding.
	// Required for: temporal monotonicity guard, HashEvent recomputation,
	// chain verification, and standalone verifier (Week 5).
	// Records inserted before Week 3 will have nil TemporalProof — this is expected.
	var temporalProofJSON []byte
	if evidence.TemporalProof != nil {
		var err error
		temporalProofJSON, err = protojson.Marshal(evidence.TemporalProof)
		if err != nil {
			return fmt.Errorf("PostgresStore.InsertEvidence: failed to marshal temporal_proof: %w", err)
		}
	}

	// If pinned_policy_version is zero, store NULL (pre-Week-6 records).
	var pinnedPolicyVersion *int64
	if evidence.PinnedPolicyVersion > 0 {
		v := int64(evidence.PinnedPolicyVersion)
		pinnedPolicyVersion = &v
	}

	// Convert timestamppb to sql.NullTime
	var wormLock sql.NullTime
	if evidence.WormLockUntil != nil && evidence.WormLockUntil.IsValid() {
		wormLock = sql.NullTime{
			Time:  evidence.WormLockUntil.AsTime(),
			Valid: true,
		}
	}

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO evidence_records (
			event_id, event_hash, previous_hash, chain_id, chain_position,
			merkle_root, merkle_inclusion_proof, storage_location, worm_lock_until,
			temporal_proof, pinned_policy_version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		evidence.EventId,
		evidence.EventHash,
		evidence.PreviousHash,
		evidence.ChainId,
		chainPos,
		evidence.MerkleRoot,
		pq.Array(proofBytes),
		evidence.StorageLocation,
		wormLock,
		temporalProofJSON,
		pinnedPolicyVersion,
	)
	if err != nil {
		return fmt.Errorf("PostgresStore.InsertEvidence: %w", err)
	}
	return nil
}

// GetEvidence retrieves an evidence record by event_id.
func (s *PostgresStore) GetEvidence(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT event_id, event_hash, previous_hash, chain_id, chain_position,
			merkle_root, merkle_inclusion_proof, storage_location, worm_lock_until, stored_at,
			temporal_proof, pinned_policy_version
		FROM evidence_records WHERE event_id = $1`, eventID)

	e := &dclv1.EvidenceRecord{}
	var wormLockUntil, storedAt time.Time
	var proofBytes [][]byte
	var dbPos int64
	var temporalProofJSON []byte
	var pinnedPolicyVersion sql.NullInt64

	err := row.Scan(
		&e.EventId, &e.EventHash, &e.PreviousHash,
		&e.ChainId, &dbPos,
		&e.MerkleRoot, pq.Array(&proofBytes),
		&e.StorageLocation, &wormLockUntil, &storedAt,
		&temporalProofJSON, &pinnedPolicyVersion,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.GetEvidence: %w", err)
	}

	if dbPos < 0 {
		return nil, fmt.Errorf("storage: negative chain_position in database")
	}
	e.ChainPosition = uint64(dbPos)

	e.MerkleInclusionProof = proofBytes
	e.WormLockUntil = timestamppb.New(wormLockUntil)
	e.StoredAt = timestamppb.New(storedAt)

	// TemporalProof is stored as JSONB using protojson encoding.
	if len(temporalProofJSON) > 0 {
		e.TemporalProof = &dclv1.TemporalProof{}
		if err := protojson.Unmarshal(temporalProofJSON, e.TemporalProof); err != nil {
			return nil, fmt.Errorf("PostgresStore.GetEvidence: failed to unmarshal temporal_proof: %w", err)
		}
	}

	if pinnedPolicyVersion.Valid {
		e.PinnedPolicyVersion = uint64(pinnedPolicyVersion.Int64)
	}

	return e, nil
}

// GetChainTip returns the latest evidence record in the chain and its
// chain_position. Used to determine previous_hash and next position.
// Returns nil, -1, nil if the chain is empty.
func (s *PostgresStore) GetChainTip(ctx context.Context, chainID string) (*dclv1.EvidenceRecord, int64, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT event_id, event_hash, previous_hash, chain_id, chain_position,
			merkle_root, merkle_inclusion_proof, storage_location, worm_lock_until, stored_at,
			temporal_proof, pinned_policy_version
		FROM evidence_records
		WHERE chain_id = $1
		ORDER BY chain_position DESC
		LIMIT 1`, chainID)

	e := &dclv1.EvidenceRecord{}
	var wormLockUntil, storedAt time.Time
	var proofBytes [][]byte
	var dbPos int64
	var temporalProofJSON []byte
	var pinnedPolicyVersion sql.NullInt64

	err := row.Scan(
		&e.EventId, &e.EventHash, &e.PreviousHash,
		&e.ChainId, &dbPos,
		&e.MerkleRoot, pq.Array(&proofBytes),
		&e.StorageLocation, &wormLockUntil, &storedAt,
		&temporalProofJSON, &pinnedPolicyVersion,
	)
	if err == sql.ErrNoRows {
		return nil, -1, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("PostgresStore.GetChainTip: %w", err)
	}

	if dbPos < 0 {
		return nil, 0, fmt.Errorf("storage: negative chain_position in database")
	}
	e.ChainPosition = uint64(dbPos)

	e.MerkleInclusionProof = proofBytes
	e.WormLockUntil = timestamppb.New(wormLockUntil)
	e.StoredAt = timestamppb.New(storedAt)

	if len(temporalProofJSON) > 0 {
		e.TemporalProof = &dclv1.TemporalProof{}
		if err := protojson.Unmarshal(temporalProofJSON, e.TemporalProof); err != nil {
			return nil, 0, fmt.Errorf("PostgresStore.GetChainTip: failed to unmarshal temporal_proof: %w", err)
		}
	}

	if pinnedPolicyVersion.Valid {
		e.PinnedPolicyVersion = uint64(pinnedPolicyVersion.Int64)
	}

	return e, dbPos, nil
}

// GetPolicyByVersion retrieves a policy snapshot by its numeric version.
// Used by the replayer to load the exact policy pinned on an EvidenceRecord.
// Returns nil, nil if not found.
func (s *PostgresStore) GetPolicyByVersion(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT policy_version, policy_hash, captured_at, regulatory_basis, snapshot_data
		FROM policy_snapshots
		WHERE policy_version = CAST($1 AS TEXT)`, version)
	return s.scanPolicy(row)
}

// UpdateEvidenceFinalization updates the merkle_root and merkle_inclusion_proof
// for an existing evidence record.
func (s *PostgresStore) UpdateEvidenceFinalization(ctx context.Context, eventID string, root []byte, proof [][]byte) error {
	// Convert merkle_inclusion_proof from [][]byte to a format pq.Array can handle.
	proofBytes := make([][]byte, len(proof))
	copy(proofBytes, proof)

	_, err := s.db.ExecContext(ctx,
		`UPDATE evidence_records
		SET merkle_root = $1, merkle_inclusion_proof = $2
		WHERE event_id = $3`,
		root, pq.Array(proofBytes), eventID)
	if err != nil {
		return fmt.Errorf("PostgresStore.UpdateEvidenceFinalization: %w", err)
	}
	return nil
}

// GetChainSegment returns evidence records for a chain segment.
// Records are ordered by chain_position ASC.
func (s *PostgresStore) GetChainSegment(ctx context.Context, chainID string, from int64, to int64) ([]*dclv1.EvidenceRecord, error) {
	if to < from {
		return nil, fmt.Errorf(
			"postgres.GetChainSegment: invalid range: from %d > to %d",
			from, to)
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT event_id, event_hash, previous_hash, chain_id, chain_position,
			merkle_root, merkle_inclusion_proof, storage_location, worm_lock_until, stored_at,
			temporal_proof, pinned_policy_version
		FROM evidence_records
		WHERE chain_id = $1
		  AND chain_position >= $2
		  AND chain_position <= $3
		ORDER BY chain_position ASC`, chainID, from, to)
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.GetChainSegment: %w", err)
	}
	defer rows.Close()

	var records []*dclv1.EvidenceRecord
	for rows.Next() {
		e := &dclv1.EvidenceRecord{}
		var wormLockUntil, storedAt time.Time
		var proofBytes [][]byte
		var dbPos int64
		var temporalProofJSON []byte
		var pinnedPolicyVersion sql.NullInt64

		if err := rows.Scan(
			&e.EventId, &e.EventHash, &e.PreviousHash,
			&e.ChainId, &dbPos,
			&e.MerkleRoot, pq.Array(&proofBytes),
			&e.StorageLocation, &wormLockUntil, &storedAt,
			&temporalProofJSON, &pinnedPolicyVersion,
		); err != nil {
			return nil, fmt.Errorf("PostgresStore.GetChainSegment: %w", err)
		}

		if dbPos < 0 {
			return nil, fmt.Errorf("storage: negative chain_position in database")
		}
		e.ChainPosition = uint64(dbPos)
		e.MerkleInclusionProof = proofBytes
		e.WormLockUntil = timestamppb.New(wormLockUntil)
		e.StoredAt = timestamppb.New(storedAt)

		if len(temporalProofJSON) > 0 {
			e.TemporalProof = &dclv1.TemporalProof{}
			if err := protojson.Unmarshal(temporalProofJSON, e.TemporalProof); err != nil {
				return nil, fmt.Errorf("PostgresStore.GetChainSegment: failed to unmarshal temporal_proof: %w", err)
			}
		}

		if pinnedPolicyVersion.Valid {
			e.PinnedPolicyVersion = uint64(pinnedPolicyVersion.Int64)
		}

		records = append(records, e)
	}
	return records, rows.Err()
}

// ---------------------------------------------------------------------------
// VerdictStore
// ---------------------------------------------------------------------------

// InsertVerdict stores a replay verdict for a given event.
// eventID is passed separately because ReplayVerdict does not contain event_id.
// created_at uses database NOW() — audit timestamp only (not business logic time).
func (s *PostgresStore) InsertVerdict(ctx context.Context, verdict *dclv1.ReplayVerdict, eventID string) error {
	ruleResultsJSON, err := json.Marshal(verdict.RuleResults)
	if err != nil {
		return fmt.Errorf("PostgresStore.InsertVerdict: marshal rule_results: %w", err)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO replay_verdicts (
			event_id, verdict, rule_results, replay_count, all_identical,
			verdict_hash, engine_version, injected_time
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		eventID,
		verdict.Verdict,
		ruleResultsJSON,
		verdict.ReplayCount,
		verdict.AllIdentical,
		verdict.VerdictHash,
		verdict.EngineVersion,
		verdict.InjectedTime.AsTime(),
	)
	if err != nil {
		return fmt.Errorf("PostgresStore.InsertVerdict: %w", err)
	}
	return nil
}

// GetVerdict retrieves a replay verdict by event_id.
func (s *PostgresStore) GetVerdict(ctx context.Context, eventID string) (*dclv1.ReplayVerdict, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT event_id, verdict, rule_results, replay_count, all_identical,
			verdict_hash, engine_version, injected_time, created_at
		FROM replay_verdicts WHERE event_id = $1`, eventID)

	var evtID string
	var ruleResultsJSON []byte
	var injectedTime, createdAt time.Time
	v := &dclv1.ReplayVerdict{}

	err := row.Scan(
		&evtID, &v.Verdict, &ruleResultsJSON,
		&v.ReplayCount, &v.AllIdentical,
		&v.VerdictHash, &v.EngineVersion,
		&injectedTime, &createdAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("PostgresStore.GetVerdict: %w", err)
	}

	v.InjectedTime = timestamppb.New(injectedTime)

	// Unmarshal rule_results JSONB into proto RuleResult slice.
	if err := json.Unmarshal(ruleResultsJSON, &v.RuleResults); err != nil {
		return nil, fmt.Errorf("PostgresStore.GetVerdict: unmarshal rule_results: %w", err)
	}

	return v, nil
}
