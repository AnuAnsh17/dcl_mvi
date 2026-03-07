package replay

import (
	"context"
	"testing"
	"time"

	"github.com/AnuAnsh17/dcl/internal/policy"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ---------------------------------------------------------------------------
// Mock: evidence store that returns records with pinned policy version.
// ---------------------------------------------------------------------------

type mockPinnedEvidenceStore struct {
	record *dclv1.EvidenceRecord
}

func (m *mockPinnedEvidenceStore) InsertEvidence(ctx context.Context, evidence *dclv1.EvidenceRecord) error {
	return nil
}
func (m *mockPinnedEvidenceStore) GetEvidence(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
	return m.record, nil
}
func (m *mockPinnedEvidenceStore) GetChainTip(ctx context.Context, chainID string) (*dclv1.EvidenceRecord, int64, error) {
	return nil, -1, nil
}
func (m *mockPinnedEvidenceStore) GetChainSegment(ctx context.Context, chainID string, from int64, to int64) ([]*dclv1.EvidenceRecord, error) {
	return nil, nil
}

func (m *mockPinnedEvidenceStore) UpdateEvidenceFinalization(ctx context.Context, eventID string, root []byte, proof [][]byte) error {
	return nil
}

// ---------------------------------------------------------------------------
// Mock: policy store that tracks which version was requested.
// ---------------------------------------------------------------------------

type mockVersionedPolicyStore struct {
	latestPolicy      *dclv1.PolicySnapshot
	versionedPolicies map[uint64]*dclv1.PolicySnapshot
	requestedVersion  uint64
}

func (m *mockVersionedPolicyStore) InsertPolicy(ctx context.Context, policy *dclv1.PolicySnapshot) error {
	return nil
}
func (m *mockVersionedPolicyStore) GetPolicy(ctx context.Context, policyVersion uint64) (*dclv1.PolicySnapshot, error) {
	return nil, nil
}
func (m *mockVersionedPolicyStore) GetLatestPolicy(ctx context.Context) (*dclv1.PolicySnapshot, error) {
	return m.latestPolicy, nil
}
func (m *mockVersionedPolicyStore) GetPolicyByVersion(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	m.requestedVersion = version
	if p, ok := m.versionedPolicies[version]; ok {
		return p, nil
	}
	return m.latestPolicy, nil
}

func TestReplayPolicyVersionPinning(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	event := &dclv1.Event{
		EventId:       "EVT-PIN-001",
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       "employee:EMP-1042",
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-98231",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.New(at),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-PIN-001",
		SourceSystem:  "test",
	}

	consent := &dclv1.ConsentRecord{
		ConsentId:           "CNS-PIN-001",
		SubjectId:           "user:USR-98231",
		ConsentVersion:      "v3",
		PermittedPurposes:   []string{"DATA_PROCESSING", "SUPPORT"},
		PermittedCategories: []string{"FINANCIAL", "CONTACT"},
		GrantedAt:           timestamppb.New(at.Add(-24 * time.Hour)),
		ExpiresAt:           timestamppb.New(at.Add(365 * 24 * time.Hour)),
		IsActive:            false,
	}

	pinnedPolicy := &dclv1.PolicySnapshot{
		PolicyVersion:   42,
		PolicyHash:      []byte("deterministic-policy-hash"),
		CapturedAt:      timestamppb.New(at.Add(-48 * time.Hour)),
		RegulatoryBasis: "DPDP_2023",
		RoleAuthorizations: []*dclv1.RoleAuthorization{
			{
				Role:                "data_analyst",
				PermittedCategories: []string{"FINANCIAL", "CONTACT"},
				PermittedActions:    []string{"READ"},
			},
		},
		RetentionRules: []*dclv1.RetentionRule{
			{
				DataCategory:  "FINANCIAL",
				RetentionDays: 365,
			},
		},
	}

	latestPolicy := &dclv1.PolicySnapshot{
		PolicyVersion:   99,
		PolicyHash:      []byte("latest-policy-hash"),
		CapturedAt:      timestamppb.New(at.Add(-1 * time.Hour)),
		RegulatoryBasis: "DPDP_2023",
		RoleAuthorizations: []*dclv1.RoleAuthorization{
			{
				Role:                "data_analyst",
				PermittedCategories: []string{}, // empty = deny all
				PermittedActions:    []string{},
			},
		},
	}

	t.Run("replays with pinned policy version", func(t *testing.T) {
		evidenceRecord := &dclv1.EvidenceRecord{
			EventId:             "EVT-PIN-001",
			PinnedPolicyVersion: 42,
		}

		policyStore := &mockVersionedPolicyStore{
			latestPolicy: latestPolicy,
			versionedPolicies: map[uint64]*dclv1.PolicySnapshot{
				42: pinnedPolicy,
			},
		}

		r := NewReplayer(
			&mockEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return consent, nil
				},
			},
			policyStore,
			&mockPinnedEvidenceStore{record: evidenceRecord},
			policy.NewEngine(),
		)

		verdict, err := r.ReplayEvent(context.Background(), "EVT-PIN-001", at)
		if err != nil {
			t.Fatalf("ReplayEvent failed: %v", err)
		}

		if policyStore.requestedVersion != 42 {
			t.Fatalf("expected policy version 42, got %d", policyStore.requestedVersion)
		}

		if verdict.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("expected ACCESS_LAWFUL with pinned policy, got %s", verdict.Verdict)
		}
	})

	t.Run("falls back to latest for legacy records", func(t *testing.T) {
		// Legacy record: PinnedPolicyVersion = 0 (unset).
		policyStore := &mockVersionedPolicyStore{
			latestPolicy:      latestPolicy,
			versionedPolicies: map[uint64]*dclv1.PolicySnapshot{},
		}

		r := NewReplayer(
			&mockEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return consent, nil
				},
			},
			policyStore,
			&mockPinnedEvidenceStore{record: nil}, // nil = no evidence record
			policy.NewEngine(),
		)

		verdict, err := r.ReplayEvent(context.Background(), "EVT-PIN-001", at)
		if err != nil {
			t.Fatalf("ReplayEvent failed: %v", err)
		}

		if policyStore.requestedVersion != 0 {
			t.Fatalf("expected no versioned policy request for legacy record, got version %d", policyStore.requestedVersion)
		}

		// With the latest policy (which denies all), verdict should not be ACCESS_LAWFUL.
		if verdict.Verdict == "ACCESS_LAWFUL" {
			t.Fatal("expected non-ACCESS_LAWFUL with latest (restrictive) policy, but got ACCESS_LAWFUL")
		}
	})
}
