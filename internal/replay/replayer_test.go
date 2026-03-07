package replay

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/AnuAnsh17/dcl/internal/policy"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

type mockEventStore struct {
	getEventFn func(ctx context.Context, eventID string) (*dclv1.Event, error)
}

func (m *mockEventStore) InsertEvent(ctx context.Context, event *dclv1.Event) error {
	return nil
}

func (m *mockEventStore) GetEvent(ctx context.Context, eventID string) (*dclv1.Event, error) {
	if m.getEventFn == nil {
		return nil, nil
	}
	event, err := m.getEventFn(ctx, eventID)
	if event == nil || err != nil {
		return event, err
	}
	return proto.Clone(event).(*dclv1.Event), nil
}

func (m *mockEventStore) ListEventsBySubject(ctx context.Context, subjectID string) ([]*dclv1.Event, error) {
	return nil, nil
}

type mockConsentStore struct {
	getActiveConsentForSubjectFn func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error)
}

func (m *mockConsentStore) InsertConsent(ctx context.Context, consent *dclv1.ConsentRecord) error {
	return nil
}

func (m *mockConsentStore) GetConsent(ctx context.Context, consentID string) (*dclv1.ConsentRecord, error) {
	if m.getActiveConsentForSubjectFn != nil {
		return m.getActiveConsentForSubjectFn(ctx, "", time.Time{})
	}
	return nil, nil
}

func (m *mockConsentStore) GetActiveConsentForSubject(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
	if m.getActiveConsentForSubjectFn == nil {
		return nil, nil
	}
	return m.getActiveConsentForSubjectFn(ctx, subjectID, at)
}

type mockPolicyStore struct {
	getLatestPolicyFn    func(ctx context.Context) (*dclv1.PolicySnapshot, error)
	getPolicyByVersionFn func(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error)
}

func (m *mockPolicyStore) InsertPolicy(ctx context.Context, policySnapshot *dclv1.PolicySnapshot) error {
	return nil
}

func (m *mockPolicyStore) GetPolicy(ctx context.Context, policyVersion uint64) (*dclv1.PolicySnapshot, error) {
	return nil, nil
}

func (m *mockPolicyStore) GetLatestPolicy(ctx context.Context) (*dclv1.PolicySnapshot, error) {
	if m.getLatestPolicyFn == nil {
		return nil, nil
	}
	return m.getLatestPolicyFn(ctx)
}

func (m *mockPolicyStore) GetPolicyByVersion(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	if m.getPolicyByVersionFn != nil {
		return m.getPolicyByVersionFn(ctx, version)
	}
	// fallback: delegate to getLatestPolicyFn for existing tests
	if m.getLatestPolicyFn != nil {
		return m.getLatestPolicyFn(ctx)
	}
	return nil, nil
}

type mockReplayerEvidenceStore struct{}

func (m *mockReplayerEvidenceStore) InsertEvidence(ctx context.Context, evidence *dclv1.EvidenceRecord) error {
	return nil
}
func (m *mockReplayerEvidenceStore) GetEvidence(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
	// Return nil — legacy records fall back to latest policy
	return nil, nil
}
func (m *mockReplayerEvidenceStore) GetChainTip(ctx context.Context, chainID string) (*dclv1.EvidenceRecord, int64, error) {
	return nil, -1, nil
}
func (m *mockReplayerEvidenceStore) GetChainSegment(ctx context.Context, chainID string, from int64, to int64) ([]*dclv1.EvidenceRecord, error) {
	return nil, nil
}

func (m *mockReplayerEvidenceStore) UpdateEvidenceFinalization(ctx context.Context, eventID string, root []byte, proof [][]byte) error {
	return nil
}

func TestReplay(t *testing.T) {
	t.Run("ACCESS_LAWFUL", func(t *testing.T) {
		event := buildValidEvent()
		consent := buildValidConsent()
		policySnapshot := buildValidPolicy()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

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
			&mockPolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		verdict, err := r.ReplayEvent(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("ReplayEvent failed: %v", err)
		}
		if verdict == nil {
			t.Fatal("expected non-nil verdict")
		}
		if verdict.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("verdict = %q, want %q", verdict.Verdict, "ACCESS_LAWFUL")
		}
	})

	t.Run("ACCESS_UNLAWFUL", func(t *testing.T) {
		event := buildValidEvent()
		event.Action = "DELETE"
		consent := buildValidConsent()
		policySnapshot := buildValidPolicy()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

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
			&mockPolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		verdict, err := r.ReplayEvent(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("ReplayEvent failed: %v", err)
		}
		if verdict == nil {
			t.Fatal("expected non-nil verdict")
		}
		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want %q", verdict.Verdict, "ACCESS_UNLAWFUL")
		}
	})

	t.Run("INSUFFICIENT_EVIDENCE", func(t *testing.T) {
		event := buildValidEvent()
		policySnapshot := buildValidPolicy()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

		r := NewReplayer(
			&mockEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return nil, nil
				},
			},
			&mockPolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		verdict, err := r.ReplayEvent(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("ReplayEvent failed: %v", err)
		}
		if verdict == nil {
			t.Fatal("expected non-nil verdict")
		}
		if verdict.Verdict != "INSUFFICIENT_EVIDENCE" {
			t.Fatalf("verdict = %q, want %q", verdict.Verdict, "INSUFFICIENT_EVIDENCE")
		}
	})

	t.Run("nil eventID", func(t *testing.T) {
		r := NewReplayer(
			&mockEventStore{},
			&mockConsentStore{},
			&mockPolicyStore{},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		_, err := r.ReplayEvent(context.Background(), "", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err == nil {
			t.Fatal("expected error for empty eventID, got nil")
		}
	})

	t.Run("zero time", func(t *testing.T) {
		r := NewReplayer(
			&mockEventStore{},
			&mockConsentStore{},
			&mockPolicyStore{},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		_, err := r.ReplayEvent(context.Background(), "EVT-0001", time.Time{})
		if err == nil {
			t.Fatal("expected error for zero time, got nil")
		}
	})

	t.Run("event not found", func(t *testing.T) {
		r := NewReplayer(
			&mockEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return nil, nil
				},
			},
			&mockConsentStore{},
			&mockPolicyStore{},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		_, err := r.ReplayEvent(context.Background(), "EVT-NOT-FOUND", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err == nil {
			t.Fatal("expected event not found error, got nil")
		}
	})

	t.Run("determinism (1000 runs)", func(t *testing.T) {
		event := buildValidEvent()
		consent := buildValidConsent()
		policySnapshot := buildValidPolicy()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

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
			&mockPolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		verdict0, err := r.ReplayEvent(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("ReplayEvent iteration 0 failed: %v", err)
		}

		// 1000 iteration determinism test.
		// Proves Invariant 3: identical inputs ALWAYS produce identical outputs.
		for i := 1; i < 1000; i++ {
			verdictN, err := r.ReplayEvent(context.Background(), event.EventId, at)
			if err != nil {
				t.Fatalf("ReplayEvent iteration %d failed: %v", i, err)
			}
			if !proto.Equal(verdict0, verdictN) {
				t.Fatalf("verdict mismatch at iteration %d", i)
			}
		}
	})

	t.Run("input changes alter verdict", func(t *testing.T) {
		event := buildValidEvent()
		consent := buildValidConsent()
		policySnapshot := buildValidPolicy()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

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
			&mockPolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		verdictLawful, err := r.ReplayEvent(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("ReplayEvent lawful failed: %v", err)
		}
		if verdictLawful.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("first verdict = %q, want %q", verdictLawful.Verdict, "ACCESS_LAWFUL")
		}

		event.Action = "DELETE"

		verdictChanged, err := r.ReplayEvent(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("ReplayEvent changed input failed: %v", err)
		}
		if verdictChanged.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("second verdict = %q, want %q", verdictChanged.Verdict, "ACCESS_UNLAWFUL")
		}
		if proto.Equal(verdictLawful, verdictChanged) {
			t.Fatal("expected verdicts to differ after input change")
		}
	})

	t.Run("is_active ignored", func(t *testing.T) {
		event := buildValidEvent()
		consent := buildValidConsent()
		consent.IsActive = false
		policySnapshot := buildValidPolicy()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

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
			&mockPolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockReplayerEvidenceStore{},
			buildTestEngine(),
		)

		verdict, err := r.ReplayEvent(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("ReplayEvent failed: %v", err)
		}
		if verdict == nil {
			t.Fatal("expected non-nil verdict")
		}
		if verdict.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("verdict = %q, want %q", verdict.Verdict, "ACCESS_LAWFUL")
		}
	})
}

func buildTestEngine() *policy.Engine {
	return policy.NewEngine()
}

func buildValidEvent() *dclv1.Event {
	return &dclv1.Event{
		EventId:       "EVT-0001",
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       "employee:EMP-1042",
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-98231",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-0001",
		SourceSystem:  "payment-service",
		DenialReason:  "",
	}
}

func buildValidConsent() *dclv1.ConsentRecord {
	return &dclv1.ConsentRecord{
		ConsentId:           "CNS-0001",
		SubjectId:           "user:USR-98231",
		ConsentVersion:      "v3",
		GrantedAt:           timestamppb.New(time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)),
		ExpiresAt:           timestamppb.New(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)),
		PermittedPurposes:   []string{"DATA_PROCESSING", "SUPPORT"},
		PermittedCategories: []string{"FINANCIAL", "CONTACT"},
		IsActive:            false,
		RevokedAt:           nil,
	}
}

func buildValidPolicy() *dclv1.PolicySnapshot {
	return &dclv1.PolicySnapshot{
		PolicyVersion: 1,
		PolicyHash:    []byte("deterministic-policy-hash"),
		CapturedAt:    timestamppb.New(time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)),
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
		RegulatoryBasis: "DPDP_2023",
	}
}
