package replay

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type mockBundleEventStore struct {
	getEventFn func(ctx context.Context, eventID string) (*dclv1.Event, error)
}

func (m *mockBundleEventStore) InsertEvent(ctx context.Context, event *dclv1.Event) error {
	return nil
}

func (m *mockBundleEventStore) GetEvent(ctx context.Context, eventID string) (*dclv1.Event, error) {
	if m.getEventFn == nil {
		return nil, nil
	}
	event, err := m.getEventFn(ctx, eventID)
	if event == nil || err != nil {
		return event, err
	}
	return proto.Clone(event).(*dclv1.Event), nil
}

func (m *mockBundleEventStore) ListEventsBySubject(ctx context.Context, subjectID string) ([]*dclv1.Event, error) {
	return nil, nil
}

type mockBundleConsentStore struct {
	getActiveConsentForSubjectFn func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error)
}

func (m *mockBundleConsentStore) InsertConsent(ctx context.Context, consent *dclv1.ConsentRecord) error {
	return nil
}

func (m *mockBundleConsentStore) GetConsent(ctx context.Context, consentID string) (*dclv1.ConsentRecord, error) {
	if m.getActiveConsentForSubjectFn != nil {
		consent, err := m.getActiveConsentForSubjectFn(ctx, "", time.Time{})
		if consent == nil || err != nil {
			return consent, err
		}
		return proto.Clone(consent).(*dclv1.ConsentRecord), nil
	}
	return nil, nil
}

func (m *mockBundleConsentStore) GetActiveConsentForSubject(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
	if m.getActiveConsentForSubjectFn == nil {
		return nil, nil
	}
	consent, err := m.getActiveConsentForSubjectFn(ctx, subjectID, at)
	if consent == nil || err != nil {
		return consent, err
	}
	return proto.Clone(consent).(*dclv1.ConsentRecord), nil
}

type mockBundleEvidenceStore struct {
	getEvidenceFn func(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error)
}

func (m *mockBundleEvidenceStore) InsertEvidence(ctx context.Context, evidence *dclv1.EvidenceRecord) error {
	return nil
}

func (m *mockBundleEvidenceStore) GetEvidence(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
	if m.getEvidenceFn == nil {
		return nil, nil
	}
	evidence, err := m.getEvidenceFn(ctx, eventID)
	if evidence == nil || err != nil {
		return evidence, err
	}
	return proto.Clone(evidence).(*dclv1.EvidenceRecord), nil
}

func (m *mockBundleEvidenceStore) GetChainTip(ctx context.Context, chainID string) (*dclv1.EvidenceRecord, int64, error) {
	return nil, -1, nil
}

func (m *mockBundleEvidenceStore) GetChainSegment(ctx context.Context, chainID string, from int64, to int64) ([]*dclv1.EvidenceRecord, error) {
	return nil, nil
}

func (m *mockBundleEvidenceStore) UpdateEvidenceFinalization(ctx context.Context, eventID string, root []byte, proof [][]byte) error {
	return nil
}

type mockBundlePolicyStore struct {
	getLatestPolicyFn    func(ctx context.Context) (*dclv1.PolicySnapshot, error)
	getPolicyByVersionFn func(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error)
}

func (m *mockBundlePolicyStore) InsertPolicy(ctx context.Context, policy *dclv1.PolicySnapshot) error {
	return nil
}

func (m *mockBundlePolicyStore) GetPolicy(ctx context.Context, policyVersion uint64) (*dclv1.PolicySnapshot, error) {
	return nil, nil
}

func (m *mockBundlePolicyStore) GetLatestPolicy(ctx context.Context) (*dclv1.PolicySnapshot, error) {
	if m.getLatestPolicyFn == nil {
		return nil, nil
	}
	policySnapshot, err := m.getLatestPolicyFn(ctx)
	if policySnapshot == nil || err != nil {
		return policySnapshot, err
	}
	return proto.Clone(policySnapshot).(*dclv1.PolicySnapshot), nil
}

func (m *mockBundlePolicyStore) CountPolicies(ctx context.Context) (int, error) {
	return 1, nil
}

func (m *mockBundlePolicyStore) GetPolicyByVersion(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	if m.getPolicyByVersionFn != nil {
		return m.getPolicyByVersionFn(ctx, version)
	}
	if m.getLatestPolicyFn != nil {
		return m.getLatestPolicyFn(ctx)
	}
	return nil, nil
}

type mockBundleReplayer struct {
	replayEventFn func(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error)
}

func (m *mockBundleReplayer) ReplayEvent(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error) {
	if m.replayEventFn == nil {
		return nil, nil
	}
	verdict, err := m.replayEventFn(ctx, eventID, at)
	if verdict == nil || err != nil {
		return verdict, err
	}
	return proto.Clone(verdict).(*dclv1.ReplayVerdict), nil
}

func TestBundleBuilderBuildEvidenceBundle(t *testing.T) {
	t.Run("builds bundle successfully", func(t *testing.T) {
		event := buildBundleEvent()
		consent := buildBundleConsent()
		evidence := buildBundleEvidence()
		policySnapshot := buildBundlePolicy()
		verdict := buildBundleVerdict()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

		builder := NewBundleBuilder(
			&mockBundleEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockBundleConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return consent, nil
				},
			},
			&mockBundleEvidenceStore{
				getEvidenceFn: func(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
					return evidence, nil
				},
			},
			&mockBundlePolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockBundleReplayer{
				replayEventFn: func(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error) {
					return verdict, nil
				},
			},
		)

		bundle, err := builder.BuildEvidenceBundle(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle failed: %v", err)
		}
		if bundle == nil {
			t.Fatal("expected non-nil bundle")
		}
		if !proto.Equal(bundle.Event, event) {
			t.Fatal("bundle.Event mismatch")
		}
		if !proto.Equal(bundle.ConsentRecord, consent) {
			t.Fatal("bundle.ConsentRecord mismatch")
		}
		if !proto.Equal(bundle.EvidenceRecord, evidence) {
			t.Fatal("bundle.EvidenceRecord mismatch")
		}
		if !proto.Equal(bundle.PolicySnapshot, policySnapshot) {
			t.Fatal("bundle.PolicySnapshot mismatch")
		}
		if !proto.Equal(bundle.ReplayVerdict, verdict) {
			t.Fatal("bundle.ReplayVerdict mismatch")
		}
	})

	t.Run("allows nil consent", func(t *testing.T) {
		event := buildBundleEvent()
		evidence := buildBundleEvidence()
		policySnapshot := buildBundlePolicy()
		verdict := buildBundleVerdict()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

		builder := NewBundleBuilder(
			&mockBundleEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockBundleConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return nil, nil
				},
			},
			&mockBundleEvidenceStore{
				getEvidenceFn: func(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
					return evidence, nil
				},
			},
			&mockBundlePolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockBundleReplayer{
				replayEventFn: func(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error) {
					return verdict, nil
				},
			},
		)

		bundle, err := builder.BuildEvidenceBundle(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle failed: %v", err)
		}
		if bundle == nil {
			t.Fatal("expected non-nil bundle")
		}
		if bundle.ConsentRecord != nil {
			t.Fatal("expected nil ConsentRecord")
		}
	})

	t.Run("rejects nil context", func(t *testing.T) {
		builder := NewBundleBuilder(
			&mockBundleEventStore{},
			&mockBundleConsentStore{},
			&mockBundleEvidenceStore{},
			&mockBundlePolicyStore{},
			&mockBundleReplayer{},
		)

		_, err := builder.BuildEvidenceBundle(nil, "EVT-0001", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err == nil {
			t.Fatal("expected error for nil context, got nil")
		}
	})

	t.Run("rejects empty eventID", func(t *testing.T) {
		builder := NewBundleBuilder(
			&mockBundleEventStore{},
			&mockBundleConsentStore{},
			&mockBundleEvidenceStore{},
			&mockBundlePolicyStore{},
			&mockBundleReplayer{},
		)

		_, err := builder.BuildEvidenceBundle(context.Background(), "", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err == nil {
			t.Fatal("expected error for empty eventID, got nil")
		}
	})

	t.Run("rejects zero time", func(t *testing.T) {
		builder := NewBundleBuilder(
			&mockBundleEventStore{},
			&mockBundleConsentStore{},
			&mockBundleEvidenceStore{},
			&mockBundlePolicyStore{},
			&mockBundleReplayer{},
		)

		_, err := builder.BuildEvidenceBundle(context.Background(), "EVT-0001", time.Time{})
		if err == nil {
			t.Fatal("expected error for zero time, got nil")
		}
	})

	t.Run("event not found", func(t *testing.T) {
		builder := NewBundleBuilder(
			&mockBundleEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return nil, nil
				},
			},
			&mockBundleConsentStore{},
			&mockBundleEvidenceStore{},
			&mockBundlePolicyStore{},
			&mockBundleReplayer{},
		)

		_, err := builder.BuildEvidenceBundle(context.Background(), "EVT-NOT-FOUND", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err == nil {
			t.Fatal("expected event not found error, got nil")
		}
	})

	t.Run("evidence not found", func(t *testing.T) {
		event := buildBundleEvent()

		builder := NewBundleBuilder(
			&mockBundleEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockBundleConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return buildBundleConsent(), nil
				},
			},
			&mockBundleEvidenceStore{
				getEvidenceFn: func(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
					return nil, nil
				},
			},
			&mockBundlePolicyStore{},
			&mockBundleReplayer{},
		)

		_, err := builder.BuildEvidenceBundle(context.Background(), event.EventId, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err == nil {
			t.Fatal("expected evidence not found error, got nil")
		}
	})

	t.Run("replay failure is wrapped", func(t *testing.T) {
		event := buildBundleEvent()
		consent := buildBundleConsent()
		evidence := buildBundleEvidence()
		policySnapshot := buildBundlePolicy()

		builder := NewBundleBuilder(
			&mockBundleEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockBundleConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return consent, nil
				},
			},
			&mockBundleEvidenceStore{
				getEvidenceFn: func(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
					return evidence, nil
				},
			},
			&mockBundlePolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockBundleReplayer{
				replayEventFn: func(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error) {
					return nil, fmt.Errorf("replay broken")
				},
			},
		)

		_, err := builder.BuildEvidenceBundle(context.Background(), event.EventId, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err == nil {
			t.Fatal("expected replay failure, got nil")
		}
	})

	t.Run("deterministic bundle artifacts", func(t *testing.T) {
		event := buildBundleEvent()
		consent := buildBundleConsent()
		evidence := buildBundleEvidence()
		policySnapshot := buildBundlePolicy()
		verdict := buildBundleVerdict()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

		builder := NewBundleBuilder(
			&mockBundleEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockBundleConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return consent, nil
				},
			},
			&mockBundleEvidenceStore{
				getEvidenceFn: func(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
					return evidence, nil
				},
			},
			&mockBundlePolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policySnapshot, nil
				},
			},
			&mockBundleReplayer{
				replayEventFn: func(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error) {
					return verdict, nil
				},
			},
		)

		bundle0, err := builder.BuildEvidenceBundle(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle iteration 0 failed: %v", err)
		}

		// Determinism test.
		// Building the bundle repeatedly must produce identical artifacts.
		// Proves the bundle builder is a pure deterministic function.
		for i := 1; i < 100; i++ {
			bundleN, err := builder.BuildEvidenceBundle(context.Background(), event.EventId, at)
			if err != nil {
				t.Fatalf("BuildEvidenceBundle iteration %d failed: %v", i, err)
			}
			if !proto.Equal(bundle0.Event, bundleN.Event) {
				t.Fatalf("Event mismatch at iteration %d", i)
			}
			if !proto.Equal(bundle0.ConsentRecord, bundleN.ConsentRecord) {
				t.Fatalf("ConsentRecord mismatch at iteration %d", i)
			}
			if !proto.Equal(bundle0.EvidenceRecord, bundleN.EvidenceRecord) {
				t.Fatalf("EvidenceRecord mismatch at iteration %d", i)
			}
			if !proto.Equal(bundle0.PolicySnapshot, bundleN.PolicySnapshot) {
				t.Fatalf("PolicySnapshot mismatch at iteration %d", i)
			}
			if !proto.Equal(bundle0.ReplayVerdict, bundleN.ReplayVerdict) {
				t.Fatalf("ReplayVerdict mismatch at iteration %d", i)
			}
		}
	})

	t.Run("uses pinned policy version", func(t *testing.T) {
		event := buildBundleEvent()
		consent := buildBundleConsent()
		evidence := buildBundleEvidence()
		evidence.PinnedPolicyVersion = 42

		policyV42 := buildBundlePolicy()
		policyV42.PolicyVersion = 42

		policyV99 := buildBundlePolicy()
		policyV99.PolicyVersion = 99

		verdict := buildBundleVerdict()
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

		builder := NewBundleBuilder(
			&mockBundleEventStore{
				getEventFn: func(ctx context.Context, eventID string) (*dclv1.Event, error) {
					return event, nil
				},
			},
			&mockBundleConsentStore{
				getActiveConsentForSubjectFn: func(ctx context.Context, subjectID string, at time.Time) (*dclv1.ConsentRecord, error) {
					return consent, nil
				},
			},
			&mockBundleEvidenceStore{
				getEvidenceFn: func(ctx context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
					return evidence, nil
				},
			},
			&mockBundlePolicyStore{
				getLatestPolicyFn: func(ctx context.Context) (*dclv1.PolicySnapshot, error) {
					return policyV99, nil
				},
				getPolicyByVersionFn: func(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
					if version == 42 {
						return policyV42, nil
					}
					return nil, nil // Should not be reached
				},
			},
			&mockBundleReplayer{
				replayEventFn: func(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error) {
					return verdict, nil
				},
			},
		)

		bundle, err := builder.BuildEvidenceBundle(context.Background(), event.EventId, at)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle failed: %v", err)
		}
		if bundle.PolicySnapshot.PolicyVersion != 42 {
			t.Fatalf("expected policy version 42, got %d", bundle.PolicySnapshot.PolicyVersion)
		}
	})
}

func buildBundleEvent() *dclv1.Event {
	return &dclv1.Event{
		EventId:       "EVT-BUNDLE-0001",
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       "employee:EMP-1042",
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-98231",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-BUNDLE-0001",
		SourceSystem:  "payment-service",
		DenialReason:  "",
	}
}

func buildBundleConsent() *dclv1.ConsentRecord {
	return &dclv1.ConsentRecord{
		ConsentId:           "CNS-BUNDLE-0001",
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

func buildBundleEvidence() *dclv1.EvidenceRecord {
	return &dclv1.EvidenceRecord{
		EventId:              "EVT-BUNDLE-0001",
		EventHash:            bytes.Repeat([]byte{0x01}, 32),
		PreviousHash:         make([]byte, 32),
		ChainId:              "CHAIN-0001",
		ChainPosition:        42,
		MerkleRoot:           bytes.Repeat([]byte{0x02}, 32),
		MerkleInclusionProof: [][]byte{{0x20, 0x21}, {0x30, 0x31}},
		StorageLocation:      "s3://immutable/evidence/EVT-BUNDLE-0001",
		WormLockUntil:        timestamppb.New(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)),
		StoredAt:             timestamppb.New(time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)),
		TemporalProof: &dclv1.TemporalProof{
			AuthorityId:             "roughtime-authority-1",
			AuthorityPublicKey:      []byte{0xAA, 0xBB},
			AuthorityKeyFingerprint: "fp-123",
			ProtocolVersion:         "rough-v1",
			ProofBytes:              []byte{0x55, 0x66},
			Nonce:                   []byte{0x77, 0x88},
			NotarizationTime:        timestamppb.New(time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC)),
		},
	}
}

func buildBundlePolicy() *dclv1.PolicySnapshot {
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

func buildBundleVerdict() *dclv1.ReplayVerdict {
	return &dclv1.ReplayVerdict{
		Verdict:      "ACCESS_LAWFUL",
		RuleResults:  []*dclv1.RuleResult{{Rule: "ConsentValidity", Passed: true, Reason: "ok"}},
		ReplayCount:  1,
		AllIdentical: true,
		VerdictHash:  []byte{0x99, 0xAA},
		InjectedTime: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
	}
}
