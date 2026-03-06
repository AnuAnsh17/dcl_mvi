//go:build integration

package integration

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/AnuAnsh17/dcl/internal/policy"
	"github.com/AnuAnsh17/dcl/internal/replay"
	"github.com/AnuAnsh17/dcl/internal/storage"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

func TestReplayPipelineIntegration(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://dcl:dcl@localhost:5433/dcl?sslmode=disable"
	}
	// DATABASE_URL overrides the default local dev connection string.
	// Default targets the local Docker PostgreSQL instance.
	// Production MUST set DATABASE_URL with sslmode=require or verify-full.

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("failed to open database: %v", err)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		t.Fatalf("failed to ping database — is make docker-up running? %v", err)
	}

	store := storage.NewPostgresStore(db)
	// store implements EventStore, ConsentStore, EvidenceStore,
	// PolicyStore, and VerdictStore.

	engine := policy.NewEngine()

	replayer := replay.NewReplayer(store, store, store, store, engine)

	bundleBuilder := replay.NewBundleBuilder(
		store,
		store,
		store,
		store,
		replayer,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	testTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	eventID := "EVT-INTEGRATION-W4D4-001"
	consentID := "CNS-INTEGRATION-W4D4-001"
	consentID2 := "CNS-INTEGRATION-W4D4-002"
	policyVer := "DPDP-INTEGRATION-W4D4-v1.0"
	chainID := "chain-integration-w4d4"

	_, _ = db.Exec("DELETE FROM replay_verdicts WHERE event_id = $1", eventID)
	_, _ = db.Exec("DELETE FROM evidence_records WHERE event_id = $1", eventID)
	_, _ = db.Exec("DELETE FROM events WHERE event_id = $1", eventID)
	_, _ = db.Exec("DELETE FROM consent_records WHERE consent_id = $1", consentID)
	_, _ = db.Exec("DELETE FROM consent_records WHERE consent_id = $1", consentID2)
	_, _ = db.Exec("DELETE FROM policy_snapshots WHERE policy_version = $1", policyVer)

	t.Cleanup(func() {
		db.Exec("DELETE FROM replay_verdicts WHERE event_id = $1", eventID)
		db.Exec("DELETE FROM evidence_records WHERE event_id = $1", eventID)
		db.Exec("DELETE FROM events WHERE event_id = $1", eventID)
		db.Exec("DELETE FROM consent_records WHERE consent_id = $1", consentID)
		db.Exec("DELETE FROM consent_records WHERE consent_id = $1", consentID2)
		db.Exec("DELETE FROM policy_snapshots WHERE policy_version = $1", policyVer)
	})
	// Cleanup registered BEFORE inserts so it runs even if the test fails.
	// Deletes in reverse FK dependency order.

	event := &dclv1.Event{
		EventId:       eventID,
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       "employee:EMP-W4D4",
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-W4D4",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.New(testTime),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     consentID,
		SourceSystem:  "integration-test",
	}

	if err := store.InsertEvent(ctx, event); err != nil {
		t.Fatalf("InsertEvent failed: %v", err)
	}

	consent := &dclv1.ConsentRecord{
		ConsentId:           consentID,
		SubjectId:           "user:USR-W4D4",
		ConsentVersion:      "v1",
		GrantedAt:           timestamppb.New(time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)),
		ExpiresAt:           timestamppb.New(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)),
		PermittedPurposes:   []string{"DATA_PROCESSING", "SUPPORT"},
		PermittedCategories: []string{"FINANCIAL", "CONTACT"},
		IsActive:            false,
	}

	if err := store.InsertConsent(ctx, consent); err != nil {
		t.Fatalf("InsertConsent failed: %v", err)
	}

	policySnapshot := &dclv1.PolicySnapshot{
		PolicyVersion: policyVer,
		PolicyHash:    []byte("integration-policy-hash"),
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

	if err := store.InsertPolicy(ctx, policySnapshot); err != nil {
		t.Fatalf("InsertPolicy failed: %v", err)
	}

	evidence := &dclv1.EvidenceRecord{
		EventId:       eventID,
		EventHash:     bytes.Repeat([]byte{0x01}, 32),
		PreviousHash:  make([]byte, 32),
		ChainId:       chainID,
		ChainPosition: 0,
		MerkleRoot:    bytes.Repeat([]byte{0x02}, 32),
		MerkleInclusionProof: [][]byte{
			bytes.Repeat([]byte{0x03}, 32),
		},
		StorageLocation: fmt.Sprintf("s3://dcl-evidence/%s/pos-0/%s.json", chainID, eventID),
		WormLockUntil:   timestamppb.New(time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)),
	}

	if err := store.InsertEvidence(ctx, evidence); err != nil {
		t.Fatalf("InsertEvidence failed: %v", err)
	}

	t.Run("run replay pipeline and verify lawful bundle", func(t *testing.T) {
		bundle, err := bundleBuilder.BuildEvidenceBundle(ctx, eventID, testTime)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle failed: %v", err)
		}
		if bundle == nil {
			t.Fatal("expected non-nil bundle")
		}
		if bundle.Event == nil {
			t.Fatal("bundle.Event is nil")
		}
		if bundle.ConsentRecord == nil {
			t.Fatal("bundle.ConsentRecord is nil")
		}
		if bundle.EvidenceRecord == nil {
			t.Fatal("bundle.EvidenceRecord is nil")
		}
		if bundle.PolicySnapshot == nil {
			t.Fatal("bundle.PolicySnapshot is nil")
		}
		if bundle.ReplayVerdict == nil {
			t.Fatal("bundle.ReplayVerdict is nil")
		}
		// Replay engine must evaluate all DPDP rules.
		// RuleResults provides forensic traceability of rule decisions.
		if len(bundle.ReplayVerdict.RuleResults) == 0 {
			t.Fatal("ReplayVerdict.RuleResults is empty")
		}
		if bundle.Event.EventId != eventID {
			t.Fatalf("bundle.Event.EventId = %q, want %q", bundle.Event.EventId, eventID)
		}
		if bundle.ConsentRecord.ConsentId != consentID {
			t.Fatalf("bundle.ConsentRecord.ConsentId = %q, want %q", bundle.ConsentRecord.ConsentId, consentID)
		}
		if bundle.EvidenceRecord.EventId != eventID {
			t.Fatalf("bundle.EvidenceRecord.EventId = %q, want %q", bundle.EvidenceRecord.EventId, eventID)
		}
		if bundle.PolicySnapshot.PolicyVersion != policyVer {
			t.Fatalf("bundle.PolicySnapshot.PolicyVersion = %d, want %d", bundle.PolicySnapshot.PolicyVersion, policyVer)
		}
		if bundle.ReplayVerdict.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("bundle.ReplayVerdict.Verdict = %q, want ACCESS_LAWFUL", bundle.ReplayVerdict.Verdict)
		}
	})

	t.Run("deterministic replay produces identical verdict hash", func(t *testing.T) {
		bundle1, err := bundleBuilder.BuildEvidenceBundle(ctx, eventID, testTime)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle replay #1 failed: %v", err)
		}
		bundle2, err := bundleBuilder.BuildEvidenceBundle(ctx, eventID, testTime)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle replay #2 failed: %v", err)
		}
		if bundle1 == nil || bundle1.ReplayVerdict == nil {
			t.Fatal("bundle1.ReplayVerdict is nil")
		}
		if bundle2 == nil || bundle2.ReplayVerdict == nil {
			t.Fatal("bundle2.ReplayVerdict is nil")
		}
		if !bytes.Equal(bundle1.ReplayVerdict.VerdictHash, bundle2.ReplayVerdict.VerdictHash) {
			t.Fatal("verdict_hash differs between identical replays — non-determinism detected")
		}
	})

	t.Run("expired consent replay is unlawful", func(t *testing.T) {
		expiredTime := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)

		bundle, err := bundleBuilder.BuildEvidenceBundle(ctx, eventID, expiredTime)
		if err != nil {
			t.Fatalf("BuildEvidenceBundle at expiredTime failed: %v", err)
		}
		if bundle == nil || bundle.ReplayVerdict == nil {
			t.Fatal("bundle.ReplayVerdict is nil")
		}
		if bundle.ReplayVerdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("bundle.ReplayVerdict.Verdict = %q, want ACCESS_UNLAWFUL", bundle.ReplayVerdict.Verdict)
		}
	})
}
