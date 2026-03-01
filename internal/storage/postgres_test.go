//go:build integration

package storage

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// setupTestDB connects to the dev PostgreSQL instance and returns a *sql.DB
// along with a cleanup function. Requires make docker-up + make migrate-up.
func setupTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", "postgres://dcl:dcl@localhost:5432/dcl?sslmode=disable")
	if err != nil {
		t.Fatalf("failed to connect to test database: %v", err)
	}
	if err := db.Ping(); err != nil {
		t.Fatalf("failed to ping test database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// truncate clears the specified tables. Called via t.Cleanup().
func truncate(t *testing.T, db *sql.DB, tables ...string) {
	t.Helper()
	for _, table := range tables {
		if _, err := db.Exec("TRUNCATE TABLE " + table + " CASCADE"); err != nil {
			t.Fatalf("failed to truncate %s: %v", table, err)
		}
	}
}

func TestPostgresStore(t *testing.T) {
	db := setupTestDB(t)
	store := NewPostgresStore(db)
	ctx := context.Background()

	t.Run("EventStore round-trip", func(t *testing.T) {
		t.Cleanup(func() { truncate(t, db, "events") })

		event := &dclv1.Event{
			EventId:       "EVT-001",
			EventType:     "DATA_ACCESS",
			Action:        "READ",
			ActorId:       "employee:EMP-1042",
			ActorRole:     "data_analyst",
			SubjectId:     "user:USR-98231",
			ResourceId:    "personal_data:financial_records",
			DataCategory:  "FINANCIAL",
			EventTime:     timestamppb.New(time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)),
			AccessPurpose: "DATA_PROCESSING",
			ConsentId:     "CNS-44201",
			SourceSystem:  "payment-service",
			DenialReason:  "",
		}

		if err := store.InsertEvent(ctx, event); err != nil {
			t.Fatalf("InsertEvent failed: %v", err)
		}

		got, err := store.GetEvent(ctx, "EVT-001")
		if err != nil {
			t.Fatalf("GetEvent failed: %v", err)
		}
		if got == nil {
			t.Fatal("GetEvent returned nil")
		}
		if got.EventId != event.EventId {
			t.Fatalf("EventId = %q, want %q", got.EventId, event.EventId)
		}
		if got.ActorId != event.ActorId {
			t.Fatalf("ActorId = %q, want %q", got.ActorId, event.ActorId)
		}
		if got.DataCategory != event.DataCategory {
			t.Fatalf("DataCategory = %q, want %q", got.DataCategory, event.DataCategory)
		}

		events, err := store.ListEventsBySubject(ctx, "user:USR-98231")
		if err != nil {
			t.Fatalf("ListEventsBySubject failed: %v", err)
		}
		if len(events) != 1 {
			t.Fatalf("ListEventsBySubject returned %d events, want 1", len(events))
		}
		if events[0].EventId != "EVT-001" {
			t.Fatalf("listed event_id = %q, want EVT-001", events[0].EventId)
		}
	})

	t.Run("ConsentStore round-trip", func(t *testing.T) {
		t.Cleanup(func() { truncate(t, db, "consent_records") })

		consent := &dclv1.ConsentRecord{
			ConsentId:           "CNS-001",
			SubjectId:           "user:USR-98231",
			ConsentVersion:      "v3",
			GrantedAt:           timestamppb.New(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)),
			ExpiresAt:           timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
			PermittedPurposes:   []string{"DATA_PROCESSING", "SUPPORT"},
			PermittedCategories: []string{"FINANCIAL", "CONTACT"},
			IsActive:            true,
			RevokedAt:           nil,
		}

		if err := store.InsertConsent(ctx, consent); err != nil {
			t.Fatalf("InsertConsent failed: %v", err)
		}

		got, err := store.GetConsent(ctx, "CNS-001")
		if err != nil {
			t.Fatalf("GetConsent failed: %v", err)
		}
		if got == nil {
			t.Fatal("GetConsent returned nil")
		}
		if got.ConsentId != "CNS-001" {
			t.Fatalf("ConsentId = %q, want CNS-001", got.ConsentId)
		}
		if len(got.PermittedPurposes) != 2 {
			t.Fatalf("PermittedPurposes count = %d, want 2", len(got.PermittedPurposes))
		}
		if len(got.PermittedCategories) != 2 {
			t.Fatalf("PermittedCategories count = %d, want 2", len(got.PermittedCategories))
		}

		// Active at mid-2025.
		active, err := store.GetActiveConsentForSubject(ctx, "user:USR-98231",
			time.Date(2025, 6, 15, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("GetActiveConsentForSubject failed: %v", err)
		}
		if active == nil {
			t.Fatal("expected active consent, got nil")
		}

		// Expired at 2026-06-01.
		expired, err := store.GetActiveConsentForSubject(ctx, "user:USR-98231",
			time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("GetActiveConsentForSubject (expired) failed: %v", err)
		}
		if expired != nil {
			t.Fatal("expected nil for expired consent, got record")
		}
	})

	t.Run("ConsentStore revoked consent", func(t *testing.T) {
		t.Cleanup(func() { truncate(t, db, "consent_records") })

		consent := &dclv1.ConsentRecord{
			ConsentId:           "CNS-REVOKED",
			SubjectId:           "user:USR-55555",
			ConsentVersion:      "v2",
			GrantedAt:           timestamppb.New(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)),
			ExpiresAt:           timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
			PermittedPurposes:   []string{"DATA_PROCESSING"},
			PermittedCategories: []string{"FINANCIAL"},
			IsActive:            false,
			RevokedAt:           timestamppb.New(time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)),
		}

		if err := store.InsertConsent(ctx, consent); err != nil {
			t.Fatalf("InsertConsent failed: %v", err)
		}

		// After revocation → nil.
		afterRevoke, err := store.GetActiveConsentForSubject(ctx, "user:USR-55555",
			time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("GetActiveConsentForSubject (after revoke) failed: %v", err)
		}
		if afterRevoke != nil {
			t.Fatal("expected nil after revocation, got record")
		}

		// Before revocation → found.
		beforeRevoke, err := store.GetActiveConsentForSubject(ctx, "user:USR-55555",
			time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("GetActiveConsentForSubject (before revoke) failed: %v", err)
		}
		if beforeRevoke == nil {
			t.Fatal("expected consent before revocation, got nil")
		}
	})

	t.Run("ConsentStore ignores is_active", func(t *testing.T) {
		t.Cleanup(func() { truncate(t, db, "consent_records") })

		consent := &dclv1.ConsentRecord{
			ConsentId:           "CNS-INACTIVE",
			SubjectId:           "user:USR-77777",
			ConsentVersion:      "v1",
			GrantedAt:           timestamppb.New(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)),
			ExpiresAt:           timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
			PermittedPurposes:   []string{"DATA_PROCESSING"},
			PermittedCategories: []string{"FINANCIAL"},
			IsActive:            false, // is_active set to false
			RevokedAt:           nil,   // but NOT revoked
		}

		if err := store.InsertConsent(ctx, consent); err != nil {
			t.Fatalf("InsertConsent failed: %v", err)
		}

		// Must find consent even with is_active=false — proves is_active is not queried.
		got, err := store.GetActiveConsentForSubject(ctx, "user:USR-77777",
			time.Date(2025, 6, 15, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("GetActiveConsentForSubject failed: %v", err)
		}
		if got == nil {
			t.Fatal("expected consent (is_active=false but valid timestamps), got nil — is_active being queried?")
		}
	})

	t.Run("PolicyStore round-trip", func(t *testing.T) {
		t.Cleanup(func() { truncate(t, db, "policy_snapshots") })

		policy := &dclv1.PolicySnapshot{
			PolicyVersion:   "DPDP-v2.1",
			PolicyHash:      make([]byte, 32),
			CapturedAt:      timestamppb.New(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)),
			RegulatoryBasis: "DPDP_2023",
			RoleAuthorizations: []*dclv1.RoleAuthorization{
				{
					Role:                "data_analyst",
					PermittedCategories: []string{"FINANCIAL", "CONTACT"},
					PermittedActions:    []string{"READ"},
				},
			},
			RetentionRules: []*dclv1.RetentionRule{
				{DataCategory: "FINANCIAL", RetentionDays: 365},
			},
		}

		if err := store.InsertPolicy(ctx, policy); err != nil {
			t.Fatalf("InsertPolicy failed: %v", err)
		}

		got, err := store.GetPolicy(ctx, "DPDP-v2.1")
		if err != nil {
			t.Fatalf("GetPolicy failed: %v", err)
		}
		if got == nil {
			t.Fatal("GetPolicy returned nil")
		}
		if got.PolicyVersion != "DPDP-v2.1" {
			t.Fatalf("PolicyVersion = %q, want DPDP-v2.1", got.PolicyVersion)
		}
		if got.RegulatoryBasis != "DPDP_2023" {
			t.Fatalf("RegulatoryBasis = %q, want DPDP_2023", got.RegulatoryBasis)
		}
		if len(got.RoleAuthorizations) != 1 {
			t.Fatalf("RoleAuthorizations count = %d, want 1", len(got.RoleAuthorizations))
		}
		if got.RoleAuthorizations[0].Role != "data_analyst" {
			t.Fatalf("Role = %q, want data_analyst", got.RoleAuthorizations[0].Role)
		}
		if len(got.RetentionRules) != 1 {
			t.Fatalf("RetentionRules count = %d, want 1", len(got.RetentionRules))
		}

		latest, err := store.GetLatestPolicy(ctx)
		if err != nil {
			t.Fatalf("GetLatestPolicy failed: %v", err)
		}
		if latest == nil {
			t.Fatal("GetLatestPolicy returned nil")
		}
		if latest.PolicyVersion != "DPDP-v2.1" {
			t.Fatalf("latest PolicyVersion = %q, want DPDP-v2.1", latest.PolicyVersion)
		}
	})

	t.Run("EvidenceStore round-trip", func(t *testing.T) {
		t.Cleanup(func() { truncate(t, db, "evidence_records", "events") })

		// FK: insert parent event first.
		event := &dclv1.Event{
			EventId:       "EVT-EV-001",
			EventType:     "DATA_ACCESS",
			Action:        "READ",
			ActorId:       "employee:EMP-1042",
			ActorRole:     "data_analyst",
			SubjectId:     "user:USR-98231",
			ResourceId:    "personal_data:financial_records",
			DataCategory:  "FINANCIAL",
			EventTime:     timestamppb.New(time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)),
			AccessPurpose: "DATA_PROCESSING",
			ConsentId:     "CNS-44201",
			SourceSystem:  "payment-service",
			DenialReason:  "",
		}
		if err := store.InsertEvent(ctx, event); err != nil {
			t.Fatalf("InsertEvent (FK) failed: %v", err)
		}

		evidence := &dclv1.EvidenceRecord{
			EventId:              "EVT-EV-001",
			EventHash:            make([]byte, 32),
			PreviousHash:         make([]byte, 32),
			ChainId:              "chain-001",
			ChainPosition:        0,
			MerkleRoot:           make([]byte, 32),
			MerkleInclusionProof: [][]byte{make([]byte, 32), make([]byte, 32)},
			StorageLocation:      "s3://dcl-evidence/batch-001/EVT-EV-001",
			WormLockUntil:        timestamppb.New(time.Date(2035, 6, 15, 10, 0, 0, 0, time.UTC)),
		}

		if err := store.InsertEvidence(ctx, evidence); err != nil {
			t.Fatalf("InsertEvidence failed: %v", err)
		}

		got, err := store.GetEvidence(ctx, "EVT-EV-001")
		if err != nil {
			t.Fatalf("GetEvidence failed: %v", err)
		}
		if got == nil {
			t.Fatal("GetEvidence returned nil")
		}
		if got.EventId != "EVT-EV-001" {
			t.Fatalf("EventId = %q, want EVT-EV-001", got.EventId)
		}
		if got.ChainId != "chain-001" {
			t.Fatalf("ChainId = %q, want chain-001", got.ChainId)
		}
		if got.ChainPosition != 0 {
			t.Fatalf("ChainPosition = %d, want 0", got.ChainPosition)
		}
		if len(got.MerkleInclusionProof) != 2 {
			t.Fatalf("MerkleInclusionProof count = %d, want 2", len(got.MerkleInclusionProof))
		}
		if got.StorageLocation != "s3://dcl-evidence/batch-001/EVT-EV-001" {
			t.Fatalf("StorageLocation = %q, want s3://dcl-evidence/batch-001/EVT-EV-001", got.StorageLocation)
		}

		tip, pos, err := store.GetChainTip(ctx, "chain-001")
		if err != nil {
			t.Fatalf("GetChainTip failed: %v", err)
		}
		if tip == nil {
			t.Fatal("GetChainTip returned nil")
		}
		if pos != 0 {
			t.Fatalf("chain tip position = %d, want 0", pos)
		}
	})

	t.Run("EvidenceStore empty chain", func(t *testing.T) {
		tip, pos, err := store.GetChainTip(ctx, "non-existent-chain")
		if err != nil {
			t.Fatalf("GetChainTip failed: %v", err)
		}
		if tip != nil {
			t.Fatal("expected nil for empty chain, got record")
		}
		if pos != -1 {
			t.Fatalf("expected -1 for empty chain position, got %d", pos)
		}
	})

	t.Run("VerdictStore round-trip", func(t *testing.T) {
		t.Cleanup(func() { truncate(t, db, "replay_verdicts", "events") })

		// FK: insert parent event first.
		event := &dclv1.Event{
			EventId:       "EVT-VR-001",
			EventType:     "DATA_ACCESS",
			Action:        "READ",
			ActorId:       "employee:EMP-1042",
			ActorRole:     "data_analyst",
			SubjectId:     "user:USR-98231",
			ResourceId:    "personal_data:financial_records",
			DataCategory:  "FINANCIAL",
			EventTime:     timestamppb.New(time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)),
			AccessPurpose: "DATA_PROCESSING",
			ConsentId:     "CNS-44201",
			SourceSystem:  "payment-service",
			DenialReason:  "",
		}
		if err := store.InsertEvent(ctx, event); err != nil {
			t.Fatalf("InsertEvent (FK) failed: %v", err)
		}

		verdict := &dclv1.ReplayVerdict{
			Verdict: "ACCESS_LAWFUL",
			RuleResults: []*dclv1.RuleResult{
				{Rule: "ConsentValidity", Passed: true, Reason: "Consent CNS-44201 is valid at event time"},
				{Rule: "PurposeLimitation", Passed: true, Reason: "Purpose DATA_PROCESSING is permitted by consent"},
				{Rule: "ActorAuthorization", Passed: true, Reason: "Role data_analyst is authorized for READ on FINANCIAL"},
				{Rule: "DataCategoryScope", Passed: true, Reason: "Category FINANCIAL is within consent scope"},
				{Rule: "RetentionValidity", Passed: true, Reason: "Retention rule exists for FINANCIAL: 365 days"},
			},
			ReplayCount:   1,
			AllIdentical:  true,
			VerdictHash:   make([]byte, 32),
			EngineVersion: "dcl-replay-v0.1.0",
			InjectedTime:  timestamppb.New(time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)),
		}

		if err := store.InsertVerdict(ctx, verdict, "EVT-VR-001"); err != nil {
			t.Fatalf("InsertVerdict failed: %v", err)
		}

		got, err := store.GetVerdict(ctx, "EVT-VR-001")
		if err != nil {
			t.Fatalf("GetVerdict failed: %v", err)
		}
		if got == nil {
			t.Fatal("GetVerdict returned nil")
		}
		if got.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("Verdict = %q, want ACCESS_LAWFUL", got.Verdict)
		}
		if len(got.RuleResults) != 5 {
			t.Fatalf("RuleResults count = %d, want 5", len(got.RuleResults))
		}
		if got.RuleResults[0].Rule != "ConsentValidity" {
			t.Fatalf("RuleResults[0].Rule = %q, want ConsentValidity", got.RuleResults[0].Rule)
		}
		if !got.RuleResults[0].Passed {
			t.Fatal("RuleResults[0].Passed = false, want true")
		}
		if got.ReplayCount != 1 {
			t.Fatalf("ReplayCount = %d, want 1", got.ReplayCount)
		}
		if got.EngineVersion != "dcl-replay-v0.1.0" {
			t.Fatalf("EngineVersion = %q, want dcl-replay-v0.1.0", got.EngineVersion)
		}
	})
}
