package policy

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// makeValidInputs constructs a complete, lawful set of inputs for testing.
// Each test copies and modifies these as needed — no shared state between tests.
func makeValidInputs() (*dclv1.Event, *dclv1.ConsentRecord, *dclv1.PolicySnapshot, time.Time) {
	now := time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)

	event := &dclv1.Event{
		EventId:       "EVT-a1b2c3d4-e5f6-7890-abcd-ef1234567890",
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       "employee:EMP-1042",
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-98231",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.New(now),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-44201",
		SourceSystem:  "payment-service",
		DenialReason:  "",
	}

	consent := &dclv1.ConsentRecord{
		ConsentId:           "CNS-44201",
		SubjectId:           "user:USR-98231",
		ConsentVersion:      "v3",
		GrantedAt:           timestamppb.New(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)),
		ExpiresAt:           timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		PermittedPurposes:   []string{"DATA_PROCESSING", "SUPPORT"},
		PermittedCategories: []string{"FINANCIAL", "CONTACT"},
		IsActive:            true,
		RevokedAt:           nil,
	}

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
			{
				Role:                "admin",
				PermittedCategories: []string{"FINANCIAL", "HEALTH", "IDENTITY", "CONTACT"},
				PermittedActions:    []string{"READ", "WRITE", "DELETE"},
			},
		},
		RetentionRules: []*dclv1.RetentionRule{
			{DataCategory: "FINANCIAL", RetentionDays: 365},
			{DataCategory: "CONTACT", RetentionDays: 180},
		},
	}

	return event, consent, policy, now
}

func TestEvaluate(t *testing.T) {
	eng := NewEngine()

	t.Run("all rules pass: ACCESS_LAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_LAWFUL", verdict.Verdict)
		}
		if len(verdict.RuleResults) != 5 {
			t.Fatalf("rule_results count = %d, want 5", len(verdict.RuleResults))
		}
		for _, r := range verdict.RuleResults {
			if !r.Passed {
				t.Fatalf("rule %s failed unexpectedly: %s", r.Rule, r.Reason)
			}
		}
		if verdict.ReplayCount != 1 {
			t.Fatalf("replay_count = %d, want 1", verdict.ReplayCount)
		}
		if !verdict.AllIdentical {
			t.Fatal("all_identical = false, want true")
		}
		if verdict.VerdictHash == nil || len(verdict.VerdictHash) != 32 {
			t.Fatalf("verdict_hash length = %d, want 32", len(verdict.VerdictHash))
		}
		if verdict.EngineVersion != "dcl-replay-v0.1.0" {
			t.Fatalf("engine_version = %q, want dcl-replay-v0.1.0", verdict.EngineVersion)
		}
		if verdict.InjectedTime.AsTime() != now {
			t.Fatalf("injected_time = %v, want %v", verdict.InjectedTime.AsTime(), now)
		}
	})

	t.Run("expired consent: ACCESS_UNLAWFUL", func(t *testing.T) {
		event, consent, policy, _ := makeValidInputs()
		// Set now to after consent.expires_at.
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		event.EventTime = timestamppb.New(now)

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_UNLAWFUL", verdict.Verdict)
		}
		if len(verdict.RuleResults) != 5 {
			t.Fatalf("rule_results count = %d, want 5 (no short-circuit)", len(verdict.RuleResults))
		}
		if verdict.RuleResults[0].Passed {
			t.Fatal("ConsentValidity should have failed")
		}
		if !strings.Contains(verdict.RuleResults[0].Reason, "expired") {
			t.Fatalf("expected 'expired' in reason, got %q", verdict.RuleResults[0].Reason)
		}
	})

	t.Run("revoked consent: ACCESS_UNLAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		// Revoke consent before now.
		consent.RevokedAt = timestamppb.New(time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC))

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_UNLAWFUL", verdict.Verdict)
		}
		if verdict.RuleResults[0].Passed {
			t.Fatal("ConsentValidity should have failed")
		}
		if !strings.Contains(verdict.RuleResults[0].Reason, "revoked") {
			t.Fatalf("expected 'revoked' in reason, got %q", verdict.RuleResults[0].Reason)
		}
	})

	t.Run("purpose not permitted: ACCESS_UNLAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		event.AccessPurpose = "MARKETING"

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_UNLAWFUL", verdict.Verdict)
		}
		if verdict.RuleResults[1].Passed {
			t.Fatal("PurposeLimitation should have failed")
		}
	})

	t.Run("role not authorized: ACCESS_UNLAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		event.ActorRole = "intern"

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_UNLAWFUL", verdict.Verdict)
		}
		if verdict.RuleResults[2].Passed {
			t.Fatal("ActorAuthorization should have failed")
		}
		if !strings.Contains(verdict.RuleResults[2].Reason, "not authorized") {
			t.Fatalf("expected 'not authorized' in reason, got %q", verdict.RuleResults[2].Reason)
		}
	})

	t.Run("action not permitted for role: ACCESS_UNLAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		// data_analyst can only READ, not WRITE.
		event.Action = "WRITE"

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_UNLAWFUL", verdict.Verdict)
		}
		if verdict.RuleResults[2].Passed {
			t.Fatal("ActorAuthorization should have failed")
		}
	})

	t.Run("data category not in consent: ACCESS_UNLAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		event.DataCategory = "HEALTH"
		// HEALTH is authorized for admin role but not in consent.permitted_categories.

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_UNLAWFUL", verdict.Verdict)
		}
		if verdict.RuleResults[3].Passed {
			t.Fatal("DataCategoryScope should have failed")
		}
	})

	t.Run("no retention rule for category: ACCESS_UNLAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		// IDENTITY is not in consent.permitted_categories or retention_rules.
		// We need to add it to consent so only RetentionValidity fails.
		event.DataCategory = "IDENTITY"
		consent.PermittedCategories = []string{"FINANCIAL", "CONTACT", "IDENTITY"}
		// Also add to role authorizations so ActorAuthorization passes.
		policy.RoleAuthorizations[0].PermittedCategories = []string{"FINANCIAL", "CONTACT", "IDENTITY"}

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_UNLAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_UNLAWFUL", verdict.Verdict)
		}
		if verdict.RuleResults[4].Passed {
			t.Fatal("RetentionValidity should have failed")
		}
	})

	t.Run("determinism: 100 identical evaluations produce identical verdict_hash", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()

		first := eng.Evaluate(event, consent, policy, now)
		for i := 1; i < 100; i++ {
			result := eng.Evaluate(event, consent, policy, now)
			if !bytes.Equal(first.VerdictHash, result.VerdictHash) {
				t.Fatalf("iteration %d produced different verdict_hash", i)
			}
		}
	})

	t.Run("is_active is ignored: false is_active with valid timestamps is ACCESS_LAWFUL", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		// Set is_active to false — the engine must ignore it and compute
		// validity from timestamps only (Critical Constraint 3).
		consent.IsActive = false

		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "ACCESS_LAWFUL" {
			t.Fatalf("verdict = %q, want ACCESS_LAWFUL — is_active must be ignored", verdict.Verdict)
		}
	})

	t.Run("INSUFFICIENT_EVIDENCE — nil event", func(t *testing.T) {
		_, consent, policy, now := makeValidInputs()
		verdict := eng.Evaluate(nil, consent, policy, now)

		if verdict.Verdict != "INSUFFICIENT_EVIDENCE" {
			t.Fatalf("verdict = %q, want INSUFFICIENT_EVIDENCE", verdict.Verdict)
		}
		if len(verdict.RuleResults) != 0 {
			t.Fatalf("rule_results count = %d, want 0", len(verdict.RuleResults))
		}
		if verdict.ReplayCount != 0 {
			t.Fatalf("replay_count = %d, want 0", verdict.ReplayCount)
		}
		if verdict.AllIdentical {
			t.Fatal("all_identical = true, want false")
		}
		if verdict.VerdictHash == nil || len(verdict.VerdictHash) != 32 {
			t.Fatalf("verdict_hash length = %d, want 32", len(verdict.VerdictHash))
		}
	})

	t.Run("INSUFFICIENT_EVIDENCE — nil consent", func(t *testing.T) {
		event, _, policy, now := makeValidInputs()
		verdict := eng.Evaluate(event, nil, policy, now)

		if verdict.Verdict != "INSUFFICIENT_EVIDENCE" {
			t.Fatalf("verdict = %q, want INSUFFICIENT_EVIDENCE", verdict.Verdict)
		}
	})

	t.Run("INSUFFICIENT_EVIDENCE — nil policy", func(t *testing.T) {
		event, consent, _, now := makeValidInputs()
		verdict := eng.Evaluate(event, consent, nil, now)

		if verdict.Verdict != "INSUFFICIENT_EVIDENCE" {
			t.Fatalf("verdict = %q, want INSUFFICIENT_EVIDENCE", verdict.Verdict)
		}
	})

	t.Run("INSUFFICIENT_EVIDENCE — empty event ID", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		event.EventId = ""
		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "INSUFFICIENT_EVIDENCE" {
			t.Fatalf("verdict = %q, want INSUFFICIENT_EVIDENCE", verdict.Verdict)
		}
	})

	t.Run("INSUFFICIENT_EVIDENCE — nil event time", func(t *testing.T) {
		event, consent, policy, now := makeValidInputs()
		event.EventTime = nil
		verdict := eng.Evaluate(event, consent, policy, now)

		if verdict.Verdict != "INSUFFICIENT_EVIDENCE" {
			t.Fatalf("verdict = %q, want INSUFFICIENT_EVIDENCE", verdict.Verdict)
		}
	})

	t.Run("never panics on adversarial input", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Evaluate panicked on nil inputs: %v", r)
			}
		}()

		verdict := eng.Evaluate(nil, nil, nil, time.Time{})

		if verdict.Verdict != "INSUFFICIENT_EVIDENCE" {
			t.Fatalf("verdict = %q, want INSUFFICIENT_EVIDENCE", verdict.Verdict)
		}
	})
}
