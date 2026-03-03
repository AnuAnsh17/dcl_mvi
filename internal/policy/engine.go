// Package policy implements the DPDP policy engine for DCL.
//
// The engine evaluates exactly 5 hardcoded rules (Critical Constraint 1):
//  1. ConsentValidity   (DPDP Section 6)
//  2. PurposeLimitation (DPDP Section 4)
//  3. ActorAuthorization (DPDP Section 8(5))
//  4. DataCategoryScope (DPDP Section 6 + 4)
//  5. RetentionValidity (DPDP Section 8(7))
//
// WHY THE ENGINE IS STATELESS:
// The Engine holds no fields, no database connections, no file handles.
// All inputs (event, consent, policy, time) are passed as parameters.
// This makes Evaluate a pure function: same inputs always produce the same
// output, with no side effects. This directly serves Invariant 3
// (Deterministic Replayability).
//
// WHY now IS INJECTED:
// The engine NEVER calls time.Now() (Critical Constraint 2). Time is injected
// so that replays months or years later produce identical verdicts.
//
// WHY is_active IS NEVER READ:
// Consent validity is computed from granted_at, expires_at, and revoked_at
// relative to the injected time. The is_active field reflects current state,
// not historical state — reading it breaks deterministic replay
// (Critical Constraint 3).
//
// WHY POLICY IS PASSED AS A PARAMETER:
// The engine NEVER reads from the filesystem or database during evaluation
// (Critical Constraint 4). Policy snapshots are loaded once and passed in.
//
// WHY ALL 5 RULES ARE ALWAYS EVALUATED:
// The rule_results array must always contain exactly 5 entries. Short-circuiting
// on first failure would produce incomplete evidence records. Every rule is
// evaluated regardless of earlier failures. Short-circuiting is a bug.
package policy

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

const engineVersion = "dcl-replay-v0.1.0"

// Engine evaluates the 5 DPDP rules against an event, consent, and policy.
// It is intentionally stateless — no fields, no connections, no global state.
type Engine struct{}

// NewEngine creates a new Engine.
func NewEngine() *Engine {
	return &Engine{}
}

// Evaluate runs all 5 DPDP rules and returns a fully populated ReplayVerdict.
//
// Parameters:
//   - event: the event being evaluated
//   - consent: the consent record active at event time
//   - policy: the policy snapshot active at event time
//   - now: the injected time for all temporal comparisons — NEVER time.Now()
//
// All 5 rules are always evaluated. The rule_results slice always has exactly 5 entries.
func (e *Engine) Evaluate(
	event *dclv1.Event,
	consent *dclv1.ConsentRecord,
	policy *dclv1.PolicySnapshot,
	now time.Time,
) *dclv1.ReplayVerdict {
	// INSUFFICIENT_EVIDENCE is returned when inputs are nil or structurally
	// incomplete. This is a first-class outcome, not an error condition.
	// Panic on nil input is undefined legal behavior — deterministic
	// insufficiency is always preferable to a crash.
	// A hostile auditor will check that tri-state verdicts are real,
	// not theoretical. This guard makes INSUFFICIENT_EVIDENCE runtime-real.
	insufficient := false
	switch {
	case event == nil:
		insufficient = true
	case consent == nil:
		insufficient = true
	case policy == nil:
		insufficient = true
	case event.EventId == "":
		insufficient = true
	case event.EventTime == nil:
		insufficient = true
	case consent.ConsentId == "":
		insufficient = true
	case consent.GrantedAt == nil:
		insufficient = true
	case consent.ExpiresAt == nil:
		insufficient = true
	case len(policy.RoleAuthorizations) == 0 && len(policy.RetentionRules) == 0:
		insufficient = true
	}

	if insufficient {
		verdictHash := sha256.Sum256([]byte("INSUFFICIENT_EVIDENCE"))
		return &dclv1.ReplayVerdict{
			Verdict:       "INSUFFICIENT_EVIDENCE",
			RuleResults:   []*dclv1.RuleResult{},
			ReplayCount:   0,
			AllIdentical:  false,
			VerdictHash:   verdictHash[:],
			EngineVersion: engineVersion,
			InjectedTime:  timestamppb.New(now),
		}
	}

	results := make([]*dclv1.RuleResult, 0, 5)

	// Rule 1: ConsentValidity (DPDP Section 6)
	results = append(results, e.evaluateConsentValidity(consent, now))

	// Rule 2: PurposeLimitation (DPDP Section 4)
	results = append(results, e.evaluatePurposeLimitation(event, consent))

	// Rule 3: ActorAuthorization (DPDP Section 8(5))
	results = append(results, e.evaluateActorAuthorization(event, policy))

	// Rule 4: DataCategoryScope (DPDP Section 6 + 4)
	results = append(results, e.evaluateDataCategoryScope(event, consent))

	// Rule 5: RetentionValidity (DPDP Section 8(7))
	results = append(results, e.evaluateRetentionValidity(event, policy))

	// Verdict: ALL 5 pass → ACCESS_LAWFUL, ANY fails → ACCESS_UNLAWFUL.
	verdict := "ACCESS_LAWFUL"
	for _, r := range results {
		if !r.Passed {
			verdict = "ACCESS_UNLAWFUL"
			break
		}
	}

	// Compute verdict_hash as SHA256 of a deterministic string.
	//
	// EXACT FORMAT (this MUST NEVER change — it is part of the evidence chain):
	//   verdict|rule0_name:rule0_passed:rule0_reason|rule1_name:...|...|rule4_name:...
	//
	// WARNING: reason strings must never contain '|' or ':' — they are hash separators.
	// This is enforced by convention in MVI scope. If reason strings ever need
	// these characters, the hash format must be versioned and migrated.
	verdictHash := computeVerdictHash(verdict, results)

	return &dclv1.ReplayVerdict{
		Verdict:       verdict,
		RuleResults:   results,
		ReplayCount:   1,
		AllIdentical:  true,
		VerdictHash:   verdictHash,
		EngineVersion: engineVersion,
		InjectedTime:  timestamppb.New(now),
	}
}

// evaluateConsentValidity checks whether consent was active at the injected time.
// Validity is computed from timestamps only — is_active is NEVER read (Critical Constraint 3).
func (e *Engine) evaluateConsentValidity(consent *dclv1.ConsentRecord, now time.Time) *dclv1.RuleResult {
	grantedAt := consent.GrantedAt.AsTime()
	expiresAt := consent.ExpiresAt.AsTime()

	// Consent not yet granted.
	if now.Before(grantedAt) {
		return &dclv1.RuleResult{
			Rule:   "ConsentValidity",
			Passed: false,
			Reason: fmt.Sprintf("Consent %s is not yet granted at event time", consent.ConsentId),
		}
	}

	// Consent expired.
	if !now.Before(expiresAt) {
		return &dclv1.RuleResult{
			Rule:   "ConsentValidity",
			Passed: false,
			Reason: fmt.Sprintf("Consent %s is expired at event time", consent.ConsentId),
		}
	}

	// Consent revoked. revoked_at is zero value if not revoked.
	if consent.RevokedAt != nil && consent.RevokedAt.IsValid() && !consent.RevokedAt.AsTime().IsZero() {
		revokedAt := consent.RevokedAt.AsTime()
		if !now.Before(revokedAt) {
			return &dclv1.RuleResult{
				Rule:   "ConsentValidity",
				Passed: false,
				Reason: fmt.Sprintf("Consent %s is revoked at event time", consent.ConsentId),
			}
		}
	}

	return &dclv1.RuleResult{
		Rule:   "ConsentValidity",
		Passed: true,
		Reason: fmt.Sprintf("Consent %s is valid at event time", consent.ConsentId),
	}
}

// evaluatePurposeLimitation checks whether the access purpose is within consent scope.
func (e *Engine) evaluatePurposeLimitation(event *dclv1.Event, consent *dclv1.ConsentRecord) *dclv1.RuleResult {
	for _, p := range consent.PermittedPurposes {
		if p == event.AccessPurpose {
			return &dclv1.RuleResult{
				Rule:   "PurposeLimitation",
				Passed: true,
				Reason: fmt.Sprintf("Purpose %s is permitted by consent", event.AccessPurpose),
			}
		}
	}

	return &dclv1.RuleResult{
		Rule:   "PurposeLimitation",
		Passed: false,
		Reason: fmt.Sprintf("Purpose %s is not in permitted purposes %v", event.AccessPurpose, consent.PermittedPurposes),
	}
}

// evaluateActorAuthorization checks whether the actor's role is authorized for the action
// and data category under the policy.
func (e *Engine) evaluateActorAuthorization(event *dclv1.Event, policy *dclv1.PolicySnapshot) *dclv1.RuleResult {
	var roleAuth *dclv1.RoleAuthorization
	for _, ra := range policy.RoleAuthorizations {
		if ra == nil {
			continue
		}
		if ra.Role == event.ActorRole {
			roleAuth = ra
			break
		}
	}

	if roleAuth == nil {
		return &dclv1.RuleResult{
			Rule:   "ActorAuthorization",
			Passed: false,
			Reason: fmt.Sprintf("Role %s is not authorized in policy", event.ActorRole),
		}
	}

	actionPermitted := false
	for _, a := range roleAuth.PermittedActions {
		if a == event.Action {
			actionPermitted = true
			break
		}
	}

	categoryPermitted := false
	for _, c := range roleAuth.PermittedCategories {
		if c == event.DataCategory {
			categoryPermitted = true
			break
		}
	}

	if actionPermitted && categoryPermitted {
		return &dclv1.RuleResult{
			Rule:   "ActorAuthorization",
			Passed: true,
			Reason: fmt.Sprintf("Role %s is authorized for %s on %s", event.ActorRole, event.Action, event.DataCategory),
		}
	}

	return &dclv1.RuleResult{
		Rule:   "ActorAuthorization",
		Passed: false,
		Reason: fmt.Sprintf("Role %s is not authorized for %s on %s", event.ActorRole, event.Action, event.DataCategory),
	}
}

// evaluateDataCategoryScope checks whether the data category is within consent scope.
func (e *Engine) evaluateDataCategoryScope(event *dclv1.Event, consent *dclv1.ConsentRecord) *dclv1.RuleResult {
	for _, c := range consent.PermittedCategories {
		if c == event.DataCategory {
			return &dclv1.RuleResult{
				Rule:   "DataCategoryScope",
				Passed: true,
				Reason: fmt.Sprintf("Category %s is within consent scope", event.DataCategory),
			}
		}
	}

	return &dclv1.RuleResult{
		Rule:   "DataCategoryScope",
		Passed: false,
		Reason: fmt.Sprintf("Category %s is not in permitted categories %v", event.DataCategory, consent.PermittedCategories),
	}
}

// evaluateRetentionValidity checks whether a retention rule exists for the data category.
//
// KNOWN LIMITATION:
// Full retention validation (comparing data creation timestamp against retention
// period) is intentionally deferred. Data creation timestamps are not part of
// the MVI event schema. This rule verifies only that a retention policy exists
// for the category. A missing retention rule means the organization has no
// documented basis for retaining data of this category.
func (e *Engine) evaluateRetentionValidity(event *dclv1.Event, policy *dclv1.PolicySnapshot) *dclv1.RuleResult {
	for _, rr := range policy.RetentionRules {
		if rr == nil {
			continue
		}
		if rr.DataCategory == event.DataCategory {
			return &dclv1.RuleResult{
				Rule:   "RetentionValidity",
				Passed: true,
				Reason: fmt.Sprintf("Retention rule exists for %s: %d days", event.DataCategory, rr.RetentionDays),
			}
		}
	}

	return &dclv1.RuleResult{
		Rule:   "RetentionValidity",
		Passed: false,
		Reason: fmt.Sprintf("No retention rule for category %s", event.DataCategory),
	}
}

// computeVerdictHash produces a SHA256 hash of the verdict in a deterministic format.
//
// Format (MUST NEVER change — part of the evidence chain):
//
//	verdict|rule0_name:rule0_passed:rule0_reason|rule1_name:...|...|rule4_name:...
//
// WARNING: reason strings must never contain '|' or ':' — they are hash separators.
func computeVerdictHash(verdict string, results []*dclv1.RuleResult) []byte {
	var sb strings.Builder
	sb.WriteString(verdict)
	for _, r := range results {
		sb.WriteString(fmt.Sprintf("|%s:%t:%s", r.Rule, r.Passed, r.Reason))
	}
	hash := sha256.Sum256([]byte(sb.String()))
	return hash[:]
}
