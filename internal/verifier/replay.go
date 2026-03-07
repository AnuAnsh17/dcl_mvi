package verifier

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/AnuAnsh17/dcl/internal/policy"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

func recomputeVerdictHashFromString(verdictStr string) []byte {
	hash := sha256.Sum256([]byte(verdictStr))
	return hash[:]
}

// RecomputeVerdictHash reproduces the exact verdict hash computation from
// internal/policy/engine.go computeVerdictHash.
//
// Format (MUST NEVER change — part of the evidence chain):
//
//	verdict|rule0_name:rule0_passed:rule0_reason|rule1_name:...|...|rule4_name:...
//
// For INSUFFICIENT_EVIDENCE verdicts with empty RuleResults, the hash is:
//
//	SHA256("INSUFFICIENT_EVIDENCE")
func RecomputeVerdictHash(verdict *dclv1.ReplayVerdict) ([]byte, error) {
	if verdict == nil {
		return nil, fmt.Errorf("verifier: verdict is nil")
	}

	// INSUFFICIENT_EVIDENCE special case: hash is SHA256 of the verdict string alone.
	if verdict.Verdict == "INSUFFICIENT_EVIDENCE" && len(verdict.RuleResults) == 0 {
		hash := sha256.Sum256([]byte("INSUFFICIENT_EVIDENCE"))
		return hash[:], nil
	}

	// Standard case: exact reproduction of computeVerdictHash from engine.go
	var sb strings.Builder
	sb.WriteString(verdict.Verdict)
	for _, r := range verdict.RuleResults {
		sb.WriteString(fmt.Sprintf("|%s:%t:%s", r.Rule, r.Passed, r.Reason))
	}
	hash := sha256.Sum256([]byte(sb.String()))
	return hash[:], nil
}

// VerifyReplayVerdict re-runs the policy engine against the bundle's event,
// consent, and policy snapshot using the injected time, then compares the
// verdict string and VerdictHash.
//
// This proves the verdict is deterministically reproducible from the inputs.
func VerifyReplayVerdict(bundle *dclv1.EvidenceBundle, engine *policy.Engine) error {
	if bundle == nil {
		return fmt.Errorf("%w: bundle is nil", ErrVerdictMismatch)
	}
	if bundle.ReplayVerdict == nil {
		return fmt.Errorf("%w: ReplayVerdict is nil", ErrVerdictMismatch)
	}
	if bundle.Event == nil {
		return fmt.Errorf("%w: Event is nil — cannot reproduce verdict", ErrVerdictMismatch)
	}
	if bundle.PolicySnapshot == nil {
		return fmt.Errorf("%w: PolicySnapshot is nil — cannot reproduce verdict", ErrVerdictMismatch)
	}
	if bundle.ReplayVerdict.InjectedTime == nil {
		return fmt.Errorf("%w: InjectedTime is nil — cannot reproduce verdict", ErrVerdictMismatch)
	}

	storedVerdict := bundle.ReplayVerdict
	injectedTime := storedVerdict.InjectedTime.AsTime()

	// Re-run the policy engine with the exact same inputs.
	// ConsentRecord may be nil — the engine handles this with INSUFFICIENT_EVIDENCE.
	recomputedVerdict := engine.Evaluate(
		bundle.Event,
		bundle.ConsentRecord,
		bundle.PolicySnapshot,
		injectedTime,
	)

	// Step 1: Verdict string must match.
	if recomputedVerdict.Verdict != storedVerdict.Verdict {
		return fmt.Errorf("%w: stored verdict is %q but recomputed verdict is %q",
			ErrVerdictMismatch, storedVerdict.Verdict, recomputedVerdict.Verdict)
	}

	// Build the synthetic recomputed verdict string the same way the engine does.
	var sb strings.Builder
	sb.WriteString(recomputedVerdict.Verdict)
	for _, r := range recomputedVerdict.RuleResults {
		sb.WriteString(fmt.Sprintf("|%s:%t:%s", r.Rule, r.Passed, r.Reason))
	}
	recomputedVerdictStr := sb.String()

	// Step 2: Recompute VerdictHash from the recomputed verdict string.
	// VerdictHash is recomputed from the recomputed verdict string,
	// not from stored RuleResults. This prevents an attacker from
	// editing RuleResults and recomputing a matching hash to fool
	// the verifier.
	recomputedHash := recomputeVerdictHashFromString(recomputedVerdictStr)

	// Step 3: Compare recomputed hash to stored hash.
	if !bytes.Equal(recomputedHash, storedVerdict.VerdictHash) {
		return fmt.Errorf("%w: verdict hash mismatch — stored hash does not match hash of recomputed verdict",
			ErrVerdictMismatch)
	}

	return nil
}
