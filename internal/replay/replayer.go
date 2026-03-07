// Package replay implements deterministic replay of policy decisions.
//
// INVARIANT 3: DETERMINISTIC REPLAYABILITY
// Given the same event, consent state, policy snapshot, and injected time,
// the replay engine MUST produce an identical verdict every time.
//
// This is enforced by:
// - Using only pure functions (policy.Engine.Evaluate)
// - Injecting time as a parameter (never calling time.Now())
// - Reading from immutable storage (events, consents, policies)
// - No goroutines, no randomness, no non-deterministic operations
//
// WHAT REPLAY PROVES:
// "At time T, under policy version V, with consent C,
// the access decision for event E was VERDICT."
package replay

import (
	"context"
	"fmt"
	"time"

	"github.com/AnuAnsh17/dcl/internal/policy"
	"github.com/AnuAnsh17/dcl/internal/storage"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

type Replayer struct {
	events   storage.EventStore
	consents storage.ConsentStore
	policies storage.PolicyStore
	evidence storage.EvidenceStore
	engine   *policy.Engine
}

func NewReplayer(
	events storage.EventStore,
	consents storage.ConsentStore,
	policies storage.PolicyStore,
	evidence storage.EvidenceStore,
	engine *policy.Engine,
) *Replayer {
	return &Replayer{
		events:   events,
		consents: consents,
		policies: policies,
		evidence: evidence,
		engine:   engine,
	}
}

func (r *Replayer) ReplayEvent(
	ctx context.Context,
	eventID string,
	at time.Time,
) (*dclv1.ReplayVerdict, error) {
	if ctx == nil {
		return nil, fmt.Errorf("Replayer.ReplayEvent: context must not be nil")
	}
	if eventID == "" {
		return nil, fmt.Errorf("Replayer.ReplayEvent: eventID must not be empty")
	}
	if at.IsZero() {
		return nil, fmt.Errorf("Replayer.ReplayEvent: at time must not be zero")
	}
	if r.engine == nil {
		return nil, fmt.Errorf("Replayer.ReplayEvent: policy engine is nil")
	}

	event, err := r.events.GetEvent(ctx, eventID)
	if err != nil {
		return nil, fmt.Errorf("Replayer.ReplayEvent: %w", err)
	}
	if event == nil {
		return nil, fmt.Errorf("Replayer.ReplayEvent: event not found: %s", eventID)
	}

	var consent *dclv1.ConsentRecord
	if event.ConsentId != "" {
		consent, err = r.consents.GetConsent(ctx, event.ConsentId)
	} else {
		consent, err = r.consents.GetActiveConsentForSubject(ctx, event.SubjectId, at)
	}
	if err != nil {
		return nil, fmt.Errorf("Replayer.ReplayEvent: %w", err)
	}
	// consent may be nil - policy engine handles nil consent as INSUFFICIENT_EVIDENCE
	// Do NOT return error on nil consent

	// Replay loads the exact policy version pinned on the EvidenceRecord.
	// This guarantees deterministic reproduction of the original decision.
	var policySnapshot *dclv1.PolicySnapshot
	evidenceRecord, err := r.evidence.GetEvidence(ctx, eventID)
	if err != nil {
		return nil, fmt.Errorf("Replayer.ReplayEvent: %w", err)
	}
	if evidenceRecord != nil && evidenceRecord.PinnedPolicyVersion > 0 {
		policySnapshot, err = r.policies.GetPolicyByVersion(ctx, evidenceRecord.PinnedPolicyVersion)
		if err != nil {
			return nil, fmt.Errorf("Replayer.ReplayEvent: "+
				"failed to fetch pinned policy version %d: %w",
				evidenceRecord.PinnedPolicyVersion, err)
		}
		if policySnapshot == nil {
			return nil, fmt.Errorf("Replayer.ReplayEvent: "+
				"pinned policy version %d not found in storage — "+
				"this is an integrity failure, not an evidence gap; "+
				"the policy that produced the original verdict is missing",
				evidenceRecord.PinnedPolicyVersion)
		}
	} else {
		// Fallback for legacy records (pre-Week-6): use latest policy.
		policySnapshot, err = r.policies.GetLatestPolicy(ctx)
		if err != nil {
			return nil, fmt.Errorf("Replayer.ReplayEvent: %w", err)
		}
	}

	verdict := r.engine.Evaluate(event, consent, policySnapshot, at)
	if verdict == nil {
		return nil, fmt.Errorf("Replayer.ReplayEvent: policy engine returned nil verdict")
	}
	// engine.Evaluate is a pure function.
	// Identical inputs ALWAYS produce identical outputs.
	// Time is injected via `at`.

	return verdict, nil
}
