package replay

import (
	"context"
	"fmt"
	"time"

	"github.com/AnuAnsh17/dcl/internal/storage"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// ReplayerInterface allows BundleBuilder to use any replayer implementation.
// *Replayer from replayer.go satisfies this interface - no changes required.
// Defined here to enable mock injection in tests without modifying replayer.go.
type ReplayerInterface interface {
	ReplayEvent(ctx context.Context, eventID string, at time.Time) (*dclv1.ReplayVerdict, error)
}

type EvidenceBundle struct {
	Event *dclv1.Event
	// ConsentRecord is the consent active at `at` time for the event subject.
	// May be nil if no active consent existed - policy engine handles this as INSUFFICIENT_EVIDENCE.
	// Included in bundle for independent forensic verification.
	ConsentRecord  *dclv1.ConsentRecord
	EvidenceRecord *dclv1.EvidenceRecord
	PolicySnapshot *dclv1.PolicySnapshot
	ReplayVerdict  *dclv1.ReplayVerdict
}

// Bundle builder - forensic evidence bundle assembly.
//
// An EvidenceBundle packages all artifacts required to independently verify
// an access decision:
//
//   - the original event
//   - the consent record active at event time (may be nil)
//   - the cryptographic evidence record (hash chain + Merkle proof)
//   - the policy snapshot used for evaluation
//   - the replay verdict (deterministic, reproducible)
//
// The bundle is self-contained. A verifier can validate every claim
// offline without access to DCL internals.
type BundleBuilder struct {
	events   storage.EventStore
	consents storage.ConsentStore
	evidence storage.EvidenceStore
	policies storage.PolicyStore
	replayer ReplayerInterface
}

func NewBundleBuilder(
	events storage.EventStore,
	consents storage.ConsentStore,
	evidence storage.EvidenceStore,
	policies storage.PolicyStore,
	replayer ReplayerInterface,
) *BundleBuilder {
	return &BundleBuilder{
		events:   events,
		consents: consents,
		evidence: evidence,
		policies: policies,
		replayer: replayer,
	}
}

func (b *BundleBuilder) BuildEvidenceBundle(
	ctx context.Context,
	eventID string,
	at time.Time,
) (*EvidenceBundle, error) {
	if ctx == nil {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: ctx must not be nil")
	}
	if eventID == "" {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: eventID must not be empty")
	}
	if at.IsZero() {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: at time must not be zero")
	}

	event, err := b.events.GetEvent(ctx, eventID)
	if err != nil {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: %w", err)
	}
	if event == nil {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: event not found: %s", eventID)
	}

	var consent *dclv1.ConsentRecord
	if event.ConsentId != "" {
		consent, err = b.consents.GetConsent(ctx, event.ConsentId)
	} else {
		consent, err = b.consents.GetActiveConsentForSubject(ctx, event.SubjectId, at)
	}
	if err != nil {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: %w", err)
	}
	// consent may be nil - no active consent at `at` time.
	// Do NOT return error on nil consent.
	// The bundle includes nil consent for forensic completeness.
	// The replay verdict will reflect INSUFFICIENT_EVIDENCE if consent is nil.

	record, err := b.evidence.GetEvidence(ctx, eventID)
	if err != nil {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: %w", err)
	}
	if record == nil {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: evidence record not found for event: %s", eventID)
	}

	// Policy version pinning: load the exact policy snapshot used at ingestion
	// time. The bundle must contain the same policy that produced the verdict.
	// Fallback to GetLatestPolicy only for pre-Week-6 records without pinning.
	var policySnapshot *dclv1.PolicySnapshot
	if record != nil && record.PinnedPolicyVersion > 0 {
		policySnapshot, err = b.policies.GetPolicyByVersion(ctx, record.PinnedPolicyVersion)
		if err != nil {
			return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: "+
				"failed to fetch pinned policy version %d: %w",
				record.PinnedPolicyVersion, err)
		}
		if policySnapshot == nil {
			return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: "+
				"pinned policy version %d not found — bundle cannot be assembled",
				record.PinnedPolicyVersion)
		}
	} else {
		policySnapshot, err = b.policies.GetLatestPolicy(ctx)
		if err != nil {
			return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: "+
				"failed to fetch latest policy: %w", err)
		}
	}

	verdict, err := b.replayer.ReplayEvent(ctx, eventID, at)
	if err != nil {
		return nil, fmt.Errorf("BundleBuilder.BuildEvidenceBundle: replay failed: %w", err)
	}
	// Replay uses the same injected `at` time - never time.Now().
	// Verdict is deterministic: same inputs always produce same output.

	return &EvidenceBundle{
		Event:          event,
		ConsentRecord:  consent,
		EvidenceRecord: record,
		PolicySnapshot: policySnapshot,
		ReplayVerdict:  verdict,
	}, nil
}
