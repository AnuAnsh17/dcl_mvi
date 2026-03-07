package verifier

import (
	"bytes"
	"fmt"

	"github.com/AnuAnsh17/dcl/internal/policy"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// Verifier performs independent forensic verification of DCL evidence bundles.
//
// It operates entirely on in-memory data — no storage layer, no network,
// no external services. Every value is recomputed from inputs and compared
// to stored values. A verifier that trusts stored values is not a verifier.
type Verifier struct {
	engine *policy.Engine
}

// NewVerifier creates a new independent verifier with a fresh policy engine.
func NewVerifier() *Verifier {
	return &Verifier{engine: policy.NewEngine()}
}

// VerifyBundle performs full forensic verification of an EvidenceBundle.
//
// Verification order (DO NOT REORDER):
//  1. Temporal proof verification
//  2. Event hash verification
//  3. Chain position validation
//  4. Merkle inclusion verification
//  5. Replay verdict verification
//
// Each step must pass before the next is attempted. If any step fails,
// the returned error wraps the appropriate sentinel error for programmatic
// inspection using errors.Is.
func (v *Verifier) VerifyBundle(bundle *dclv1.EvidenceBundle) error {
	// Step 0: Structural validation.
	if err := validateBundle(bundle); err != nil {
		return err
	}

	// Step 1: Temporal proof verification.
	if err := VerifyTemporalProof(bundle); err != nil {
		return err
	}

	record := bundle.EvidenceRecord

	// Step 2: Event hash verification.
	// Recompute the hash from the event, temporal proof, chain position,
	// and previous hash. Compare to the stored EventHash.
	recomputedHash, err := RecomputeEventHash(
		bundle.Event,
		record.TemporalProof,
		record.ChainPosition,
		record.PreviousHash,
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEventHashMismatch, err)
	}
	if !bytes.Equal(recomputedHash, record.EventHash) {
		return fmt.Errorf("%w: expected %x, got %x — event content may have been tampered",
			ErrEventHashMismatch, record.EventHash, recomputedHash)
	}

	// Step 3: Chain position validation.
	if err := VerifyChainPosition(record); err != nil {
		return err
	}

	// Step 4: Merkle inclusion verification.
	// A bundle without Merkle anchoring is not a complete forensic bundle.
	// Missing MerkleRoot means the batch was never finalized or the record
	// was exported before FinalizeBatch completed. Reject explicitly.
	if len(bundle.EvidenceRecord.MerkleRoot) == 0 {
		return fmt.Errorf("%w: merkle root is missing — bundle is not batch-anchored",
			ErrMerkleProofInvalid)
	}
	if len(bundle.EvidenceRecord.MerkleInclusionProof) == 0 {
		return fmt.Errorf("%w: merkle inclusion proof is missing",
			ErrMerkleProofInvalid)
	}

	// For single-bundle verification, we use leaf index 0.
	// The bundle's Merkle proof was generated for the record's position within
	// its batch. Without knowing the batch composition, we verify using index 0
	// only when the bundle contains a single record.
	//
	// For multi-record batches, callers should use VerifyMerkleInclusion directly.
	if err := VerifyMerkleInclusion(record, 0); err != nil {
		return err
	}

	// Step 5: Replay verdict verification.
	if err := VerifyReplayVerdict(bundle, v.engine); err != nil {
		return err
	}

	return nil
}

// validateBundle checks that the bundle and all required fields are present.
func validateBundle(bundle *dclv1.EvidenceBundle) error {
	if bundle == nil {
		return fmt.Errorf("%w", ErrBundleInvalid)
	}
	if bundle.Event == nil {
		return fmt.Errorf("%w: Event is nil", ErrBundleInvalid)
	}
	if bundle.EvidenceRecord == nil {
		return fmt.Errorf("%w: EvidenceRecord is nil", ErrBundleInvalid)
	}
	if bundle.ReplayVerdict == nil {
		return fmt.Errorf("%w: ReplayVerdict is nil", ErrBundleInvalid)
	}
	if bundle.PolicySnapshot == nil {
		return fmt.Errorf("%w: PolicySnapshot is nil", ErrBundleInvalid)
	}
	if len(bundle.EvidenceRecord.EventHash) == 0 {
		return fmt.Errorf("%w: EventHash is empty", ErrBundleInvalid)
	}
	if bundle.EvidenceRecord.TemporalProof == nil {
		return fmt.Errorf("%w: TemporalProof is nil — cannot verify event hash", ErrBundleInvalid)
	}
	return nil
}
