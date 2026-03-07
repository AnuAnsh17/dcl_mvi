package verifier

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/AnuAnsh17/dcl/internal/temporal"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// VerifyTemporalProof verifies that the temporal proof in the bundle is
// cryptographically valid for the event bytes it claims to notarize.
// This prevents an attacker from substituting a self-generated temporal
// proof while keeping a consistent event hash.
// For MVI this uses the deterministic stub authority. Production will
// verify against pinned Roughtime authority public keys.
func VerifyTemporalProof(bundle *dclv1.EvidenceBundle) error {
	if bundle.EvidenceRecord.TemporalProof == nil {
		return fmt.Errorf("%w: temporal proof is nil", ErrBundleInvalid)
	}
	if bundle.Event == nil {
		return fmt.Errorf("%w: event is nil", ErrBundleInvalid)
	}

	opts := proto.MarshalOptions{Deterministic: true, AllowPartial: false}
	eventBytes, err := opts.Marshal(bundle.Event)
	if err != nil {
		return fmt.Errorf("%w: failed to marshal event: %v", ErrBundleInvalid, err)
	}

	verifier := &temporal.ProofVerifier{}
	if err := verifier.VerifyProof(bundle.EvidenceRecord.TemporalProof, eventBytes); err != nil {
		return fmt.Errorf("%w: temporal proof verification failed: %v", ErrBundleInvalid, err)
	}

	return nil
}
