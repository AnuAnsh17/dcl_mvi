// Package verifier implements independent forensic verification for DCL evidence bundles.
//
// The verifier proves four properties for every EvidenceBundle:
//  1. Event hash integrity — the event was not tampered with
//  2. Hash chain linkage — the event's position in the chain is authentic
//  3. Merkle inclusion — the event is part of the finalized batch
//  4. Replay verdict reproducibility — the verdict is deterministically correct
//
// The verifier has ZERO dependency on DCL's storage layer, network, or
// external services. It operates entirely on the EvidenceBundle in memory.
package verifier

import "errors"

var (
	// ErrBundleInvalid indicates the bundle is nil or missing required fields.
	ErrBundleInvalid = errors.New("verifier: bundle is nil or missing required fields")

	// ErrEventHashMismatch indicates the recomputed event hash does not match the stored EventHash.
	ErrEventHashMismatch = errors.New("verifier: recomputed event hash does not match stored EventHash")

	// ErrChainLinkBroken indicates PreviousHash does not match the expected value.
	ErrChainLinkBroken = errors.New("verifier: PreviousHash does not match expected value")

	// ErrMerkleProofInvalid indicates Merkle inclusion proof verification failed.
	ErrMerkleProofInvalid = errors.New("verifier: Merkle inclusion proof verification failed")

	// ErrVerdictMismatch indicates the recomputed VerdictHash does not match the stored VerdictHash.
	ErrVerdictMismatch = errors.New("verifier: recomputed VerdictHash does not match stored VerdictHash")
)
