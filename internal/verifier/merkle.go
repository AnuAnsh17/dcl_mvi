package verifier

import (
	"fmt"

	"github.com/AnuAnsh17/dcl/internal/merkle"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// VerifyMerkleInclusion verifies that an evidence record's EventHash is included
// in the Merkle tree identified by the stored MerkleRoot, using the stored
// MerkleInclusionProof.
//
// This delegates to the existing merkle.VerifyProof implementation — the verifier
// does NOT reimplement Merkle verification.
//
// An empty MerkleInclusionProof is valid when the Merkle tree contains a single
// leaf (the leaf is the root).
//
// The leafIndex parameter specifies the position of this leaf within the batch.
// This must match the index used by Builder.FinalizeBatch during tree construction.
func VerifyMerkleInclusion(record *dclv1.EvidenceRecord, leafIndex int) error {
	if record == nil {
		return fmt.Errorf("%w: record is nil", ErrMerkleProofInvalid)
	}
	if len(record.EventHash) == 0 {
		return fmt.Errorf("%w: EventHash is empty", ErrMerkleProofInvalid)
	}
	if len(record.MerkleRoot) == 0 {
		return fmt.Errorf("%w: MerkleRoot is empty", ErrMerkleProofInvalid)
	}

	// MerkleInclusionProof may be empty (nil or zero length) when the tree
	// contains a single leaf — in that case the leaf IS the root.
	// merkle.VerifyProof handles this correctly.

	if !merkle.VerifyProof(record.EventHash, record.MerkleInclusionProof, record.MerkleRoot, leafIndex) {
		return fmt.Errorf("%w: EventHash %x is not included in MerkleRoot %x at index %d",
			ErrMerkleProofInvalid, record.EventHash, record.MerkleRoot, leafIndex)
	}

	return nil
}
