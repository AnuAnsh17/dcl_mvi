package verifier

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// zeroHash is 32 zero bytes — the PreviousHash for the first event in a chain.
var zeroHash = make([]byte, sha256.Size)

// VerifyChainPosition verifies structural chain constraints for a single bundle.
//
// Rules:
//   - ChainPosition 0: PreviousHash must be exactly 32 zero bytes (genesis position).
//   - ChainPosition > 0: PreviousHash must be exactly 32 bytes. Single-bundle
//     verification cannot prove linkage — only structural validity is checked.
//
// Limitation: full linkage verification requires multiple EvidenceRecords.
// Use VerifyChain for multi-record linkage proofs.
func VerifyChainPosition(record *dclv1.EvidenceRecord) error {
	if record == nil {
		return fmt.Errorf("%w: record is nil", ErrChainLinkBroken)
	}

	if record.ChainPosition == 0 {
		// Genesis position: PreviousHash must be 32 zero bytes.
		if len(record.PreviousHash) != sha256.Size {
			return fmt.Errorf("%w: chain position 0 requires PreviousHash of length %d, got %d",
				ErrChainLinkBroken, sha256.Size, len(record.PreviousHash))
		}
		if !bytes.Equal(record.PreviousHash, zeroHash) {
			return fmt.Errorf("%w: chain position 0 requires PreviousHash to be all zero bytes",
				ErrChainLinkBroken)
		}
		return nil
	}

	// Non-genesis position: structural validation only.
	// Single-bundle verification cannot prove that PreviousHash actually
	// matches the preceding record's EventHash. Only VerifyChain can do that.
	if len(record.PreviousHash) != sha256.Size {
		return fmt.Errorf("%w: chain position %d requires PreviousHash of length %d, got %d",
			ErrChainLinkBroken, record.ChainPosition, sha256.Size, len(record.PreviousHash))
	}

	return nil
}

// VerifyChain verifies hash chain linkage across multiple ordered EvidenceRecords.
//
// For each record after the first, PreviousHash must equal the preceding
// record's EventHash. This proves the causal ordering of the chain.
func VerifyChain(records []*dclv1.EvidenceRecord) error {
	if len(records) == 0 {
		return fmt.Errorf("%w: no records provided", ErrChainLinkBroken)
	}

	for i := 1; i < len(records); i++ {
		if records[i] == nil {
			return fmt.Errorf("%w: record at index %d is nil", ErrChainLinkBroken, i)
		}
		if records[i-1] == nil {
			return fmt.Errorf("%w: record at index %d is nil", ErrChainLinkBroken, i-1)
		}
		if !bytes.Equal(records[i].PreviousHash, records[i-1].EventHash) {
			return fmt.Errorf(
				"%w: record[%d].PreviousHash (%x) != record[%d].EventHash (%x)",
				ErrChainLinkBroken, i, records[i].PreviousHash, i-1, records[i-1].EventHash,
			)
		}
	}

	return nil
}
