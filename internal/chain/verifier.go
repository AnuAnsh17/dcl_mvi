package chain

import (
	"bytes"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/merkle"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

type Verifier struct {
	hasher *hasher.Hasher
}

func NewVerifier(h *hasher.Hasher) *Verifier {
	return &Verifier{hasher: h}
}

func (v *Verifier) VerifyChain(
	records []*dclv1.EvidenceRecord,
	events []*dclv1.Event,
) error {
	if len(records) == 0 {
		return fmt.Errorf("no records provided for verification")
	}
	if len(records) != len(events) {
		return fmt.Errorf("records/events length mismatch")
	}

	for i := range records {
		eventBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(events[i])
		if err != nil {
			return fmt.Errorf("failed to marshal event at index %d: %w", i, err)
		}

		recomputedHash, err := v.hasher.HashEvent(
			eventBytes,
			records[i].TemporalProof,
			records[i].ChainPosition,
			records[i].PreviousHash,
		)
		if err != nil {
			return fmt.Errorf("hash recomputation failed at index %d: %w", i, err)
		}

		if !bytes.Equal(recomputedHash, records[i].EventHash) {
			return fmt.Errorf("chain verification failed at index %d", i)
		}
	}

	return nil
}

func (v *Verifier) VerifyLinkage(
	records []*dclv1.EvidenceRecord,
) error {
	if len(records) == 0 {
		return fmt.Errorf("no records provided for linkage verification")
	}

	for i := 1; i < len(records); i++ {
		if !bytes.Equal(records[i].PreviousHash, records[i-1].EventHash) {
			return fmt.Errorf("chain linkage broken at index %d", i)
		}
	}

	return nil
}

func (v *Verifier) VerifyMerkleBatch(
	records []*dclv1.EvidenceRecord,
) error {
	if len(records) == 0 {
		return fmt.Errorf("no records provided for merkle verification")
	}

	for i := range records {
		valid := merkle.VerifyProof(
			records[i].EventHash,
			records[i].MerkleInclusionProof,
			records[i].MerkleRoot,
			i,
		)
		if !valid {
			return fmt.Errorf("merkle proof invalid for record %d", i)
		}
	}

	return nil
}
