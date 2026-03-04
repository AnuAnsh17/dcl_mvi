// Package hasher implements SHA-256 hash chain construction for DCL events.
//
// BREAKING CHANGE (Week 3 Day 2):
// Hash formula now includes chain_position and TemporalProof.
// This intentionally invalidates all Week 2 hashes.
//
// Hash formula:
//
//	H(e_i) = SHA256(
//	    canonical_event_bytes_i ||
//	    canonical_temporal_proof_bytes_i ||
//	    chain_position_bytes_i ||
//	    H(e_{i-1})
//	)
package hasher

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"google.golang.org/protobuf/proto"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// Hasher computes SHA-256 hashes for DCL chain construction.
type Hasher struct{}

// NewHasher creates a new stateless hasher.
func NewHasher() *Hasher {
	return &Hasher{}
}

// HashEvent computes the canonical event hash for chain binding.
func (h *Hasher) HashEvent(
	canonicalEventBytes []byte,
	temporalProof *dclv1.TemporalProof,
	chainPosition uint64,
	previousHash []byte,
) ([]byte, error) {
	if len(canonicalEventBytes) == 0 {
		return nil, fmt.Errorf("hasher: canonical event bytes are empty")
	}
	if temporalProof == nil {
		return nil, fmt.Errorf("hasher: temporal proof is nil")
	}
	if len(previousHash) != sha256.Size {
		return nil, fmt.Errorf("hasher: previous hash length = %d, want %d", len(previousHash), sha256.Size)
	}

	temporalProofBytes, err := proto.MarshalOptions{
		Deterministic: true,
		AllowPartial:  false,
	}.Marshal(temporalProof)
	if err != nil {
		return nil, fmt.Errorf("hasher: failed to marshal temporal proof: %w", err)
	}

	chainPositionBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(chainPositionBytes, chainPosition)

	input := make([]byte, 0, len(canonicalEventBytes)+len(temporalProofBytes)+len(chainPositionBytes)+len(previousHash))
	input = append(input, canonicalEventBytes...)
	input = append(input, temporalProofBytes...)
	input = append(input, chainPositionBytes...)
	input = append(input, previousHash...)

	hash := sha256.Sum256(input)
	return hash[:], nil
}
