package verifier

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"google.golang.org/protobuf/proto"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// RecomputeEventHash recomputes the canonical event hash exactly as performed
// during ingestion. If the recomputed hash differs from EvidenceRecord.EventHash,
// the event content or temporal proof has been tampered with.
//
// Hash formula (must match internal/hasher/hasher.go exactly):
//
//	H(e_i) = SHA256(
//	    canonical_event_bytes_i ||
//	    canonical_temporal_proof_bytes_i ||
//	    chain_position_bytes_i ||
//	    H(e_{i-1})
//	)
func RecomputeEventHash(
	event *dclv1.Event,
	temporalProof *dclv1.TemporalProof,
	chainPosition uint64,
	previousHash []byte,
) ([]byte, error) {
	if event == nil {
		return nil, fmt.Errorf("verifier: event is nil")
	}
	if temporalProof == nil {
		return nil, fmt.Errorf("verifier: temporal proof is nil")
	}
	if len(previousHash) != sha256.Size {
		return nil, fmt.Errorf("verifier: previous hash length = %d, want %d", len(previousHash), sha256.Size)
	}

	// Canonical event bytes — deterministic marshaling identical to ingestion.
	canonicalEventBytes, err := proto.MarshalOptions{
		Deterministic: true,
		AllowPartial:  false,
	}.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("verifier: failed to marshal event: %w", err)
	}
	if len(canonicalEventBytes) == 0 {
		return nil, fmt.Errorf("verifier: canonical event bytes are empty")
	}

	// Canonical temporal proof bytes — deterministic marshaling identical to ingestion.
	temporalProofBytes, err := proto.MarshalOptions{
		Deterministic: true,
		AllowPartial:  false,
	}.Marshal(temporalProof)
	if err != nil {
		return nil, fmt.Errorf("verifier: failed to marshal temporal proof: %w", err)
	}

	// Chain position as big-endian uint64 — identical to ingestion.
	chainPositionBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(chainPositionBytes, chainPosition)

	// Concatenate and hash — identical order to internal/hasher/hasher.go.
	input := make([]byte, 0, len(canonicalEventBytes)+len(temporalProofBytes)+len(chainPositionBytes)+len(previousHash))
	input = append(input, canonicalEventBytes...)
	input = append(input, temporalProofBytes...)
	input = append(input, chainPositionBytes...)
	input = append(input, previousHash...)

	hash := sha256.Sum256(input)
	return hash[:], nil
}
