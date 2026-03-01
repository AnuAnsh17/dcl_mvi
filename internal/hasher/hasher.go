// Package hasher implements SHA-256 hash chain construction for DCL events.
//
// HASH FORMULA (Critical Constraint 9):
//
//	H(eᵢ) = SHA256( serialize(eᵢ) ∥ roughtime_proofᵢ ∥ H(eᵢ₋₁) )
//
// WHY DETERMINISTIC MARSHALING:
// Two structurally identical events must produce identical byte sequences.
// Proto marshaling is not guaranteed deterministic by default — field ordering
// and encoding choices can vary. proto.MarshalOptions{Deterministic: true}
// forces consistent output so the same event always produces the same hash.
// This is required for Invariant 1 (Immutability) and Invariant 3
// (Deterministic Replayability).
//
// WHY ROUGHTIME PROOF IS INCLUDED:
// The roughtime proof binds the event to an external time source (Invariant 2:
// Temporal Integrity). Including it in the hash input means any attempt to
// backdate or forge a timestamp breaks the hash chain.
//
// WHY THE HASHER IS STATELESS:
// The Hasher performs a single pure computation: bytes in, hash out. It does
// not track chain position, store previous hashes, or manage state. Chain
// ordering and genesis hash computation are the caller's responsibility.
// This keeps the Hasher a pure function wrapper — no global state, no side
// effects — which directly serves Invariant 3 (Deterministic Replayability).
package hasher

import (
	"crypto/sha256"
	"fmt"

	"google.golang.org/protobuf/proto"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// Hasher computes SHA-256 hashes for DCL event chain construction.
// It is intentionally stateless — it holds no fields and maintains no
// internal state. Chain position and genesis hashes are externalized.
type Hasher struct{}

// NewHasher creates a new Hasher. The constructor exists for API consistency
// even though Hasher has no fields.
func NewHasher() *Hasher {
	return &Hasher{}
}

// HashEvent computes the hash chain entry for a single event.
//
// Formula: H(eᵢ) = SHA256( serialize(eᵢ) ∥ roughtime_proofᵢ ∥ H(eᵢ₋₁) )
//
// Parameters:
//   - event: the event to hash. Marshaled deterministically via protobuf.
//   - roughtimeProof: the temporal binding proof from the Roughtime server.
//   - previousHash: H(eᵢ₋₁) for chain continuity. For the genesis event,
//     this is the externally-computed genesis hash. Whatever value is
//     provided is used verbatim — the Hasher NEVER computes genesis hashes.
//
// Returns the raw 32-byte SHA-256 hash, or an error if marshaling fails.
func (h *Hasher) HashEvent(event *dclv1.Event, roughtimeProof []byte, previousHash []byte) ([]byte, error) {
	// Deterministic marshaling ensures identical events produce identical bytes.
	// This is non-negotiable for Invariant 1 (Immutability) — if marshaling
	// varies between runs, the hash chain becomes unverifiable.
	eventBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("hasher: failed to marshal event: %w", err)
	}

	// Concatenation order is locked: event_bytes ∥ roughtime_proof ∥ previous_hash.
	// This order is part of the hash chain specification and must not change.
	input := make([]byte, 0, len(eventBytes)+len(roughtimeProof)+len(previousHash))
	input = append(input, eventBytes...)
	input = append(input, roughtimeProof...)
	input = append(input, previousHash...)

	hash := sha256.Sum256(input)
	return hash[:], nil
}
