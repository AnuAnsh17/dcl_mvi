// Package chain builds and extends the cryptographic hash chain for DCL events.
//
// HASH CHAIN FORMULA (Critical Constraint 9):
//
//	H(eᵢ) = SHA256( serialize(eᵢ) ∥ roughtime_proofᵢ ∥ H(eᵢ₋₁) )
//
// The ChainBuilder orchestrates the hasher and evidence store to maintain
// a sequential, append-only chain of event hashes. Each event's hash is
// computed by the hasher (a single SHA-256 over the canonical concatenation).
// The chain builder NEVER performs any additional hashing — EventHash is the
// direct output of hasher.HashEvent.
//
// GENESIS EVENT:
// The first event in a chain (position 0) uses 32 zero bytes as previousHash.
// This is a sentinel value that anchors the chain. All subsequent events use
// the EventHash of their predecessor.
//
// ROUGHTIME PLACEHOLDER (Week 2):
// In Week 2, Roughtime integration is not yet available. The roughtime proof
// is passed as []byte{} (empty slice). This preserves the canonical hash
// formula interface. In Week 3, real Roughtime proofs will replace the
// placeholder without changing the chain builder's structure.
//
// MERKLE AND STORAGE FIELDS:
// After AppendEvent, MerkleRoot, MerkleInclusionProof, StorageLocation, and
// WormLockUntil are unset (nil / zero). These fields are populated later by
// FinalizeBatch (Merkle) and the WORM storage pipeline (storage location and
// lock).
package chain

import (
	"context"
	"fmt"

	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/merkle"
	"github.com/AnuAnsh17/dcl/internal/storage"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// ChainBuilder appends events to a named hash chain and batches them
// into Merkle trees for evidence finalization.
type ChainBuilder struct {
	hasher   *hasher.Hasher
	evidence storage.EvidenceStore
	chainID  string
}

// NewChainBuilder creates a new ChainBuilder for the given chain.
func NewChainBuilder(
	h *hasher.Hasher,
	es storage.EvidenceStore,
	chainID string,
) *ChainBuilder {
	return &ChainBuilder{
		hasher:   h,
		evidence: es,
		chainID:  chainID,
	}
}

// AppendEvent computes the hash chain entry for an event, persists it as an
// EvidenceRecord, and returns the record.
//
// The event hash is the single SHA-256 output from hasher.HashEvent.
// No second hash is ever computed in the chain builder — the hasher is the
// sole source of truth for the canonical hash formula.
func (b *ChainBuilder) AppendEvent(
	ctx context.Context,
	event *dclv1.Event,
) (*dclv1.EvidenceRecord, error) {
	// WARNING: AppendEvent is NOT safe for concurrent use on the same chainID.
	// GetChainTip and InsertEvidence are two separate operations with no
	// transaction or advisory lock between them.
	//
	// Under concurrent writes to the same chain:
	// - Two goroutines may read the same chain tip
	// - Both attempt to insert at the same chain_position
	// - The DB unique constraint on (chain_id, chain_position) will reject one
	// - Integrity is PRESERVED — data cannot fork silently
	// - Deterministic append ORDER is NOT guaranteed under concurrency
	//
	// For MVI scope (single-threaded event simulation), this is acceptable.
	// Production requirement: wrap AppendEvent in a per-chain advisory lock
	// or make GetChainTip + InsertEvidence a single atomic DB transaction.
	// This is a post-MVI hardening task, not a design flaw.

	// Step 1: Get chain tip.
	tip, position, err := b.evidence.GetChainTip(ctx, b.chainID)
	if err != nil {
		return nil, fmt.Errorf("ChainBuilder.AppendEvent: %w", err)
	}

	// Step 2: Determine previousHash.
	// Genesis event uses 32 zero bytes as the chain anchor.
	// All subsequent events link to the predecessor's EventHash.
	var previousHash []byte
	if tip == nil {
		previousHash = make([]byte, 32)
	} else {
		previousHash = tip.EventHash
	}

	// Step 3: Determine next position.
	var nextPosition uint64
	if tip == nil {
		nextPosition = 0
	} else {
		nextPosition = uint64(position) + 1
	}

	// Step 4: Compute event hash using canonical formula.
	// roughtime_proof is []byte{} in Week 2.
	// This placeholder preserves the canonical hash formula and
	// is replaced with a real Roughtime proof in Week 3.
	eventHash, err := b.hasher.HashEvent(event, []byte{}, previousHash)
	if err != nil {
		return nil, fmt.Errorf("ChainBuilder.AppendEvent: %w", err)
	}

	// Step 5: Build EvidenceRecord.
	// MerkleRoot, MerkleInclusionProof, StorageLocation, and WormLockUntil
	// are unset at this stage. They are populated later by FinalizeBatch
	// (Merkle fields) and the WORM storage pipeline (storage fields).
	record := &dclv1.EvidenceRecord{
		EventId:              event.EventId,
		EventHash:            eventHash,
		PreviousHash:         previousHash,
		ChainId:              b.chainID,
		ChainPosition:        nextPosition,
		MerkleRoot:           nil,
		MerkleInclusionProof: nil,
		StorageLocation:      "",
		WormLockUntil:        nil,
	}

	// Step 6: Persist evidence.
	if err := b.evidence.InsertEvidence(ctx, record); err != nil {
		return nil, fmt.Errorf("ChainBuilder.AppendEvent: %w", err)
	}

	// Step 7: Return the record.
	return record, nil
}

// FinalizeBatch builds a Merkle tree from the given evidence records, sets
// each record's MerkleRoot and MerkleInclusionProof, and returns the tree.
//
// FinalizeBatch does NOT persist records.
// The caller is responsible for updating storage.
func (b *ChainBuilder) FinalizeBatch(
	records []*dclv1.EvidenceRecord,
) (*merkle.Tree, error) {
	if len(records) == 0 {
		return nil, fmt.Errorf("ChainBuilder.FinalizeBatch: empty batch")
	}

	// Step 1: Collect EventHash from all records.
	leaves := make([][]byte, len(records))
	for i, r := range records {
		if r == nil {
			return nil, fmt.Errorf("ChainBuilder.FinalizeBatch: record at index %d is nil", i)
		}
		leaves[i] = r.EventHash
	}

	// Step 2: Build Merkle tree.
	tree := merkle.NewTree(leaves)

	// Step 3: Populate each record with root and inclusion proof.
	root := tree.Root()
	for i, r := range records {
		proof, err := tree.Proof(i)
		if err != nil {
			return nil, fmt.Errorf("ChainBuilder.FinalizeBatch: %w", err)
		}
		r.MerkleInclusionProof = proof
		r.MerkleRoot = root
	}

	return tree, nil
}
