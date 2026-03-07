// Package chain builds and extends the cryptographic hash chain for DCL events.
//
// BREAKING CHANGE (Week 3 Day 2):
// Hashing now uses the final Week 3 formula:
//
//	H(e_i) = SHA256(
//	    canonical_event_bytes_i ||
//	    canonical_temporal_proof_bytes_i ||
//	    chain_position_bytes_i ||
//	    H(e_{i-1})
//	)
//
// This intentionally invalidates Week 2 hashes.
package chain

import (
	"context"
	"crypto/sha256"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/merkle"
	"github.com/AnuAnsh17/dcl/internal/storage"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

type TemporalClient interface {
	FetchProof(eventBytes []byte) (*dclv1.TemporalProof, error)
}

type ProofVerifier interface {
	VerifyProof(proof *dclv1.TemporalProof, eventBytes []byte) error
}

// Builder appends events to a named hash chain and batches them into Merkle trees.
type Builder struct {
	hasher           *hasher.Hasher
	evidence         storage.EvidenceStore
	policies         storage.PolicyStore
	temporalClient   TemporalClient
	temporalVerifier ProofVerifier
	chainID          string
}

// NewBuilder creates a new Builder for the given chain.
func NewBuilder(
	h *hasher.Hasher,
	es storage.EvidenceStore,
	policies storage.PolicyStore,
	temporalClient TemporalClient,
	temporalVerifier ProofVerifier,
	chainID string,
) *Builder {
	return &Builder{
		hasher:           h,
		evidence:         es,
		policies:         policies,
		temporalClient:   temporalClient,
		temporalVerifier: temporalVerifier,
		chainID:          chainID,
	}
}

// BREAKING CHANGE (Week 3 Day 2):
// Event hash now includes TemporalProof and chain_position.
// Week 2 hashes are not compatible.
func (b *Builder) AppendEvent(
	ctx context.Context,
	event *dclv1.Event,
) (*dclv1.EvidenceRecord, error) {
	if b.hasher == nil {
		return nil, fmt.Errorf("Builder.AppendEvent: hasher is nil")
	}
	if b.temporalClient == nil {
		return nil, fmt.Errorf("Builder.AppendEvent: temporal client is nil")
	}
	if b.temporalVerifier == nil {
		return nil, fmt.Errorf("Builder.AppendEvent: temporal verifier is nil")
	}
	if event == nil {
		return nil, fmt.Errorf("Builder.AppendEvent: event is nil")
	}

	// Step 1: Read current chain tip.
	tip, position, err := b.evidence.GetChainTip(ctx, b.chainID)
	if err != nil {
		return nil, fmt.Errorf("Builder.AppendEvent: %w", err)
	}

	// Step 2: Canonical event marshal exactly once.
	marshalOpts := proto.MarshalOptions{
		Deterministic: true,
		AllowPartial:  false,
	}
	canonicalEventBytes, err := marshalOpts.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("Builder.AppendEvent: failed to marshal event: %w", err)
	}

	// Step 3: Fetch temporal proof using the exact canonical event bytes.
	proof, err := b.temporalClient.FetchProof(canonicalEventBytes)
	if err != nil {
		return nil, fmt.Errorf("Builder.AppendEvent: %w", err)
	}
	if err := b.temporalVerifier.VerifyProof(proof, canonicalEventBytes); err != nil {
		return nil, fmt.Errorf(
			"Builder.AppendEvent: temporal proof verification failed: %w",
			err,
		)
	}

	// Enforce monotonic temporal ordering to prevent rewind attacks.
	if tip != nil && tip.TemporalProof != nil {
		prevTime := tip.TemporalProof.NotarizationTime.AsTime()
		currTime := proof.NotarizationTime.AsTime()

		if currTime.Before(prevTime) {
			return nil, fmt.Errorf(
				"Builder.AppendEvent: temporal rewind detected (new proof time %v before previous %v)",
				currTime,
				prevTime,
			)
		}
	}

	// Step 4: Determine previous hash and chain position.
	var previousHash []byte
	var chainPosition uint64
	if tip == nil {
		previousHash = make([]byte, sha256.Size)
		chainPosition = 0
	} else {
		if len(tip.EventHash) != sha256.Size {
			return nil, fmt.Errorf("Builder.AppendEvent: invalid tip event hash length %d", len(tip.EventHash))
		}
		if position < 0 {
			return nil, fmt.Errorf("Builder.AppendEvent: invalid negative chain position %d", position)
		}
		previousHash = append([]byte(nil), tip.EventHash...)
		chainPosition = uint64(position) + 1
	}

	// Step 5: Compute canonical hash.
	eventHash, err := b.hasher.HashEvent(
		canonicalEventBytes,
		proof,
		chainPosition,
		previousHash,
	)
	if err != nil {
		return nil, fmt.Errorf("Builder.AppendEvent: %w", err)
	}

	// Step 6: Policy version pinning ensures replay determinism.
	// The exact policy used when this event was ingested is stored
	// permanently on the EvidenceRecord.
	var pinnedPolicyVersion uint64
	if b.policies != nil {
		policySnapshot, err := b.policies.GetLatestPolicy(ctx)
		if err != nil {
			return nil, fmt.Errorf("Builder.AppendEvent: failed to fetch policy for pinning: %w", err)
		}
		if policySnapshot != nil {
			// Policy version pinning ensures deterministic replay.
			// The numeric policy version from the snapshot is written directly
			// onto the EvidenceRecord so future replays use the exact policy
			// that was active when the event was ingested.
			pinnedPolicyVersion = policySnapshot.PolicyVersion
		}
	}

	// Step 7: Build and persist record.
	record := &dclv1.EvidenceRecord{
		EventId:              event.EventId,
		EventHash:            eventHash,
		PreviousHash:         previousHash,
		ChainId:              b.chainID,
		ChainPosition:        chainPosition,
		TemporalProof:        proof,
		PinnedPolicyVersion:  pinnedPolicyVersion,
		MerkleRoot:           nil,
		MerkleInclusionProof: nil,
		StorageLocation:      "",
		WormLockUntil:        nil,
	}

	if err := b.evidence.InsertEvidence(ctx, record); err != nil {
		return nil, fmt.Errorf("Builder.AppendEvent: %w", err)
	}

	return record, nil
}

// FinalizeBatch builds a Merkle tree from evidence records and annotates each record.
func (b *Builder) FinalizeBatch(
	records []*dclv1.EvidenceRecord,
) (*merkle.Tree, error) {
	if len(records) == 0 {
		return nil, fmt.Errorf("Builder.FinalizeBatch: empty batch")
	}

	leaves := make([][]byte, len(records))
	for i, r := range records {
		if r == nil {
			return nil, fmt.Errorf("Builder.FinalizeBatch: record at index %d is nil", i)
		}
		leaves[i] = r.EventHash
	}

	tree := merkle.NewTree(leaves)
	root := tree.Root()
	for i, r := range records {
		proof, err := tree.Proof(i)
		if err != nil {
			return nil, fmt.Errorf("Builder.FinalizeBatch: %w", err)
		}
		r.MerkleInclusionProof = proof
		r.MerkleRoot = root

		if err := b.evidence.UpdateEvidenceFinalization(context.Background(), r.EventId, root, proof); err != nil {
			return nil, fmt.Errorf("Builder.FinalizeBatch: failed to persist merkle fields for %s: %w", r.EventId, err)
		}
	}

	return tree, nil
}
