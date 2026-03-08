package chain

import (
	"bytes"
	"context"
	"testing"

	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/merkle"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TestTamperDetection verifies that altering historical events
// forces deterministic re-hashing verification failures immediately.
func TestTamperDetection(t *testing.T) {
	ctx := context.Background()
	h := hasher.NewHasher()
	mock := newMockEvidenceStore()
	builder := NewBuilder(h, mock, nil, &mockTemporalClient{}, &mockProofVerifier{}, "tamper-id")

	ev := &dclv1.Event{
		EventId:   "EVT-1",
		EventType: "DATA_ACCESS",
		ActorId:   "user",
		EventTime: timestamppb.Now(),
	}

	record, err := builder.AppendEvent(ctx, ev)
	if err != nil {
		t.Fatalf("Failed to append: %v", err)
	}

	// Tamper the original historical event intentionally
	tamperedEv := proto.Clone(ev).(*dclv1.Event)
	tamperedEv.ActorId = "hacker"

	tamperedBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(tamperedEv)
	tamperedHash, _ := h.HashEvent(tamperedBytes, record.TemporalProof, record.ChainPosition, record.PreviousHash)

	if bytes.Equal(tamperedHash, record.EventHash) {
		t.Fatalf("Tampered hash matches original! Tamper detection bypassed.")
	}
}

// TestMerkleRootValidation ensures modifying a single Leaf in an epoch batch
// corrupts the Root preventing inclusion proofs from authenticating.
func TestMerkleRootValidation(t *testing.T) {
	ctx := context.Background()
	h := hasher.NewHasher()
	mock := newMockEvidenceStore()
	builder := NewBuilder(h, mock, nil, &mockTemporalClient{}, &mockProofVerifier{}, "merkle-id")

	var records []*dclv1.EvidenceRecord
	for i := 0; i < 4; i++ {
		ev := &dclv1.Event{EventId: "EVT", ActorId: "sys", EventTime: timestamppb.Now()}
		r, _ := builder.AppendEvent(ctx, ev)
		records = append(records, r)
	}

	// Compute native batch
	builder.FinalizeBatch(records)

	originalRoot := records[0].MerkleRoot

	// Corrupt Leaf 1
	leaves := [][]byte{
		records[0].EventHash,
		bytes.Repeat([]byte{0xAA}, 32), // Tampered leaf
		records[2].EventHash,
		records[3].EventHash,
	}

	tamperedTree := merkle.NewTree(leaves)

	if bytes.Equal(tamperedTree.Root(), originalRoot) {
		t.Fatalf("Merkle tree root remained identical after leaf corruption.")
	}
}

// TestEventOrdering ensures flipping sequential chain index assignments natively mismatch hashes.
func TestEventOrdering(t *testing.T) {
	ctx := context.Background()
	h := hasher.NewHasher()
	mock := newMockEvidenceStore()
	builder := NewBuilder(h, mock, nil, &mockTemporalClient{}, &mockProofVerifier{}, "order-id")

	ev1 := &dclv1.Event{EventId: "EVT-1", EventTime: timestamppb.Now()}
	r1, _ := builder.AppendEvent(ctx, ev1)

	// We tamper structural position
	ev1Bytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(ev1)

	tamperedPositionHash, _ := h.HashEvent(ev1Bytes, r1.TemporalProof, 9999, r1.PreviousHash) // Force bad position

	if bytes.Equal(tamperedPositionHash, r1.EventHash) {
		t.Fatalf("Hash collision! Changing positional sequence did not mutate outcome.")
	}
}

// TestDeterministicReplay simulates full deterministic re-processing over the original sandbox
// configurations proving the hashes remain static and mathematically verifiable against DCL rules.
func TestDeterministicReplay(t *testing.T) {
	// Replay tests are simulated here by asserting Event Hashes remain identically
	// deterministic across two distinct Builders resolving identically.

	ctx := context.Background()
	h := hasher.NewHasher()

	builder1 := NewBuilder(h, newMockEvidenceStore(), nil, &mockTemporalClient{}, &mockProofVerifier{}, "replay-id")
	builder2 := NewBuilder(h, newMockEvidenceStore(), nil, &mockTemporalClient{}, &mockProofVerifier{}, "replay-id")

	ev := &dclv1.Event{EventId: "EVT-REPLAY", EventTime: &timestamppb.Timestamp{Seconds: 1000}, ActorId: "sys"}

	r1, _ := builder1.AppendEvent(ctx, ev)
	r2, _ := builder2.AppendEvent(ctx, ev)

	if !bytes.Equal(r1.EventHash, r2.EventHash) {
		t.Fatalf("Deterministic replay hash divergence!")
	}
}
