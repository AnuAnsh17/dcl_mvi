package chain

import (
	"bytes"
	"context"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/merkle"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// makeDeterministicEvent creates a fully populated event with all 13 fields
// set to deterministic, hard-coded values. No randomness, no time.Now().
func makeDeterministicEvent(id string, actorId string) *dclv1.Event {
	return &dclv1.Event{
		EventId:       id,
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       actorId,
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-90001",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     &timestamppb.Timestamp{Seconds: 1750000000, Nanos: 0},
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-44201",
		SourceSystem:  "payment-service",
		DenialReason:  "",
	}
}

func TestTamperDetection_Scenario1_EventContentTamper(t *testing.T) {
	ctx := context.Background()
	h := hasher.NewHasher()
	mock := newMockEvidenceStore()
	builder := NewBuilder(h, mock, nil, &mockTemporalClient{}, &mockProofVerifier{}, "tamper-s1")

	event1 := makeDeterministicEvent("EVT-TAMPER-S1-001", "employee:EMP-1001")
	event2 := makeDeterministicEvent("EVT-TAMPER-S1-002", "employee:EMP-1002")

	record1, err := builder.AppendEvent(ctx, event1)
	if err != nil {
		t.Fatalf("AppendEvent #1 failed: %v", err)
	}
	record2, err := builder.AppendEvent(ctx, event2)
	if err != nil {
		t.Fatalf("AppendEvent #2 failed: %v", err)
	}

	records := []*dclv1.EvidenceRecord{record1, record2}
	_, err = builder.FinalizeBatch(records)
	if err != nil {
		t.Fatalf("FinalizeBatch failed: %v", err)
	}

	originalHash := make([]byte, 32)
	copy(originalHash, record1.EventHash)

	// Tamper: modify event1.ActorId
	tamperedEvent := makeDeterministicEvent("EVT-TAMPER-S1-001", "employee:EMP-HACKED")
	tamperedEventBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(tamperedEvent)
	tamperedHash, err := h.HashEvent(tamperedEventBytes, record1.TemporalProof, record1.ChainPosition, record1.PreviousHash)
	if err != nil {
		t.Fatalf("HashEvent for tampered event failed: %v", err)
	}

	t.Run("tampered hash differs from original", func(t *testing.T) {
		// Scenario 1: modifying event content produces a different hash.
		// The stored chain used the original hash — any verifier recomputing
		// the hash from the event will detect the mismatch immediately.
		if bytes.Equal(tamperedHash, record1.EventHash) {
			t.Fatal("tampered hash equals original — tamper not detected")
		}
	})

	t.Run("chain linkage preserved from original", func(t *testing.T) {
		if !bytes.Equal(record2.PreviousHash, originalHash) {
			t.Fatal("record2.PreviousHash does not match original record1.EventHash")
		}
	})

	t.Run("chain linkage broken by tamper", func(t *testing.T) {
		if bytes.Equal(record2.PreviousHash, tamperedHash) {
			t.Fatal("record2.PreviousHash matches tampered hash — linkage not broken")
		}
	})
}

func TestTamperDetection_Scenario2_DirectHashTamper(t *testing.T) {
	ctx := context.Background()
	mock := newMockEvidenceStore()
	builder := NewBuilder(hasher.NewHasher(), mock, nil, &mockTemporalClient{}, &mockProofVerifier{}, "tamper-s2")

	event1 := makeDeterministicEvent("EVT-TAMPER-S2-001", "employee:EMP-2001")
	event2 := makeDeterministicEvent("EVT-TAMPER-S2-002", "employee:EMP-2002")
	event3 := makeDeterministicEvent("EVT-TAMPER-S2-003", "employee:EMP-2003")

	_, err := builder.AppendEvent(ctx, event1)
	if err != nil {
		t.Fatalf("AppendEvent #1 failed: %v", err)
	}
	record2, err := builder.AppendEvent(ctx, event2)
	if err != nil {
		t.Fatalf("AppendEvent #2 failed: %v", err)
	}
	record3, err := builder.AppendEvent(ctx, event3)
	if err != nil {
		t.Fatalf("AppendEvent #3 failed: %v", err)
	}

	// Store original hash before tampering.
	originalRecord2Hash := make([]byte, 32)
	copy(originalRecord2Hash, record2.EventHash)

	// Tamper: replace record2.EventHash with arbitrary bytes.
	record2.EventHash = bytes.Repeat([]byte{0xFF}, 32)

	t.Run("chain linkage broken by direct hash tamper", func(t *testing.T) {
		// Scenario 2: directly replacing a stored hash breaks the chain linkage.
		// The next event's PreviousHash was computed from the original —
		// any verifier traversing the chain will detect the mismatch.
		if bytes.Equal(record3.PreviousHash, record2.EventHash) {
			t.Fatal("record3.PreviousHash matches tampered record2.EventHash — linkage not broken")
		}
	})

	t.Run("original linkage still valid", func(t *testing.T) {
		if !bytes.Equal(record3.PreviousHash, originalRecord2Hash) {
			t.Fatal("record3.PreviousHash does not match original record2 hash")
		}
	})
}

func TestTamperDetection_Scenario3_MerkleLeafTamper(t *testing.T) {
	ctx := context.Background()
	mock := newMockEvidenceStore()
	builder := NewBuilder(hasher.NewHasher(), mock, nil, &mockTemporalClient{}, &mockProofVerifier{}, "tamper-s3")

	event1 := makeDeterministicEvent("EVT-TAMPER-S3-001", "employee:EMP-3001")
	event2 := makeDeterministicEvent("EVT-TAMPER-S3-002", "employee:EMP-3002")
	event3 := makeDeterministicEvent("EVT-TAMPER-S3-003", "employee:EMP-3003")
	event4 := makeDeterministicEvent("EVT-TAMPER-S3-004", "employee:EMP-3004")

	record1, err := builder.AppendEvent(ctx, event1)
	if err != nil {
		t.Fatalf("AppendEvent #1 failed: %v", err)
	}
	record2, err := builder.AppendEvent(ctx, event2)
	if err != nil {
		t.Fatalf("AppendEvent #2 failed: %v", err)
	}
	record3, err := builder.AppendEvent(ctx, event3)
	if err != nil {
		t.Fatalf("AppendEvent #3 failed: %v", err)
	}
	record4, err := builder.AppendEvent(ctx, event4)
	if err != nil {
		t.Fatalf("AppendEvent #4 failed: %v", err)
	}

	records := []*dclv1.EvidenceRecord{record1, record2, record3, record4}
	_, err = builder.FinalizeBatch(records)
	if err != nil {
		t.Fatalf("FinalizeBatch failed: %v", err)
	}

	originalMerkleRoot := make([]byte, len(record1.MerkleRoot))
	copy(originalMerkleRoot, record1.MerkleRoot)

	// Save original leaf before tampering.
	originalLeaf := make([]byte, 32)
	copy(originalLeaf, record2.EventHash)

	// Tamper: replace record2.EventHash (leaf index 1).
	record2.EventHash = bytes.Repeat([]byte{0xAB}, 32)

	t.Run("detect A — root mismatch", func(t *testing.T) {
		// Scenario 3: tampering a Merkle leaf invalidates both the root and
		// the inclusion proof. A verifier can detect tampering using either:
		// (A) recomputing the root from all leaves — it will not match
		// (B) verifying the inclusion proof with the tampered leaf — it will fail
		// The original leaf still verifies, proving the proof itself is intact.
		leaves := [][]byte{
			record1.EventHash,
			record2.EventHash, // tampered
			record3.EventHash,
			record4.EventHash,
		}
		tamperedTree := merkle.NewTree(leaves)

		if bytes.Equal(tamperedTree.Root(), originalMerkleRoot) {
			t.Fatal("tampered tree root equals original — root mismatch not detected")
		}
	})

	t.Run("detect B — proof failure", func(t *testing.T) {
		valid := merkle.VerifyProof(record2.EventHash, record2.MerkleInclusionProof, originalMerkleRoot, 1)
		if valid {
			t.Fatal("tampered leaf passed proof verification — should have failed")
		}
	})

	t.Run("detect C — original still verifies", func(t *testing.T) {
		valid := merkle.VerifyProof(originalLeaf, record2.MerkleInclusionProof, originalMerkleRoot, 1)
		if !valid {
			t.Fatal("original leaf failed proof verification — proof is corrupt")
		}
	})
}

// verifyChain is a test-only chain integrity checker.
// It recomputes every event hash from scratch and compares to stored values.
// This is how an independent auditor would verify the chain.
func verifyChain(records []*dclv1.EvidenceRecord, h *hasher.Hasher, events []*dclv1.Event) []int {
	var broken []int
	for i := range records {
		eventBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(events[i])
		recomputed, _ := h.HashEvent(eventBytes, records[i].TemporalProof, records[i].ChainPosition, records[i].PreviousHash)
		if !bytes.Equal(recomputed, records[i].EventHash) {
			broken = append(broken, i)
		}
	}
	return broken
}

func TestTamperDetection_ChainVerification(t *testing.T) {
	ctx := context.Background()
	h := hasher.NewHasher()
	mock := newMockEvidenceStore()
	builder := NewBuilder(h, mock, nil, &mockTemporalClient{}, &mockProofVerifier{}, "tamper-s4")

	events := []*dclv1.Event{
		makeDeterministicEvent("EVT-TAMPER-S4-001", "employee:EMP-4001"),
		makeDeterministicEvent("EVT-TAMPER-S4-002", "employee:EMP-4002"),
		makeDeterministicEvent("EVT-TAMPER-S4-003", "employee:EMP-4003"),
		makeDeterministicEvent("EVT-TAMPER-S4-004", "employee:EMP-4004"),
		makeDeterministicEvent("EVT-TAMPER-S4-005", "employee:EMP-4005"),
	}

	var records []*dclv1.EvidenceRecord
	for i, e := range events {
		rec, err := builder.AppendEvent(ctx, e)
		if err != nil {
			t.Fatalf("AppendEvent #%d failed: %v", i, err)
		}
		records = append(records, rec)
	}

	_, err := builder.FinalizeBatch(records)
	if err != nil {
		t.Fatalf("FinalizeBatch failed: %v", err)
	}

	t.Run("intact chain verifies clean", func(t *testing.T) {
		broken := verifyChain(records, h, events)
		if len(broken) != 0 {
			t.Fatalf("verifyChain reported broken indices %v on intact chain", broken)
		}
	})

	t.Run("tampered event detected at correct index", func(t *testing.T) {
		// Tamper event at index 2 (event3).
		events[2] = makeDeterministicEvent("EVT-TAMPER-S4-003", "employee:EMP-HACKED")

		broken := verifyChain(records, h, events)
		if len(broken) != 1 || broken[0] != 2 {
			t.Fatalf("verifyChain reported %v, want [2]", broken)
		}
	})
}
