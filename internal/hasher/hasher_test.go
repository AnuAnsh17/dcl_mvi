package hasher

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

func makeEvent(actorID string) *dclv1.Event {
	return &dclv1.Event{
		EventId:       "EVT-a1b2c3d4-e5f6-7890-abcd-ef1234567890",
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       actorID,
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-98231",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.New(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-44201",
		SourceSystem:  "payment-service",
		DenialReason:  "",
	}
}

func makeTemporalProof(suffix string) *dclv1.TemporalProof {
	return &dclv1.TemporalProof{
		AuthorityId:      "roughtime-proof-" + suffix,
		Nonce:            []byte("nonce"),
		ProofBytes:       []byte("sig"),
		NotarizationTime: timestamppb.New(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)),
	}
}

func TestHashEvent(t *testing.T) {
	h := NewHasher()

	t.Run("deterministic: same inputs produce identical hashes", func(t *testing.T) {
		event := makeEvent("employee:EMP-1042")
		eventBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(event)
		if err != nil {
			t.Fatalf("marshal failed: %v", err)
		}
		temporalProof := makeTemporalProof("data-001")
		chainPos := uint64(1)
		previousHash := sha256.Sum256([]byte("previous-event-hash"))

		hash1, err := h.HashEvent(eventBytes, temporalProof, chainPos, previousHash[:])
		if err != nil {
			t.Fatalf("first hash failed: %v", err)
		}

		hash2, err := h.HashEvent(eventBytes, temporalProof, chainPos, previousHash[:])
		if err != nil {
			t.Fatalf("second hash failed: %v", err)
		}

		if !bytes.Equal(hash1, hash2) {
			t.Fatal("same inputs produced different hashes — determinism violation")
		}

		// Manually compute expected hash using the exact concatenation formula.
		temporalBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(temporalProof)
		chainPosBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(chainPosBytes, chainPos)

		input := make([]byte, 0, len(eventBytes)+len(temporalBytes)+len(chainPosBytes)+len(previousHash))
		input = append(input, eventBytes...)
		input = append(input, temporalBytes...)
		input = append(input, chainPosBytes...)
		input = append(input, previousHash[:]...)
		expected := sha256.Sum256(input)

		if !bytes.Equal(hash1, expected[:]) {
			t.Fatalf("hash does not match manual computation\ngot:  %x\nwant: %x", hash1, expected[:])
		}
	})

	t.Run("genesis event with externally computed genesis hash", func(t *testing.T) {
		eventBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(makeEvent("employee:EMP-1042"))
		temporalProof := makeTemporalProof("genesis")

		// Compute genesis hash externally as specified:
		// SHA256("DCL:v1:genesis:" + chain_id + ":" + RFC3339Nano(roughtime_timestamp))
		genesisTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		genesisInput := "DCL:v1:genesis:chain-001:" + genesisTime.UTC().Format(time.RFC3339Nano)
		genesisHash := sha256.Sum256([]byte(genesisInput))

		result, err := h.HashEvent(eventBytes, temporalProof, 0, genesisHash[:])
		if err != nil {
			t.Fatalf("genesis hash failed: %v", err)
		}

		if result == nil {
			t.Fatal("genesis hash returned nil")
		}
		if len(result) != 32 {
			t.Fatalf("genesis hash length = %d, want 32", len(result))
		}
	})

	t.Run("different event field produces different hash", func(t *testing.T) {
		event1Bytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(makeEvent("employee:EMP-1042"))
		event2Bytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(makeEvent("employee:EMP-9999"))
		temporalProof := makeTemporalProof("data-001")
		chainPos := uint64(1)
		previousHash := sha256.Sum256([]byte("previous-event-hash"))

		hash1, err := h.HashEvent(event1Bytes, temporalProof, chainPos, previousHash[:])
		if err != nil {
			t.Fatalf("hash1 failed: %v", err)
		}

		hash2, err := h.HashEvent(event2Bytes, temporalProof, chainPos, previousHash[:])
		if err != nil {
			t.Fatalf("hash2 failed: %v", err)
		}

		if bytes.Equal(hash1, hash2) {
			t.Fatal("different actor_id produced identical hashes — collision")
		}
	})

	t.Run("different roughtime proof produces different hash", func(t *testing.T) {
		eventBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(makeEvent("employee:EMP-1042"))
		temporalProof1 := makeTemporalProof("AAA")
		temporalProof2 := makeTemporalProof("BBB")
		chainPos := uint64(1)
		previousHash := sha256.Sum256([]byte("previous-event-hash"))

		hash1, err := h.HashEvent(eventBytes, temporalProof1, chainPos, previousHash[:])
		if err != nil {
			t.Fatalf("hash1 failed: %v", err)
		}

		hash2, err := h.HashEvent(eventBytes, temporalProof2, chainPos, previousHash[:])
		if err != nil {
			t.Fatalf("hash2 failed: %v", err)
		}

		if bytes.Equal(hash1, hash2) {
			t.Fatal("different roughtime proofs produced identical hashes")
		}
	})

	t.Run("different previous hash produces different hash", func(t *testing.T) {
		eventBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(makeEvent("employee:EMP-1042"))
		temporalProof := makeTemporalProof("data-001")
		chainPos := uint64(1)

		prevA := sha256.Sum256([]byte("previous-hash-A"))
		prevB := sha256.Sum256([]byte("previous-hash-B"))

		hash1, err := h.HashEvent(eventBytes, temporalProof, chainPos, prevA[:])
		if err != nil {
			t.Fatalf("hash1 failed: %v", err)
		}

		hash2, err := h.HashEvent(eventBytes, temporalProof, chainPos, prevB[:])
		if err != nil {
			t.Fatalf("hash2 failed: %v", err)
		}

		if bytes.Equal(hash1, hash2) {
			t.Fatal("different previous hashes produced identical hashes — chain linkage broken")
		}
	})
}
