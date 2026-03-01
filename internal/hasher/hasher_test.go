package hasher

import (
	"bytes"
	"crypto/sha256"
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

func TestHashEvent(t *testing.T) {
	h := NewHasher()

	t.Run("deterministic: same inputs produce identical hashes", func(t *testing.T) {
		event := makeEvent("employee:EMP-1042")
		roughtimeProof := []byte("roughtime-proof-data-001")
		previousHash := sha256.Sum256([]byte("previous-event-hash"))

		hash1, err := h.HashEvent(event, roughtimeProof, previousHash[:])
		if err != nil {
			t.Fatalf("first hash failed: %v", err)
		}

		hash2, err := h.HashEvent(event, roughtimeProof, previousHash[:])
		if err != nil {
			t.Fatalf("second hash failed: %v", err)
		}

		if !bytes.Equal(hash1, hash2) {
			t.Fatal("same inputs produced different hashes — determinism violation")
		}

		// Manually compute expected hash using the exact concatenation formula.
		eventBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(event)
		if err != nil {
			t.Fatalf("manual marshal failed: %v", err)
		}
		input := make([]byte, 0, len(eventBytes)+len(roughtimeProof)+len(previousHash))
		input = append(input, eventBytes...)
		input = append(input, roughtimeProof...)
		input = append(input, previousHash[:]...)
		expected := sha256.Sum256(input)

		if !bytes.Equal(hash1, expected[:]) {
			t.Fatalf("hash does not match manual computation\ngot:  %x\nwant: %x", hash1, expected[:])
		}
	})

	t.Run("genesis event with externally computed genesis hash", func(t *testing.T) {
		event := makeEvent("employee:EMP-1042")
		roughtimeProof := []byte("roughtime-proof-genesis")

		// Compute genesis hash externally as specified:
		// SHA256("DCL:v1:genesis:" + chain_id + ":" + RFC3339Nano(roughtime_timestamp))
		genesisTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		genesisInput := "DCL:v1:genesis:chain-001:" + genesisTime.UTC().Format(time.RFC3339Nano)
		genesisHash := sha256.Sum256([]byte(genesisInput))

		result, err := h.HashEvent(event, roughtimeProof, genesisHash[:])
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
		event1 := makeEvent("employee:EMP-1042")
		event2 := makeEvent("employee:EMP-9999")
		roughtimeProof := []byte("roughtime-proof-data-001")
		previousHash := sha256.Sum256([]byte("previous-event-hash"))

		hash1, err := h.HashEvent(event1, roughtimeProof, previousHash[:])
		if err != nil {
			t.Fatalf("hash1 failed: %v", err)
		}

		hash2, err := h.HashEvent(event2, roughtimeProof, previousHash[:])
		if err != nil {
			t.Fatalf("hash2 failed: %v", err)
		}

		if bytes.Equal(hash1, hash2) {
			t.Fatal("different actor_id produced identical hashes — collision")
		}
	})

	t.Run("different roughtime proof produces different hash", func(t *testing.T) {
		event := makeEvent("employee:EMP-1042")
		previousHash := sha256.Sum256([]byte("previous-event-hash"))

		hash1, err := h.HashEvent(event, []byte("roughtime-proof-AAA"), previousHash[:])
		if err != nil {
			t.Fatalf("hash1 failed: %v", err)
		}

		hash2, err := h.HashEvent(event, []byte("roughtime-proof-BBB"), previousHash[:])
		if err != nil {
			t.Fatalf("hash2 failed: %v", err)
		}

		if bytes.Equal(hash1, hash2) {
			t.Fatal("different roughtime proofs produced identical hashes")
		}
	})

	t.Run("different previous hash produces different hash", func(t *testing.T) {
		event := makeEvent("employee:EMP-1042")
		roughtimeProof := []byte("roughtime-proof-data-001")

		prevA := sha256.Sum256([]byte("previous-hash-A"))
		prevB := sha256.Sum256([]byte("previous-hash-B"))

		hash1, err := h.HashEvent(event, roughtimeProof, prevA[:])
		if err != nil {
			t.Fatalf("hash1 failed: %v", err)
		}

		hash2, err := h.HashEvent(event, roughtimeProof, prevB[:])
		if err != nil {
			t.Fatalf("hash2 failed: %v", err)
		}

		if bytes.Equal(hash1, hash2) {
			t.Fatal("different previous hashes produced identical hashes — chain linkage broken")
		}
	})
}
