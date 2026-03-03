package temporal

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

func canonicalEventBytes(t *testing.T, event *dclv1.Event) []byte {
	t.Helper()
	m := proto.MarshalOptions{
		Deterministic: true,
		AllowPartial:  false,
	}
	b, err := m.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	return b
}

func makeEvent(id string, actor string, eventTime time.Time) *dclv1.Event {
	return &dclv1.Event{
		EventId:       id,
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       actor,
		ActorRole:     "data_analyst",
		SubjectId:     "user:USR-90001",
		ResourceId:    "personal_data:financial_records",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.New(eventTime.UTC()),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-44201",
		SourceSystem:  "payment-service",
		DenialReason:  "",
	}
}

func TestTemporalProof(t *testing.T) {
	client := NewRoughtimeClient()
	verifier := &ProofVerifier{}

	eventTime := time.Unix(1600000000, 0).UTC()
	eventA := makeEvent("EVT-TEMP-001", "employee:EMP-1001", eventTime)
	eventB := makeEvent("EVT-TEMP-002", "employee:EMP-1002", eventTime)
	eventBytesA := canonicalEventBytes(t, eventA)
	eventBytesB := canonicalEventBytes(t, eventB)

	t.Run("FetchProof returns valid proof", func(t *testing.T) {
		proof, err := client.FetchProof(eventBytesA)
		if err != nil {
			t.Fatalf("FetchProof failed: %v", err)
		}
		if proof == nil {
			t.Fatal("proof is nil")
		}
		if len(proof.AuthorityPublicKey) != 32 {
			t.Fatalf("authority public key length = %d, want 32", len(proof.AuthorityPublicKey))
		}
		if len(proof.Nonce) != 32 {
			t.Fatalf("nonce length = %d, want 32", len(proof.Nonce))
		}
		if len(proof.ProofBytes) != 104 {
			t.Fatalf("proof bytes length = %d, want 104", len(proof.ProofBytes))
		}
		if proof.NotarizationTime == nil {
			t.Fatal("notarization_time is nil")
		}
		if err := verifier.VerifyProof(proof, eventBytesA); err != nil {
			t.Fatalf("VerifyProof failed: %v", err)
		}
	})

	t.Run("Nonce binding differs for different events", func(t *testing.T) {
		proofA, err := client.FetchProof(eventBytesA)
		if err != nil {
			t.Fatalf("FetchProof A failed: %v", err)
		}
		proofB, err := client.FetchProof(eventBytesB)
		if err != nil {
			t.Fatalf("FetchProof B failed: %v", err)
		}
		if bytes.Equal(proofA.Nonce, proofB.Nonce) {
			t.Fatal("nonce should differ for different event bytes")
		}
	})

	t.Run("VerifyProof passes for valid proof", func(t *testing.T) {
		proof, err := client.FetchProof(eventBytesA)
		if err != nil {
			t.Fatalf("FetchProof failed: %v", err)
		}
		if err := verifier.VerifyProof(proof, eventBytesA); err != nil {
			t.Fatalf("VerifyProof failed: %v", err)
		}
	})

	t.Run("VerifyProof fails for wrong event bytes", func(t *testing.T) {
		proof, err := client.FetchProof(eventBytesA)
		if err != nil {
			t.Fatalf("FetchProof failed: %v", err)
		}
		if err := verifier.VerifyProof(proof, eventBytesB); err == nil {
			t.Fatal("expected verification failure for wrong event bytes")
		}
	})

	t.Run("VerifyProof fails for nil proof", func(t *testing.T) {
		if err := verifier.VerifyProof(nil, eventBytesA); err == nil {
			t.Fatal("expected verification failure for nil proof")
		}
	})

	t.Run("VerifyProof fails for tampered fingerprint", func(t *testing.T) {
		proof, err := client.FetchProof(eventBytesA)
		if err != nil {
			t.Fatalf("FetchProof failed: %v", err)
		}
		tampered := proto.Clone(proof).(*dclv1.TemporalProof)
		tampered.AuthorityKeyFingerprint = "deadbeef"
		if err := verifier.VerifyProof(tampered, eventBytesA); err == nil {
			t.Fatal("expected verification failure for tampered fingerprint")
		}
	})

	t.Run("Dual timestamp invariant enforced", func(t *testing.T) {
		proof, err := client.FetchProof(eventBytesA)
		if err != nil {
			t.Fatalf("FetchProof failed: %v", err)
		}
		if eventA.EventTime.AsTime().UTC().Unix() == proof.NotarizationTime.AsTime().UTC().Unix() {
			t.Fatal("event_time and notarization_time must remain distinct in this test")
		}
		if err := verifier.VerifyProof(proof, eventBytesA); err != nil {
			t.Fatalf("VerifyProof failed: %v", err)
		}

		// Tampering notarization_time to match event_time must break verification,
		// proving proof timestamp is bound to proof_bytes and not conflated with event_time.
		tampered := proto.Clone(proof).(*dclv1.TemporalProof)
		tampered.NotarizationTime = timestamppb.New(eventA.EventTime.AsTime().UTC())
		if err := verifier.VerifyProof(tampered, eventBytesA); err == nil {
			t.Fatal("expected timestamp mismatch failure when notarization_time is tampered")
		}
	})

	t.Run("proof_bytes length == 104", func(t *testing.T) {
		proof, err := client.FetchProof(eventBytesA)
		if err != nil {
			t.Fatalf("FetchProof failed: %v", err)
		}
		if got := len(proof.ProofBytes); got != 104 {
			t.Fatalf("proof_bytes length = %d, want 104", got)
		}
	})
}
