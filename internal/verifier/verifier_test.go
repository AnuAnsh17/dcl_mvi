package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/AnuAnsh17/dcl/internal/merkle"
	"github.com/AnuAnsh17/dcl/internal/policy"
	"github.com/AnuAnsh17/dcl/internal/temporal"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// fixedTime is used for ALL tests. No time.Now() calls anywhere.
var fixedTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// buildTestEvent creates a valid test event with deterministic fields.
func buildTestEvent() *dclv1.Event {
	return &dclv1.Event{
		EventId:       "evt-test-001",
		EventType:     "DATA_ACCESS",
		SubjectId:     "sub-001",
		ActorId:       "actor-001",
		ActorRole:     "data_analyst",
		Action:        "READ",
		AccessPurpose: "service_delivery",
		DataCategory:  "health_records",
		ResourceId:    "personal_data:health",
		EventTime:     timestamppb.New(fixedTime),
		ConsentId:     "consent-001",
		SourceSystem:  "test-system",
	}
}

// buildTestConsent creates a valid consent record covering fixedTime.
func buildTestConsent() *dclv1.ConsentRecord {
	return &dclv1.ConsentRecord{
		ConsentId:           "consent-001",
		SubjectId:           "sub-001",
		ConsentVersion:      "v1.0",
		GrantedAt:           timestamppb.New(fixedTime.Add(-24 * time.Hour)),
		ExpiresAt:           timestamppb.New(fixedTime.Add(365 * 24 * time.Hour)),
		PermittedPurposes:   []string{"service_delivery"},
		PermittedCategories: []string{"health_records"},
	}
}

// buildTestPolicy creates a valid policy snapshot.
func buildTestPolicy() *dclv1.PolicySnapshot {
	return &dclv1.PolicySnapshot{
		PolicyVersion: 1,
		PolicyHash:    []byte("deterministic-policy-hash"),
		CapturedAt:    timestamppb.New(fixedTime.Add(-24 * time.Hour)),
		RoleAuthorizations: []*dclv1.RoleAuthorization{
			{
				Role:                "data_analyst",
				PermittedCategories: []string{"health_records"},
				PermittedActions:    []string{"READ"},
			},
		},
		RetentionRules: []*dclv1.RetentionRule{
			{
				DataCategory:  "health_records",
				RetentionDays: 3650,
			},
		},
	}
}

// buildTestTemporalProof creates a mathematically valid temporal proof.
func buildTestTemporalProof(event *dclv1.Event) *dclv1.TemporalProof {
	opts := proto.MarshalOptions{Deterministic: true, AllowPartial: false}
	eventBytes, _ := opts.Marshal(event)

	client := temporal.NewRoughtimeClient()
	proof, _ := client.FetchProof(eventBytes)
	return proof
}

// computeTestEventHash computes a valid event hash using the exact ingestion formula.
func computeTestEventHash(event *dclv1.Event, proof *dclv1.TemporalProof, position uint64, prevHash []byte) []byte {
	canonicalEventBytes, _ := proto.MarshalOptions{
		Deterministic: true,
		AllowPartial:  false,
	}.Marshal(event)

	temporalProofBytes, _ := proto.MarshalOptions{
		Deterministic: true,
		AllowPartial:  false,
	}.Marshal(proof)

	chainPositionBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(chainPositionBytes, position)

	input := make([]byte, 0, len(canonicalEventBytes)+len(temporalProofBytes)+len(chainPositionBytes)+len(prevHash))
	input = append(input, canonicalEventBytes...)
	input = append(input, temporalProofBytes...)
	input = append(input, chainPositionBytes...)
	input = append(input, prevHash...)

	hash := sha256.Sum256(input)
	return hash[:]
}

// buildValidBundle creates a fully valid EvidenceBundle that should pass all verification.
func buildValidBundle() *dclv1.EvidenceBundle {
	event := buildTestEvent()
	consent := buildTestConsent()
	policySnap := buildTestPolicy()
	proof := buildTestTemporalProof(event)

	prevHash := make([]byte, sha256.Size) // position 0 → zero hash
	eventHash := computeTestEventHash(event, proof, 0, prevHash)

	// Build Merkle tree with single leaf.
	tree := merkle.NewTree([][]byte{eventHash})
	merkleRoot := tree.Root()
	merkleProof, _ := tree.Proof(0)

	// Run policy engine to get deterministic verdict.
	engine := policy.NewEngine()
	verdict := engine.Evaluate(event, consent, policySnap, fixedTime)

	return &dclv1.EvidenceBundle{
		Event:          event,
		ConsentRecord:  consent,
		PolicySnapshot: policySnap,
		EvidenceRecord: &dclv1.EvidenceRecord{
			EventId:              event.EventId,
			EventHash:            eventHash,
			PreviousHash:         prevHash,
			ChainId:              "test-chain",
			ChainPosition:        0,
			TemporalProof:        proof,
			MerkleRoot:           merkleRoot,
			MerkleInclusionProof: merkleProof,
		},
		ReplayVerdict: verdict,
	}
}

// --- TESTS ---

func TestVerifyBundle_Valid(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	if err := v.VerifyBundle(bundle); err != nil {
		t.Fatalf("VerifyBundle failed on valid bundle: %v", err)
	}
}

func TestVerifyBundle_NilBundle(t *testing.T) {
	v := NewVerifier()

	err := v.VerifyBundle(nil)
	if err == nil {
		t.Fatal("expected error for nil bundle, got nil")
	}
	if !errors.Is(err, ErrBundleInvalid) {
		t.Fatalf("expected ErrBundleInvalid, got: %v", err)
	}
}

func TestVerifyBundle_FakeTemporalProof(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// Replace bundle.EvidenceRecord.TemporalProof with a fake proof:
	bundle.EvidenceRecord.TemporalProof = &dclv1.TemporalProof{
		AuthorityId:             "fake-authority",
		AuthorityPublicKey:      []byte("fake-key-32-bytes-padded-padding"),
		AuthorityKeyFingerprint: "fake-fingerprint",
		ProtocolVersion:         "roughtime-v1",
		ProofBytes:              make([]byte, 104),
		Nonce:                   make([]byte, 32),
		NotarizationTime:        timestamppb.Now(),
	}

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for fake temporal proof, got nil")
	}
	if !errors.Is(err, ErrBundleInvalid) {
		t.Fatalf("expected ErrBundleInvalid, got: %v", err)
	}
}

func TestVerifyBundle_TamperedEvent(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// Tamper with the event's subject ID.
	bundle.Event.SubjectId = "tampered-subject"

	// Regenerate temporal proof so it passes temporal validation,
	// allowing the test to reach the event hash mismatch assertion.
	bundle.EvidenceRecord.TemporalProof = buildTestTemporalProof(bundle.Event)

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for tampered event, got nil")
	}
	if !errors.Is(err, ErrEventHashMismatch) {
		t.Fatalf("expected ErrEventHashMismatch, got: %v", err)
	}
}

func TestVerifyBundle_TamperedHash(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// Replace stored EventHash with garbage.
	bundle.EvidenceRecord.EventHash = bytes.Repeat([]byte{0xDE}, sha256.Size)

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for tampered hash, got nil")
	}
	if !errors.Is(err, ErrEventHashMismatch) {
		t.Fatalf("expected ErrEventHashMismatch, got: %v", err)
	}
}

func TestVerifyBundle_BrokenChain(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// ChainPosition 0 requires all-zero PreviousHash.
	// Replace with non-zero to break the chain constraint.
	bundle.EvidenceRecord.PreviousHash = bytes.Repeat([]byte{0xFF}, sha256.Size)

	// Must also recompute EventHash with the tampered PreviousHash so that
	// Step 1 (event hash check) passes but Step 2 (chain position) fails.
	bundle.EvidenceRecord.EventHash = computeTestEventHash(
		bundle.Event,
		bundle.EvidenceRecord.TemporalProof,
		0,
		bundle.EvidenceRecord.PreviousHash,
	)

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for broken chain, got nil")
	}
	if !errors.Is(err, ErrChainLinkBroken) {
		t.Fatalf("expected ErrChainLinkBroken, got: %v", err)
	}
}

func TestVerifyBundle_InvalidMerkleProof(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// Tamper with MerkleRoot.
	bundle.EvidenceRecord.MerkleRoot = bytes.Repeat([]byte{0xAB}, sha256.Size)

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for invalid merkle proof, got nil")
	}
	if !errors.Is(err, ErrMerkleProofInvalid) {
		t.Fatalf("expected ErrMerkleProofInvalid, got: %v", err)
	}
}

func TestVerifyBundle_MissingMerkleRoot(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	bundle.EvidenceRecord.MerkleRoot = nil
	bundle.EvidenceRecord.MerkleInclusionProof = nil

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for missing merkle root, got nil")
	}
	if !errors.Is(err, ErrMerkleProofInvalid) {
		t.Fatalf("expected ErrMerkleProofInvalid, got: %v", err)
	}
}

func TestVerifyBundle_TamperedVerdict(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// Tamper with the verdict string.
	bundle.ReplayVerdict.Verdict = "ACCESS_UNLAWFUL"

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for tampered verdict, got nil")
	}
	if !errors.Is(err, ErrVerdictMismatch) {
		t.Fatalf("expected ErrVerdictMismatch, got: %v", err)
	}
}

func TestVerifyBundle_TamperedRuleResultsWithRehash(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// Tamper: bundle.ReplayVerdict.RuleResults[0].Passed = false
	bundle.ReplayVerdict.RuleResults[0].Passed = false

	// Recompute VerdictHash from the tampered RuleResults
	tamperedHash, _ := RecomputeVerdictHash(bundle.ReplayVerdict)
	bundle.ReplayVerdict.VerdictHash = tamperedHash

	err := v.VerifyBundle(bundle)
	if err == nil {
		t.Fatal("expected error for tampered rule results, got nil")
	}
	if !errors.Is(err, ErrVerdictMismatch) {
		t.Fatalf("expected ErrVerdictMismatch, got: %v", err)
	}
}

func TestVerifyChain_MultipleRecords(t *testing.T) {
	event1 := buildTestEvent()
	event2 := buildTestEvent()
	event2.EventId = "evt-test-002"

	proof1 := buildTestTemporalProof(event1)
	proof2 := buildTestTemporalProof(event2)

	prevHash := make([]byte, sha256.Size)
	hash1 := computeTestEventHash(event1, proof1, 0, prevHash)
	hash2 := computeTestEventHash(event2, proof2, 1, hash1)

	records := []*dclv1.EvidenceRecord{
		{
			EventId:       "evt-test-001",
			EventHash:     hash1,
			PreviousHash:  prevHash,
			ChainPosition: 0,
			TemporalProof: proof1,
		},
		{
			EventId:       "evt-test-002",
			EventHash:     hash2,
			PreviousHash:  hash1,
			ChainPosition: 1,
			TemporalProof: proof2,
		},
	}

	if err := VerifyChain(records); err != nil {
		t.Fatalf("VerifyChain failed on valid chain: %v", err)
	}

	// Break linkage.
	records[1].PreviousHash = bytes.Repeat([]byte{0x00}, sha256.Size)
	err := VerifyChain(records)
	if err == nil {
		t.Fatal("expected error for broken chain linkage, got nil")
	}
	if !errors.Is(err, ErrChainLinkBroken) {
		t.Fatalf("expected ErrChainLinkBroken, got: %v", err)
	}
}

func TestRecomputeVerdictHash(t *testing.T) {
	engine := policy.NewEngine()
	event := buildTestEvent()
	consent := buildTestConsent()
	policySnap := buildTestPolicy()

	verdict := engine.Evaluate(event, consent, policySnap, fixedTime)

	recomputedHash, err := RecomputeVerdictHash(verdict)
	if err != nil {
		t.Fatalf("RecomputeVerdictHash failed: %v", err)
	}

	if !bytes.Equal(recomputedHash, verdict.VerdictHash) {
		t.Fatalf("VerdictHash mismatch: expected %x, got %x", verdict.VerdictHash, recomputedHash)
	}
}

func TestVerifyBundle_Determinism(t *testing.T) {
	v := NewVerifier()
	bundle := buildValidBundle()

	// Run verification 100 times — must always produce the same result.
	for i := 0; i < 100; i++ {
		if err := v.VerifyBundle(bundle); err != nil {
			t.Fatalf("VerifyBundle failed on iteration %d: %v", i, err)
		}
	}
}

func TestRecomputeEventHash_NilInputs(t *testing.T) {
	t.Run("nil_event", func(t *testing.T) {
		_, err := RecomputeEventHash(nil, buildTestTemporalProof(buildTestEvent()), 0, make([]byte, sha256.Size))
		if err == nil {
			t.Fatal("expected error for nil event")
		}
	})

	t.Run("nil_temporal_proof", func(t *testing.T) {
		_, err := RecomputeEventHash(buildTestEvent(), nil, 0, make([]byte, sha256.Size))
		if err == nil {
			t.Fatal("expected error for nil temporal proof")
		}
	})

	t.Run("bad_previous_hash_length", func(t *testing.T) {
		_, err := RecomputeEventHash(buildTestEvent(), buildTestTemporalProof(buildTestEvent()), 0, []byte{0x01, 0x02})
		if err == nil {
			t.Fatal("expected error for bad previous hash length")
		}
	})
}

func TestVerifyChainPosition_Genesis(t *testing.T) {
	record := &dclv1.EvidenceRecord{
		ChainPosition: 0,
		PreviousHash:  make([]byte, sha256.Size),
	}
	if err := VerifyChainPosition(record); err != nil {
		t.Fatalf("VerifyChainPosition failed on valid genesis: %v", err)
	}
}

func TestVerifyChainPosition_NonGenesis(t *testing.T) {
	record := &dclv1.EvidenceRecord{
		ChainPosition: 5,
		PreviousHash:  bytes.Repeat([]byte{0xAA}, sha256.Size),
	}
	if err := VerifyChainPosition(record); err != nil {
		t.Fatalf("VerifyChainPosition failed on valid non-genesis: %v", err)
	}
}

func TestVerifyMerkleInclusion_SingleLeaf(t *testing.T) {
	leaf := bytes.Repeat([]byte{0x42}, sha256.Size)
	tree := merkle.NewTree([][]byte{leaf})

	// Single-leaf tree: odd-leaf duplication means Proof(0) returns [leaf]
	// (the sibling is a copy of the leaf itself).
	proof, err := tree.Proof(0)
	if err != nil {
		t.Fatalf("tree.Proof(0) failed: %v", err)
	}

	record := &dclv1.EvidenceRecord{
		EventHash:            leaf,
		MerkleRoot:           tree.Root(),
		MerkleInclusionProof: proof,
	}

	if err := VerifyMerkleInclusion(record, 0); err != nil {
		t.Fatalf("VerifyMerkleInclusion failed on single leaf: %v", err)
	}
}

func TestVerifyMerkleInclusion_MultiLeaf(t *testing.T) {
	leaves := make([][]byte, 4)
	for i := range leaves {
		h := sha256.Sum256([]byte{byte(i)})
		leaves[i] = h[:]
	}

	tree := merkle.NewTree(leaves)
	root := tree.Root()

	for i, leaf := range leaves {
		proof, err := tree.Proof(i)
		if err != nil {
			t.Fatalf("tree.Proof(%d) failed: %v", i, err)
		}
		record := &dclv1.EvidenceRecord{
			EventHash:            leaf,
			MerkleRoot:           root,
			MerkleInclusionProof: proof,
		}
		if err := VerifyMerkleInclusion(record, i); err != nil {
			t.Fatalf("VerifyMerkleInclusion failed for leaf %d: %v", i, err)
		}
	}
}
