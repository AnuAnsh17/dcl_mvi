package chain

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/merkle"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// ---------------------------------------------------------------------------
// Mock Temporal Client
// ---------------------------------------------------------------------------
type deterministicTemporalClient struct {
	proof *dclv1.TemporalProof
}

func (d *deterministicTemporalClient) FetchProof(eventBytes []byte) (*dclv1.TemporalProof, error) {
	return proto.Clone(d.proof).(*dclv1.TemporalProof), nil
}

type mockTemporalClient struct{}

func (m *mockTemporalClient) FetchProof(eventBytes []byte) (*dclv1.TemporalProof, error) {
	return &dclv1.TemporalProof{
		NotarizationTime: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
	}, nil
}

type mockProofVerifier struct{}

func (m *mockProofVerifier) VerifyProof(_ *dclv1.TemporalProof, _ []byte) error {
	return nil
}

// ---------------------------------------------------------------------------
// In-memory mock: implements ONLY storage.EvidenceStore
// ---------------------------------------------------------------------------

type mockEvidenceStore struct {
	records map[string]*dclv1.EvidenceRecord
	chains  map[string][]*dclv1.EvidenceRecord
}

func newMockEvidenceStore() *mockEvidenceStore {
	return &mockEvidenceStore{
		records: make(map[string]*dclv1.EvidenceRecord),
		chains:  make(map[string][]*dclv1.EvidenceRecord),
	}
}

func (m *mockEvidenceStore) GetLatestPolicy(ctx context.Context) (*dclv1.PolicySnapshot, error) {
	return &dclv1.PolicySnapshot{
		PolicyVersion: 1,
	}, nil
}

func (m *mockEvidenceStore) GetPolicy(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	return &dclv1.PolicySnapshot{
		PolicyVersion: 1,
	}, nil
}

func (m *mockEvidenceStore) GetPolicyByVersion(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	return &dclv1.PolicySnapshot{
		PolicyVersion: 1,
	}, nil
}

func (m *mockEvidenceStore) InsertPolicy(ctx context.Context, policy *dclv1.PolicySnapshot) error {
	return nil
}

func (m *mockEvidenceStore) InsertEvidence(_ context.Context, evidence *dclv1.EvidenceRecord) error {
	m.records[evidence.EventId] = evidence
	m.chains[evidence.ChainId] = append(m.chains[evidence.ChainId], evidence)
	return nil
}

func (m *mockEvidenceStore) GetEvidence(_ context.Context, eventID string) (*dclv1.EvidenceRecord, error) {
	r, ok := m.records[eventID]
	if !ok {
		return nil, nil
	}
	return r, nil
}

// GetChainTip returns the latest evidence record in the chain and its position.
// Returns nil, -1, nil if the chain is empty.
func (m *mockEvidenceStore) GetChainTip(_ context.Context, chainID string) (*dclv1.EvidenceRecord, int64, error) {
	chain, ok := m.chains[chainID]
	if !ok || len(chain) == 0 {
		return nil, -1, nil
	}
	tip := chain[len(chain)-1]
	return tip, int64(tip.ChainPosition), nil
}

func (m *mockEvidenceStore) GetChainSegment(_ context.Context, chainID string, from int64, to int64) ([]*dclv1.EvidenceRecord, error) {
	return nil, nil
}

func (m *mockEvidenceStore) UpdateEvidenceFinalization(ctx context.Context, eventID string, root []byte, proof [][]byte) error {
	return nil
}

// ---------------------------------------------------------------------------
// Helper: build a minimal test event.
// ---------------------------------------------------------------------------

func makeTestEvent(id string) *dclv1.Event {
	return &dclv1.Event{
		EventId:       id,
		EventType:     "DATA_ACCESS",
		Action:        "READ",
		ActorId:       "employee:EMP-1",
		ActorRole:     "analyst",
		SubjectId:     "user:USR-1",
		ResourceId:    "resource:RES-1",
		DataCategory:  "FINANCIAL",
		EventTime:     timestamppb.Now(),
		AccessPurpose: "DATA_PROCESSING",
		ConsentId:     "CNS-1",
		SourceSystem:  "test",
		DenialReason:  "",
	}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestChainBuilder(t *testing.T) {
	ctx := context.Background()
	fixedTime := timestamppb.New(
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	)
	proof := &dclv1.TemporalProof{
		NotarizationTime: fixedTime,
	}
	temporalClient := &deterministicTemporalClient{
		proof: proof,
	}

	t.Run("genesis event", func(t *testing.T) {
		mock := newMockEvidenceStore()
		builder := NewBuilder(hasher.NewHasher(), mock, nil, temporalClient, &mockProofVerifier{}, "test-chain")

		event := makeTestEvent("EVT-GENESIS")
		rec, err := builder.AppendEvent(ctx, event)
		if err != nil {
			t.Fatalf("AppendEvent failed: %v", err)
		}

		if rec.ChainPosition != uint64(0) {
			t.Fatalf("ChainPosition = %d, want 0", rec.ChainPosition)
		}

		zeroHash := make([]byte, 32)
		if !bytes.Equal(rec.PreviousHash, zeroHash) {
			t.Fatalf("PreviousHash is not 32 zero bytes for genesis event")
		}

		if len(rec.EventHash) != 32 {
			t.Fatalf("EventHash length = %d, want 32", len(rec.EventHash))
		}

		if rec.ChainId != "test-chain" {
			t.Fatalf("ChainId = %q, want %q", rec.ChainId, "test-chain")
		}
	})

	t.Run("chain continuation", func(t *testing.T) {
		mock := newMockEvidenceStore()
		builder := NewBuilder(hasher.NewHasher(), mock, nil, temporalClient, &mockProofVerifier{}, "test-chain")

		e1 := makeTestEvent("EVT-001")
		rec1, err := builder.AppendEvent(ctx, e1)
		if err != nil {
			t.Fatalf("AppendEvent #1 failed: %v", err)
		}

		e2 := makeTestEvent("EVT-002")
		rec2, err := builder.AppendEvent(ctx, e2)
		if err != nil {
			t.Fatalf("AppendEvent #2 failed: %v", err)
		}

		if rec2.ChainPosition != uint64(1) {
			t.Fatalf("ChainPosition = %d, want 1", rec2.ChainPosition)
		}

		if !bytes.Equal(rec2.PreviousHash, rec1.EventHash) {
			t.Fatal("PreviousHash of event #2 does not equal EventHash of event #1")
		}

		if bytes.Equal(rec1.EventHash, rec2.EventHash) {
			t.Fatal("EventHash of event #1 and #2 are identical — hashes should differ")
		}
	})

	t.Run("determinism", func(t *testing.T) {
		// Two independent builders, same event, must produce identical hashes.
		event := makeTestEvent("EVT-DET")

		mock1 := newMockEvidenceStore()
		builder1 := NewBuilder(hasher.NewHasher(), mock1, nil, temporalClient, &mockProofVerifier{}, "det-chain")
		rec1, err := builder1.AppendEvent(ctx, event)
		if err != nil {
			t.Fatalf("builder1 failed: %v", err)
		}

		mock2 := newMockEvidenceStore()
		builder2 := NewBuilder(hasher.NewHasher(), mock2, nil, temporalClient, &mockProofVerifier{}, "det-chain")
		rec2, err := builder2.AppendEvent(ctx, event)
		if err != nil {
			t.Fatalf("builder2 failed: %v", err)
		}

		if !bytes.Equal(rec1.EventHash, rec2.EventHash) {
			t.Fatal("determinism violated: identical inputs produced different hashes")
		}
	})

	t.Run("finalize batch basic", func(t *testing.T) {
		mock := newMockEvidenceStore()
		builder := NewBuilder(hasher.NewHasher(), mock, nil, temporalClient, &mockProofVerifier{}, "batch-chain")

		var records []*dclv1.EvidenceRecord
		for i := 0; i < 4; i++ {
			e := makeTestEvent(fmt.Sprintf("EVT-BATCH-%d", i))
			rec, err := builder.AppendEvent(ctx, e)
			if err != nil {
				t.Fatalf("AppendEvent #%d failed: %v", i, err)
			}
			records = append(records, rec)
		}

		tree, err := builder.FinalizeBatch(records)
		if err != nil {
			t.Fatalf("FinalizeBatch failed: %v", err)
		}

		root := tree.Root()
		for i, rec := range records {
			if !bytes.Equal(rec.MerkleRoot, root) {
				t.Fatalf("record %d MerkleRoot does not match tree root", i)
			}
			if len(rec.MerkleInclusionProof) == 0 {
				t.Fatalf("record %d has empty MerkleInclusionProof", i)
			}
		}
	})

	t.Run("merkle proof verification", func(t *testing.T) {
		mock := newMockEvidenceStore()
		builder := NewBuilder(hasher.NewHasher(), mock, nil, temporalClient, &mockProofVerifier{}, "proof-chain")

		var records []*dclv1.EvidenceRecord
		for i := 0; i < 4; i++ {
			e := makeTestEvent(fmt.Sprintf("EVT-PROOF-%d", i))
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

		for i, rec := range records {
			if !merkle.VerifyProof(rec.EventHash, rec.MerkleInclusionProof, rec.MerkleRoot, i) {
				t.Fatalf("Merkle proof verification failed for record %d", i)
			}
		}
	})

	t.Run("chain linkage verification", func(t *testing.T) {
		// This test proves the canonical chain hash formula
		// is implemented end-to-end without secondary hashing.
		mock := newMockEvidenceStore()
		builder := NewBuilder(hasher.NewHasher(), mock, nil, temporalClient, &mockProofVerifier{}, "link-chain")
		h := hasher.NewHasher()

		event := makeTestEvent("EVT-LINK")
		rec, err := builder.AppendEvent(ctx, event)
		if err != nil {
			t.Fatalf("AppendEvent failed: %v", err)
		}

		// Manually compute expected hash:
		// SHA256( serialize(event) ∥ temporalProof ∥ chainPosition ∥ previousHash )
		// For genesis: previousHash = 32 zero bytes.
		previousHash := make([]byte, 32)
		eventBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(event)
		expectedHash, err := h.HashEvent(eventBytes, rec.TemporalProof, rec.ChainPosition, previousHash)
		if err != nil {
			t.Fatalf("manual HashEvent failed: %v", err)
		}

		if !bytes.Equal(rec.EventHash, expectedHash) {
			t.Fatal("chain builder EventHash does not match manually computed hash — secondary hashing detected")
		}
	})
}
