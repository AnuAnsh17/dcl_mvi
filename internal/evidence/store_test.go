//go:build integration

package evidence

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// newTestStore connects to the local MinIO instance and returns a MinIOStore
// configured for testing. Requires make docker-up with dcl-evidence bucket.
func newTestStore(t *testing.T) *MinIOStore {
	t.Helper()
	client, err := minio.New("localhost:9000", &minio.Options{
		Creds:  credentials.NewStaticV4("dcl_minio", "dcl_minio_dev_password", ""),
		Secure: false,
	})
	if err != nil {
		t.Fatalf("failed to create MinIO client: %v", err)
	}
	// Short retention for tests — not 10 years.
	return NewMinIOStore(client, "dcl-evidence", 24*time.Hour)
}

func TestMinIOStore(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	t.Run("StoreEvidence basic round-trip", func(t *testing.T) {
		record := &dclv1.EvidenceRecord{
			EventId:              fmt.Sprintf("EVT-test-%d", time.Now().UnixNano()),
			ChainId:              "chain-001",
			ChainPosition:        0,
			EventHash:            make([]byte, 32),
			PreviousHash:         make([]byte, 32),
			MerkleRoot:           make([]byte, 32),
			MerkleInclusionProof: [][]byte{make([]byte, 32)},
		}
		// Fill EventHash and MerkleRoot with non-zero bytes.
		for i := range record.EventHash {
			record.EventHash[i] = byte(i)
		}
		for i := range record.MerkleRoot {
			record.MerkleRoot[i] = byte(i + 1)
		}

		if err := store.StoreEvidence(ctx, record); err != nil {
			t.Fatalf("StoreEvidence failed: %v", err)
		}

		if record.StorageLocation == "" {
			t.Fatal("StorageLocation is empty after StoreEvidence")
		}
		prefix := "s3://dcl-evidence/"
		if len(record.StorageLocation) < len(prefix) || record.StorageLocation[:len(prefix)] != prefix {
			t.Fatalf("StorageLocation = %q, want prefix %q", record.StorageLocation, prefix)
		}
		if record.WormLockUntil == nil {
			t.Fatal("WormLockUntil is nil after StoreEvidence")
		}
		if record.WormLockUntil.AsTime().Before(time.Now()) {
			t.Fatal("WormLockUntil is not in the future")
		}

		exists, err := store.VerifyExists(ctx, record.StorageLocation)
		if err != nil {
			t.Fatalf("VerifyExists failed: %v", err)
		}
		if !exists {
			t.Fatal("VerifyExists returned false for stored object")
		}
	})

	t.Run("VerifyNotDeletable", func(t *testing.T) {
		record := &dclv1.EvidenceRecord{
			EventId:              fmt.Sprintf("EVT-test-%d", time.Now().UnixNano()),
			ChainId:              "chain-002",
			ChainPosition:        0,
			EventHash:            make([]byte, 32),
			PreviousHash:         make([]byte, 32),
			MerkleRoot:           make([]byte, 32),
			MerkleInclusionProof: [][]byte{make([]byte, 32)},
		}
		for i := range record.EventHash {
			record.EventHash[i] = byte(i + 10)
		}
		for i := range record.MerkleRoot {
			record.MerkleRoot[i] = byte(i + 20)
		}

		if err := store.StoreEvidence(ctx, record); err != nil {
			t.Fatalf("StoreEvidence failed: %v", err)
		}

		// Sleep allows MinIO Object Lock retention to propagate before attempting deletion.
		time.Sleep(2 * time.Second)

		// This test proves WORM enforcement is active — deletion must be blocked by Object Lock.
		notDeletable, err := store.VerifyNotDeletable(ctx, record.StorageLocation)
		if err != nil {
			t.Fatalf("VerifyNotDeletable failed: %v", err)
		}
		if !notDeletable {
			t.Fatal("VerifyNotDeletable returned false — WORM enforcement is broken")
		}
	})

	t.Run("StoreEvidence invalid record — missing EventId", func(t *testing.T) {
		record := &dclv1.EvidenceRecord{
			EventId:    "",
			MerkleRoot: make([]byte, 32),
		}
		err := store.StoreEvidence(ctx, record)
		if err == nil {
			t.Fatal("expected error for missing EventId, got nil")
		}
	})

	t.Run("StoreEvidence invalid record — missing MerkleRoot", func(t *testing.T) {
		record := &dclv1.EvidenceRecord{
			EventId:    fmt.Sprintf("EVT-test-%d", time.Now().UnixNano()),
			MerkleRoot: nil,
		}
		err := store.StoreEvidence(ctx, record)
		if err == nil {
			t.Fatal("expected error for missing MerkleRoot, got nil")
		}
	})

	t.Run("VerifyExists non-existent object", func(t *testing.T) {
		exists, err := store.VerifyExists(ctx, "s3://dcl-evidence/chain-fake/pos-0/EVT-does-not-exist.json")
		if err != nil {
			t.Fatalf("VerifyExists failed: %v", err)
		}
		if exists {
			t.Fatal("VerifyExists returned true for non-existent object")
		}
	})
}
