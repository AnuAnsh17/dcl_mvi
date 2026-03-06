//go:build integration

package integration

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/AnuAnsh17/dcl/internal/chain"
	"github.com/AnuAnsh17/dcl/internal/evidence"
	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/storage"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

type dummyTemporal struct{}

func (d *dummyTemporal) FetchProof(eb []byte) (*dclv1.TemporalProof, error) {
	return &dclv1.TemporalProof{
		AuthorityId:      "mock",
		Nonce:            bytes.Repeat([]byte{0xAA}, 32),
		NotarizationTime: timestamppb.New(time.Unix(1700000000, 0).UTC()),
		ProofBytes:       bytes.Repeat([]byte{0xBB}, 96),
	}, nil
}

func (d *dummyTemporal) VerifyProof(p *dclv1.TemporalProof, eb []byte) error {
	return nil
}

func TestIntegration_EndToEnd_ImmutabilityPipeline(t *testing.T) {
	ctx := context.Background()

	// ---------------------------------------------------------------------------
	// 1. Setup — deterministic time, real Postgres, real MinIO
	// ---------------------------------------------------------------------------

	injectedTime := time.Unix(1700000000, 0).UTC()
	testRunID := "e2e-pipe"

	// Connect to live Postgres.
	db, err := sql.Open("postgres", "postgres://dcl:dcl@localhost:5433/dcl?sslmode=disable")
	if err != nil {
		t.Fatalf("failed to connect to Postgres: %v", err)
	}
	if err := db.Ping(); err != nil {
		t.Fatalf("failed to ping Postgres: %v", err)
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM evidence_records WHERE chain_id = $1", fmt.Sprintf("integ-%s", testRunID))
		db.Exec("DELETE FROM events WHERE event_id LIKE $1", fmt.Sprintf("EVT-%s-%%", testRunID))
		db.Close()
	})

	pgStore := storage.NewPostgresStore(db)

	// Connect to live MinIO.
	minioClient, err := minio.New("localhost:9000", &minio.Options{
		Creds:  credentials.NewStaticV4("dcl_minio", "dcl_minio_dev_password", ""),
		Secure: false,
	})
	if err != nil {
		t.Fatalf("failed to create MinIO client: %v", err)
	}

	minioStore := evidence.NewMinIOStore(minioClient, "dcl-evidence", 24*time.Hour)

	// Initialize hasher and chain builder (real Postgres-backed evidence store).
	h := hasher.NewHasher()
	chainID := fmt.Sprintf("integ-%s", testRunID)
	dummy := &dummyTemporal{}
	builder := chain.NewBuilder(h, pgStore, nil, dummy, dummy, chainID)

	// ---------------------------------------------------------------------------
	// 2. Generate 50 deterministic events
	// ---------------------------------------------------------------------------

	events := make([]*dclv1.Event, 50)
	for i := 0; i < 50; i++ {
		events[i] = &dclv1.Event{
			EventId:       fmt.Sprintf("EVT-%s-%03d", testRunID, i),
			EventType:     "DATA_ACCESS",
			Action:        "READ",
			ActorId:       fmt.Sprintf("%s-actor-%02d", testRunID, i),
			ActorRole:     "data_analyst",
			SubjectId:     fmt.Sprintf("%s-subject-%02d", testRunID, i),
			ResourceId:    fmt.Sprintf("%s-resource-%02d", testRunID, i),
			DataCategory:  "FINANCIAL",
			EventTime:     timestamppb.New(injectedTime),
			AccessPurpose: "DATA_PROCESSING",
			ConsentId:     fmt.Sprintf("CNS-%s-%03d", testRunID, i),
			SourceSystem:  "integration-test",
			DenialReason:  "",
		}
	}

	// ---------------------------------------------------------------------------
	// 3. Insert parent events into Postgres (FK requirement), then append to chain
	// ---------------------------------------------------------------------------

	for _, e := range events {
		if err := pgStore.InsertEvent(ctx, e); err != nil {
			t.Fatalf("InsertEvent failed for %s: %v", e.EventId, err)
		}
	}

	records := make([]*dclv1.EvidenceRecord, 0, 50)
	for i, e := range events {
		rec, err := builder.AppendEvent(ctx, e)
		if err != nil {
			t.Fatalf("AppendEvent #%d failed: %v", i, err)
		}
		records = append(records, rec)
	}

	t.Run("50 records created", func(t *testing.T) {
		if len(records) != 50 {
			t.Fatalf("record count = %d, want 50", len(records))
		}
	})

	t.Run("all EventHash fields non-empty", func(t *testing.T) {
		for i, rec := range records {
			if len(rec.EventHash) == 0 {
				t.Fatalf("record %d has empty EventHash", i)
			}
		}
	})

	// ---------------------------------------------------------------------------
	// 4. Explicit chain linkage validation
	// ---------------------------------------------------------------------------

	t.Run("chain linkage validated", func(t *testing.T) {
		for i := 1; i < len(records); i++ {
			if !bytes.Equal(records[i].PreviousHash, records[i-1].EventHash) {
				t.Fatalf("chain linkage broken at index %d", i)
			}
		}
	})

	// ---------------------------------------------------------------------------
	// 5. Finalize batch
	// ---------------------------------------------------------------------------

	_, err = builder.FinalizeBatch(records)
	if err != nil {
		t.Fatalf("FinalizeBatch failed: %v", err)
	}

	t.Run("MerkleRoot non-empty", func(t *testing.T) {
		if len(records[0].MerkleRoot) == 0 {
			t.Fatal("MerkleRoot is empty after FinalizeBatch")
		}
	})

	t.Run("MerkleRoot identical across batch", func(t *testing.T) {
		root := records[0].MerkleRoot
		for i := 1; i < len(records); i++ {
			if !bytes.Equal(records[i].MerkleRoot, root) {
				t.Fatalf("MerkleRoot differs at index %d", i)
			}
		}
	})

	// ---------------------------------------------------------------------------
	// 6. Store evidence in MinIO and verify objects exist
	// ---------------------------------------------------------------------------

	for i, rec := range records {
		if err := minioStore.StoreEvidence(ctx, rec); err != nil {
			t.Fatalf("StoreEvidence #%d failed: %v", i, err)
		}
	}

	t.Run("objects exist in MinIO", func(t *testing.T) {
		for i, rec := range records {
			objectKey := strings.TrimPrefix(rec.StorageLocation, "s3://dcl-evidence/")
			_, err := minioClient.StatObject(ctx, "dcl-evidence", objectKey, minio.StatObjectOptions{})
			if err != nil {
				t.Fatalf("StatObject failed for record %d (%s): %v", i, objectKey, err)
			}
		}
	})

	// ---------------------------------------------------------------------------
	// 7. Attempt delete — WORM enforcement proof
	// ---------------------------------------------------------------------------

	t.Run("delete blocked by Object Lock", func(t *testing.T) {
		objectKey := strings.TrimPrefix(records[0].StorageLocation, "s3://dcl-evidence/")

		info, err := minioClient.StatObject(ctx, "dcl-evidence", objectKey, minio.StatObjectOptions{})
		if err != nil {
			t.Fatalf("StatObject failed: %v", err)
		}

		if info.VersionID == "" {
			t.Fatal("VersionID is empty — bucket versioning or Object Lock not active")
		}

		err = minioClient.RemoveObject(ctx, "dcl-evidence", objectKey, minio.RemoveObjectOptions{
			VersionID: info.VersionID,
		})
		if err == nil {
			t.Fatal("RemoveObject succeeded on version — WORM enforcement is NOT active")
		}

		// Structured error validation: inspect minio.ErrorResponse.Code.
		errResp := minio.ToErrorResponse(err)
		if errResp.Code != "" {
			// MinIO returns ObjectLocked, AccessDenied, InvalidRequest or similar for COMPLIANCE lock.
			validCodes := map[string]bool{
				"ObjectLocked":       true,
				"AccessDenied":       true,
				"RetentionViolation": true,
				"InvalidRequest":     true,
			}
			if !validCodes[errResp.Code] && !strings.Contains(errResp.Message, "WORM protected") {
				t.Fatalf("RemoveObject returned unexpected error code %q (message: %s) — not a WORM rejection",
					errResp.Code, errResp.Message)
			}
		} else {
			// Fallback: if structured code is empty, check error string for Object Lock terminology.
			errStr := err.Error()
			if !strings.Contains(errStr, "ObjectLocked") &&
				!strings.Contains(errStr, "AccessDenied") &&
				!strings.Contains(errStr, "Retention") &&
				!strings.Contains(errStr, "Compliance") {
				t.Fatalf("RemoveObject failed with non-WORM error: %v", err)
			}
		}

		_, err = minioClient.StatObject(ctx, "dcl-evidence", objectKey, minio.StatObjectOptions{
			VersionID: info.VersionID,
		})
		if err != nil {
			t.Fatalf("Object version missing after failed delete: %v", err)
		}
	})
}
