// Package evidence implements MinIO WORM storage for DCL EvidenceRecords.
// This package enforces Invariant 1 (Immutability) at the storage layer.
// Objects stored here cannot be deleted or modified until retention expires.
// The bucket (dcl-evidence) must exist with COMPLIANCE Object Lock enabled.
// This package does NOT create the bucket — that is handled by minio-setup.
package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// MinIOStore stores EvidenceRecords in MinIO with Object Lock retention.
type MinIOStore struct {
	client     *minio.Client
	bucketName string
	retention  time.Duration
}

// NewMinIOStore creates a new MinIOStore.
// retention is the Object Lock retention duration.
// For MVI: pass 10 * 365 * 24 * time.Hour (10 years = 3650 days).
func NewMinIOStore(client *minio.Client, bucketName string, retention time.Duration) *MinIOStore {
	return &MinIOStore{
		client:     client,
		bucketName: bucketName,
		retention:  retention,
	}
}

// StoreEvidence serializes an EvidenceRecord to JSON, uploads it to MinIO
// with COMPLIANCE Object Lock retention, and sets StorageLocation and
// WormLockUntil on the record.
func (s *MinIOStore) StoreEvidence(ctx context.Context, record *dclv1.EvidenceRecord) error {
	// Step 1: Validate the record has required fields.
	if record == nil {
		return fmt.Errorf("MinIOStore.StoreEvidence: record cannot be nil")
	}
	if record.EventId == "" || record.MerkleRoot == nil {
		return fmt.Errorf("MinIOStore.StoreEvidence: invalid record")
	}

	// Step 2: Serialize the EvidenceRecord to JSON.
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("MinIOStore.StoreEvidence: %w", err)
	}

	// Step 3: Compute the object key.
	// Object key encodes chain, position, and event for human-readable navigation.
	objectKey := fmt.Sprintf(
		"chain-%s/pos-%d/%s.json",
		record.ChainId,
		record.ChainPosition,
		record.EventId,
	)

	// Step 4: Compute retention deadline.
	// retainUntil intentionally uses wall-clock time.
	// This is STORAGE INFRASTRUCTURE metadata, not business logic.
	// Retention enforcement is handled by MinIO/Object Lock, not DCL logic.
	// Injected clocks apply only to deterministic evaluation paths.
	retainUntil := time.Now().Add(s.retention)

	// Step 5: Upload to MinIO with Object Lock.
	// Object Lock mode MUST be COMPLIANCE — not Governance.
	// Governance mode allows admin override, which violates Invariant 1.
	// COMPLIANCE mode is absolute: no one can delete or shorten retention.
	// The bucket was created with COMPLIANCE Object Lock via minio-setup.
	// This enforces WORM immutability at both bucket and object level.
	_, err = s.client.PutObject(
		ctx,
		s.bucketName,
		objectKey,
		bytes.NewReader(data),
		int64(len(data)),
		minio.PutObjectOptions{
			ContentType:     "application/json",
			Mode:            minio.Compliance,
			RetainUntilDate: retainUntil,
		},
	)
	if err != nil {
		return fmt.Errorf("MinIOStore.StoreEvidence: %w", err)
	}

	// Step 6: Set StorageLocation on the record.
	record.StorageLocation = fmt.Sprintf("s3://%s/%s", s.bucketName, objectKey)

	// Step 7: Set WormLockUntil on the record.
	record.WormLockUntil = timestamppb.New(retainUntil)

	// Step 8: Return nil.
	return nil
}

// VerifyExists proves the object exists in WORM storage.
// Used by tamper detection and forensic bundle verification.
func (s *MinIOStore) VerifyExists(ctx context.Context, storageLocation string) (bool, error) {
	// Parse the object key from storageLocation.
	prefix := fmt.Sprintf("s3://%s/", s.bucketName)
	objectKey := strings.TrimPrefix(storageLocation, prefix)

	_, err := s.client.StatObject(ctx, s.bucketName, objectKey, minio.StatObjectOptions{})
	if err != nil {
		resp := minio.ToErrorResponse(err)
		if resp.Code == "NoSuchKey" {
			return false, nil
		}
		return false, fmt.Errorf("MinIOStore.VerifyExists: %w", err)
	}
	return true, nil
}

// VerifyNotDeletable proves Invariant 1 (Immutability) at the storage layer.
// A successful deletion is a CRITICAL FAILURE — it means Object Lock is not working.
// MinIO returns ObjectLocked, AccessDenied, or RetentionViolation when WORM blocks deletion.
// Used by tamper-test.sh to demonstrate live WORM enforcement.
func (s *MinIOStore) VerifyNotDeletable(ctx context.Context, storageLocation string) (bool, error) {
	// Parse object key from storageLocation.
	prefix := fmt.Sprintf("s3://%s/", s.bucketName)
	objectKey := strings.TrimPrefix(storageLocation, prefix)

	// Attempt to remove the object.
	err := s.client.RemoveObject(
		ctx,
		s.bucketName,
		objectKey,
		minio.RemoveObjectOptions{},
	)
	if err != nil {
		resp := minio.ToErrorResponse(err)
		if resp.Code == "ObjectLocked" || resp.Code == "AccessDenied" || resp.Code == "RetentionViolation" {
			return true, nil
		}
		return false, fmt.Errorf("MinIOStore.VerifyNotDeletable: %w", err)
	}

	// If err == nil, deletion succeeded — WORM not enforced.
	return false, fmt.Errorf(
		"MinIOStore.VerifyNotDeletable: object was deleted — WORM not enforced",
	)
}
