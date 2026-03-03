// Package temporal implements temporal notarization primitives for DCL.
//
// BREAKING CHANGE (Week 3 Day 1):
// The canonical event hash formula now includes chain position bytes.
//
// Week 2:
//
//	H(e_i) = SHA256(canonical_event_bytes_i || canonical_temporal_proof_bytes_i || H(e_{i-1}))
//
// Week 3 Day 1:
//
//	H(e_i) = SHA256(canonical_event_bytes_i || canonical_temporal_proof_bytes_i || chain_position_bytes_i || H(e_{i-1}))
//
// DUAL TIMESTAMP INVARIANT:
// - event.EventTime is source-asserted occurrence time and is NOT verified by DCL.
// - temporal_proof.notarization_time is externally notarized by the temporal authority.
// These values are intentionally independent and must never be conflated.
//
// HARD HALT DOCTRINE:
// If the temporal authority is unreachable, ingestion HALTS.
// There is no fallback to system time, no queue inside DCL, and no partial append.
// DCL is evidence infrastructure, not a real-time capture buffer.
//
// Week 3 Day 1 MVI intentionally uses a deterministic local authority stub:
// no network calls, no time.Now(), no randomness.
package temporal

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

const (
	proofTimestampBytes       = 8
	proofNonceBytes           = 32
	proofSignatureBytes       = 64
	proofBytesLength          = proofTimestampBytes + proofNonceBytes + proofSignatureBytes
	authorityID               = "dcl-mvi-stub-authority"
	protocolVersion           = "dcl-temporal-v1-draft"
	deterministicSeedMaterial = "dcl-week3-mvi-seed"
	fixedNotarizationUnix     = int64(1700000000)
)

// Authority describes the temporal authority identity and cryptographic keypair.
type Authority struct {
	ID          string
	PublicKey   ed25519.PublicKey
	PrivateKey  ed25519.PrivateKey
	Fingerprint string
	Protocol    string
}

// RoughtimeClient provides temporal proofs from a deterministic Day 1 authority stub.
type RoughtimeClient struct {
	authority Authority
}

// NewRoughtimeClient creates a deterministic stub authority.
func NewRoughtimeClient() *RoughtimeClient {
	seed := sha256.Sum256([]byte(deterministicSeedMaterial))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	publicKey := privateKey.Public().(ed25519.PublicKey)

	fingerprintHash := sha256.Sum256(publicKey)
	fingerprint := hex.EncodeToString(fingerprintHash[:])

	return &RoughtimeClient{
		authority: Authority{
			ID:          authorityID,
			PublicKey:   publicKey,
			PrivateKey:  privateKey,
			Fingerprint: fingerprint,
			Protocol:    protocolVersion,
		},
	}
}

// FetchProof deterministically notarizes canonical event bytes.
func (c *RoughtimeClient) FetchProof(eventBytes []byte) (*dclv1.TemporalProof, error) {
	if c == nil {
		return nil, fmt.Errorf("RoughtimeClient.FetchProof: nil client")
	}

	nonceHash := sha256.Sum256(eventBytes)
	nonce := make([]byte, proofNonceBytes)
	copy(nonce, nonceHash[:])

	notarizationTime := time.Unix(fixedNotarizationUnix, 0).UTC()
	signature := ed25519.Sign(c.authority.PrivateKey, nonce)

	proofBytes := make([]byte, proofBytesLength)
	binary.BigEndian.PutUint64(proofBytes[0:proofTimestampBytes], uint64(notarizationTime.UnixNano()))
	copy(proofBytes[proofTimestampBytes:proofTimestampBytes+proofNonceBytes], nonce)
	copy(proofBytes[proofTimestampBytes+proofNonceBytes:proofBytesLength], signature)

	return &dclv1.TemporalProof{
		AuthorityId:             c.authority.ID,
		AuthorityPublicKey:      append([]byte(nil), c.authority.PublicKey...),
		AuthorityKeyFingerprint: c.authority.Fingerprint,
		ProtocolVersion:         c.authority.Protocol,
		ProofBytes:              proofBytes,
		Nonce:                   nonce,
		NotarizationTime:        timestamppb.New(notarizationTime),
	}, nil
}
