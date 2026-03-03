package temporal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// ProofVerifier verifies temporal proofs without any stub-specific bypass logic.
type ProofVerifier struct{}

// VerifyProof validates the temporal proof against canonical event bytes.
func (v *ProofVerifier) VerifyProof(proof *dclv1.TemporalProof, eventBytes []byte) error {
	if proof == nil {
		return fmt.Errorf("ProofVerifier.VerifyProof: nil proof")
	}
	if proof.NotarizationTime == nil {
		return fmt.Errorf("ProofVerifier.VerifyProof: nil notarization time")
	}
	if len(proof.AuthorityPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("ProofVerifier.VerifyProof: invalid authority public key length")
	}
	if len(proof.Nonce) != proofNonceBytes {
		return fmt.Errorf("ProofVerifier.VerifyProof: invalid nonce length")
	}
	if len(proof.ProofBytes) != proofBytesLength {
		return fmt.Errorf("ProofVerifier.VerifyProof: invalid proof bytes length")
	}

	fingerprintHash := sha256.Sum256(proof.AuthorityPublicKey)
	expectedFingerprint := hex.EncodeToString(fingerprintHash[:])
	if expectedFingerprint != proof.AuthorityKeyFingerprint {
		return fmt.Errorf("ProofVerifier.VerifyProof: authority fingerprint mismatch")
	}

	if proof.ProtocolVersion != protocolVersion {
		return fmt.Errorf("ProofVerifier.VerifyProof: protocol version mismatch")
	}

	expectedNonceHash := sha256.Sum256(eventBytes)
	if !bytes.Equal(expectedNonceHash[:], proof.Nonce) {
		return fmt.Errorf("ProofVerifier.VerifyProof: nonce mismatch for event bytes")
	}

	timestampBytes := proof.ProofBytes[0:proofTimestampBytes]
	nonceBytes := proof.ProofBytes[proofTimestampBytes : proofTimestampBytes+proofNonceBytes]
	signature := proof.ProofBytes[proofTimestampBytes+proofNonceBytes : proofBytesLength]
	timestampUnixNano := binary.BigEndian.Uint64(timestampBytes)

	if !bytes.Equal(nonceBytes, proof.Nonce) {
		return fmt.Errorf("ProofVerifier.VerifyProof: proof nonce mismatch")
	}

	if !ed25519.Verify(ed25519.PublicKey(proof.AuthorityPublicKey), proof.Nonce, signature) {
		return fmt.Errorf("ProofVerifier.VerifyProof: signature verification failed")
	}

	if timestampUnixNano != uint64(proof.NotarizationTime.AsTime().UTC().UnixNano()) {
		return fmt.Errorf("ProofVerifier.VerifyProof: timestamp mismatch")
	}

	return nil
}
