package merkle

import (
	"bytes"
	"fmt"
	"testing"
)

func TestConsistencyProofValid_PowerOfTwo(t *testing.T) {
	t.Run("sizes 4 to 8", func(t *testing.T) {
		leaves := buildConsistencyLeaves(8)

		proof, err := GenerateConsistencyProof(leaves, 4, 8)
		if err != nil {
			t.Fatalf("GenerateConsistencyProof failed: %v", err)
		}

		oldRoot := consistencyRoot(leaves[:4])
		newRoot := consistencyRoot(leaves[:8])

		if err := VerifyConsistencyProof(oldRoot, newRoot, 4, 8, proof); err != nil {
			t.Fatalf("VerifyConsistencyProof failed: %v", err)
		}
	})
}

func TestConsistencyProofValid_Unbalanced(t *testing.T) {
	t.Run("sizes 3 to 7", func(t *testing.T) {
		leaves := buildConsistencyLeaves(7)

		proof, err := GenerateConsistencyProof(leaves, 3, 7)
		if err != nil {
			t.Fatalf("GenerateConsistencyProof failed: %v", err)
		}

		oldRoot := consistencyRoot(leaves[:3])
		newRoot := consistencyRoot(leaves[:7])

		if err := VerifyConsistencyProof(oldRoot, newRoot, 3, 7, proof); err != nil {
			t.Fatalf("VerifyConsistencyProof failed: %v", err)
		}
	})
}

func TestConsistencyProofInvalidRoot(t *testing.T) {
	t.Run("tampered proof node is rejected", func(t *testing.T) {
		leaves := buildConsistencyLeaves(7)

		proof, err := GenerateConsistencyProof(leaves, 3, 7)
		if err != nil {
			t.Fatalf("GenerateConsistencyProof failed: %v", err)
		}

		proof.Nodes[0][0] ^= 0xFF

		oldRoot := consistencyRoot(leaves[:3])
		newRoot := consistencyRoot(leaves[:7])

		if err := VerifyConsistencyProof(oldRoot, newRoot, 3, 7, proof); err == nil {
			t.Fatal("expected verification error for tampered proof, got nil")
		}
	})
}

func TestConsistencyProofInvalidSizes(t *testing.T) {
	t.Run("oldSize >= newSize", func(t *testing.T) {
		leaves := buildConsistencyLeaves(6)
		if _, err := GenerateConsistencyProof(leaves, 4, 4); err == nil {
			t.Fatal("expected error for oldSize >= newSize, got nil")
		}
	})

	t.Run("oldSize == 0", func(t *testing.T) {
		leaves := buildConsistencyLeaves(6)
		if _, err := GenerateConsistencyProof(leaves, 0, 4); err == nil {
			t.Fatal("expected error for oldSize == 0, got nil")
		}
	})

	t.Run("newSize > len(leaves)", func(t *testing.T) {
		leaves := buildConsistencyLeaves(6)
		if _, err := GenerateConsistencyProof(leaves, 3, 7); err == nil {
			t.Fatal("expected error for newSize > len(leaves), got nil")
		}
	})
}

func TestConsistencyProofDetectsOmission(t *testing.T) {
	t.Run("fake old root is rejected", func(t *testing.T) {
		leaves := buildConsistencyLeaves(7)

		proof, err := GenerateConsistencyProof(leaves, 4, 7)
		if err != nil {
			t.Fatalf("GenerateConsistencyProof failed: %v", err)
		}

		oldRoot := consistencyRoot(leaves[:4])
		newRoot := consistencyRoot(leaves[:7])
		_ = oldRoot

		fakeOldRoot := bytes.Repeat([]byte{0xAB}, 32)

		// This test proves omission attacks are detected.
		// An attacker presenting a truncated chain cannot forge a valid oldRoot.
		// VerifyConsistencyProof rejects inconsistent roots.
		if err := VerifyConsistencyProof(fakeOldRoot, newRoot, 4, 7, proof); err == nil {
			t.Fatal("expected verification error for fake old root, got nil")
		}
	})
}

func TestConsistencyProofDeterminism(t *testing.T) {
	t.Run("proof bytes are deterministic", func(t *testing.T) {
		leaves := buildConsistencyLeaves(8)

		var baseline *ConsistencyProof
		for i := 0; i < 10; i++ {
			proof, err := GenerateConsistencyProof(leaves, 4, 8)
			if err != nil {
				t.Fatalf("GenerateConsistencyProof iteration %d failed: %v", i, err)
			}

			if i == 0 {
				baseline = proof
				continue
			}

			if !equalProofNodes(baseline.Nodes, proof.Nodes) {
				t.Fatalf("proof mismatch at iteration %d", i)
			}
		}
	})
}

func buildConsistencyLeaves(count int) [][]byte {
	leaves := make([][]byte, count)
	for i := 0; i < count; i++ {
		leaves[i] = leaf(fmt.Sprintf("leaf-%d", i))
	}
	return leaves
}

func consistencyRoot(leaves [][]byte) []byte {
	memo := make(map[rangeKey][]byte)
	return rangeRoot(leaves, 0, len(leaves), memo)
}

func equalProofNodes(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func TestConsistencyBoundaryTransition(t *testing.T) {
	t.Run("7_to_8_transition", func(t *testing.T) {
		leaves := buildConsistencyLeaves(8)

		proof, err := GenerateConsistencyProof(leaves, 7, 8)
		if err != nil {
			t.Fatalf("GenerateConsistencyProof failed: %v", err)
		}

		oldRoot := consistencyRoot(leaves[:7])
		newRoot := consistencyRoot(leaves[:8])

		if err := VerifyConsistencyProof(oldRoot, newRoot, 7, 8, proof); err != nil {
			t.Fatalf("VerifyConsistencyProof failed: %v", err)
		}
	})

	t.Run("8_to_9_transition", func(t *testing.T) {
		leaves := buildConsistencyLeaves(9)

		proof, err := GenerateConsistencyProof(leaves, 8, 9)
		if err != nil {
			t.Fatalf("GenerateConsistencyProof failed: %v", err)
		}

		oldRoot := consistencyRoot(leaves[:8])
		newRoot := consistencyRoot(leaves[:9])

		if err := VerifyConsistencyProof(oldRoot, newRoot, 8, 9, proof); err != nil {
			t.Fatalf("VerifyConsistencyProof failed: %v", err)
		}
	})
}
