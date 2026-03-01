package merkle

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

// leaf creates a deterministic 32-byte hash from a label.
func leaf(label string) []byte {
	h := sha256.Sum256([]byte(label))
	return h[:]
}

// hp computes SHA256(left ∥ right) for manual root computation in tests.
func hp(left, right []byte) []byte {
	h := sha256.New()
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

func TestMerkleTree(t *testing.T) {
	t.Run("single leaf: root equals SHA256(leaf ∥ leaf)", func(t *testing.T) {
		l0 := leaf("leaf-0")
		tree := NewTree([][]byte{l0})

		// Single leaf is duplicated, so root = SHA256(l0 ∥ l0).
		expectedRoot := hp(l0, l0)
		root := tree.Root()

		if !bytes.Equal(root, expectedRoot) {
			t.Fatalf("root mismatch\ngot:  %x\nwant: %x", root, expectedRoot)
		}

		proof, err := tree.Proof(0)
		if err != nil {
			t.Fatalf("proof failed: %v", err)
		}
		if !VerifyProof(l0, proof, root, 0) {
			t.Fatal("proof verification failed for single leaf")
		}
	})

	t.Run("two leaves: root equals SHA256(leaf0 ∥ leaf1)", func(t *testing.T) {
		l0 := leaf("leaf-0")
		l1 := leaf("leaf-1")
		tree := NewTree([][]byte{l0, l1})

		expectedRoot := hp(l0, l1)
		root := tree.Root()

		if !bytes.Equal(root, expectedRoot) {
			t.Fatalf("root mismatch\ngot:  %x\nwant: %x", root, expectedRoot)
		}

		// Verify proof for each leaf.
		for i, lf := range [][]byte{l0, l1} {
			proof, err := tree.Proof(i)
			if err != nil {
				t.Fatalf("proof(%d) failed: %v", i, err)
			}
			if !VerifyProof(lf, proof, root, i) {
				t.Fatalf("proof verification failed for leaf %d", i)
			}
		}
	})

	t.Run("four leaves: manual root computation matches", func(t *testing.T) {
		l0 := leaf("leaf-0")
		l1 := leaf("leaf-1")
		l2 := leaf("leaf-2")
		l3 := leaf("leaf-3")
		tree := NewTree([][]byte{l0, l1, l2, l3})

		// Manual computation:
		//   level 0: l0, l1, l2, l3
		//   level 1: SHA256(l0∥l1), SHA256(l2∥l3)
		//   level 2: SHA256(level1[0] ∥ level1[1])
		n01 := hp(l0, l1)
		n23 := hp(l2, l3)
		expectedRoot := hp(n01, n23)
		root := tree.Root()

		if !bytes.Equal(root, expectedRoot) {
			t.Fatalf("root mismatch\ngot:  %x\nwant: %x", root, expectedRoot)
		}

		// Verify proof for each leaf.
		leaves := [][]byte{l0, l1, l2, l3}
		for i, lf := range leaves {
			proof, err := tree.Proof(i)
			if err != nil {
				t.Fatalf("proof(%d) failed: %v", i, err)
			}
			if !VerifyProof(lf, proof, root, i) {
				t.Fatalf("proof verification failed for leaf %d", i)
			}
		}
	})

	t.Run("tampered leaf: verification must fail", func(t *testing.T) {
		l0 := leaf("leaf-0")
		l1 := leaf("leaf-1")
		l2 := leaf("leaf-2")
		l3 := leaf("leaf-3")
		tree := NewTree([][]byte{l0, l1, l2, l3})
		root := tree.Root()

		proof, err := tree.Proof(1)
		if err != nil {
			t.Fatalf("proof failed: %v", err)
		}

		// Tamper: use a different leaf value for verification.
		tampered := leaf("leaf-TAMPERED")
		if VerifyProof(tampered, proof, root, 1) {
			t.Fatal("verification succeeded with tampered leaf — tamper detection failed")
		}
	})

	t.Run("three leaves (odd count): duplication logic works", func(t *testing.T) {
		l0 := leaf("leaf-0")
		l1 := leaf("leaf-1")
		l2 := leaf("leaf-2")
		tree := NewTree([][]byte{l0, l1, l2})
		root := tree.Root()

		// Manual computation with duplication:
		//   level 0: l0, l1, l2, l2 (l2 duplicated)
		//   level 1: SHA256(l0∥l1), SHA256(l2∥l2)
		//   level 2: SHA256(level1[0] ∥ level1[1])
		n01 := hp(l0, l1)
		n22 := hp(l2, l2)
		expectedRoot := hp(n01, n22)

		if !bytes.Equal(root, expectedRoot) {
			t.Fatalf("root mismatch with odd leaves\ngot:  %x\nwant: %x", root, expectedRoot)
		}

		// Verify proof for leaves 0, 1, and 2.
		leaves := [][]byte{l0, l1, l2}
		for i, lf := range leaves {
			proof, err := tree.Proof(i)
			if err != nil {
				t.Fatalf("proof(%d) failed: %v", i, err)
			}
			if !VerifyProof(lf, proof, root, i) {
				t.Fatalf("proof verification failed for leaf %d", i)
			}
		}
	})

	t.Run("out-of-bounds index returns error", func(t *testing.T) {
		l0 := leaf("leaf-0")
		l1 := leaf("leaf-1")
		tree := NewTree([][]byte{l0, l1})

		_, err := tree.Proof(5)
		if err == nil {
			t.Fatal("expected error for out-of-bounds index, got nil")
		}

		_, err = tree.Proof(-1)
		if err == nil {
			t.Fatal("expected error for negative index, got nil")
		}
	})

	t.Run("zero leaves must panic", func(t *testing.T) {
		defer func() {
			r := recover()
			if r == nil {
				t.Fatal("expected panic for zero leaves, got none")
			}
			expected := "merkle: cannot build tree with zero leaves"
			if fmt.Sprint(r) != expected {
				t.Fatalf("panic message = %q, want %q", r, expected)
			}
		}()

		NewTree([][]byte{})
	})
}
