// Package merkle implements a binary Merkle tree for batching event hashes.
//
// The Merkle tree provides Invariant 1 (Immutability): a batch of event hashes
// is reduced to a single root hash. Changing any leaf changes the root,
// making tampering detectable. The root is stored in WORM storage (MinIO).
//
// ODD-LEAF DUPLICATION:
// Merkle trees require a balanced binary structure. When the number of leaves
// is odd, the last leaf is duplicated so every node has a sibling. This is a
// standard construction used in Bitcoin and certificate transparency logs.
//
// PROOF CONSTRUCTION:
// An inclusion proof is the sequence of sibling hashes from the target leaf
// up to the root. At each level, we record the sibling that was combined with
// the current node. A verifier can recompute the root from the leaf + proof
// without needing all other leaves.
//
// INDEX-BASED LEFT/RIGHT ORDERING:
// During verification, whether the current node is the left or right child
// determines concatenation order:
//   - Even index → current node is LEFT:  hash(current ∥ sibling)
//   - Odd index  → current node is RIGHT: hash(sibling ∥ current)
//
// The index is halved at each level to walk up the tree.
package merkle

import (
	"crypto/sha256"
	"fmt"
)

// Tree is a binary Merkle tree built from a set of leaf hashes.
// All levels are stored internally for proof generation.
//
// NOTE: This implementation uses standard RFC 6962 semantics but
// INJECTS chain_position into the hashing algorithm. It is NOT
// strictly compatible with standard RFC 6962 verifiers.
type Tree struct {
	// levels[0] = leaves, levels[len-1] = [root]
	levels [][][]byte
}

// NewTree builds a Merkle tree from the given leaf hashes.
// Each leaf must be a raw 32-byte hash.
//
// Panics if len(leaves) == 0 — a tree with no leaves is meaningless and
// indicates a caller bug.
func NewTree(leaves [][]byte) *Tree {
	if len(leaves) == 0 {
		panic("merkle: cannot build tree with zero leaves")
	}

	// Copy leaves to avoid mutating the caller's slice.
	currentLevel := make([][]byte, len(leaves))
	copy(currentLevel, leaves)

	// If odd number of leaves, duplicate the last leaf so the tree is balanced.
	// This is standard Merkle tree construction — the duplicate ensures every
	// node has a sibling for hashing.
	if len(currentLevel)%2 != 0 {
		currentLevel = append(currentLevel, currentLevel[len(currentLevel)-1])
	}

	t := &Tree{
		levels: [][][]byte{currentLevel},
	}

	// Build tree bottom-up. Each parent = SHA256(left_child ∥ right_child).
	for len(currentLevel) > 1 {
		nextLevel := make([][]byte, 0, len(currentLevel)/2)
		for i := 0; i < len(currentLevel); i += 2 {
			parent := hashPair(currentLevel[i], currentLevel[i+1])
			nextLevel = append(nextLevel, parent)
		}
		// If the next level has an odd count and more than 1 node, duplicate last.
		if len(nextLevel) > 1 && len(nextLevel)%2 != 0 {
			nextLevel = append(nextLevel, nextLevel[len(nextLevel)-1])
		}
		t.levels = append(t.levels, nextLevel)
		currentLevel = nextLevel
	}

	return t
}

// Root returns the 32-byte Merkle root hash.
func (t *Tree) Root() []byte {
	topLevel := t.levels[len(t.levels)-1]
	root := make([]byte, len(topLevel[0]))
	copy(root, topLevel[0])
	return root
}

// Proof returns the Merkle inclusion proof for the leaf at the given index.
// The proof is a slice of sibling hashes from the leaf level up to (but not
// including) the root level.
//
// The index refers to the original leaf position (before any odd-leaf duplication).
func (t *Tree) Proof(index int) ([][]byte, error) {
	if index < 0 || index >= len(t.levels[0]) {
		return nil, fmt.Errorf("merkle: index %d out of bounds [0, %d)", index, len(t.levels[0]))
	}

	proof := make([][]byte, 0, len(t.levels)-1)
	idx := index

	for level := 0; level < len(t.levels)-1; level++ {
		// Determine sibling index: if current is even, sibling is idx+1; if odd, idx-1.
		var siblingIdx int
		if idx%2 == 0 {
			siblingIdx = idx + 1
		} else {
			siblingIdx = idx - 1
		}

		sibling := make([]byte, len(t.levels[level][siblingIdx]))
		copy(sibling, t.levels[level][siblingIdx])
		proof = append(proof, sibling)

		// Move up: parent index is current index / 2.
		idx = idx / 2
	}

	return proof, nil
}

// VerifyProof independently verifies that a leaf is included in a Merkle tree
// with the given root, using the provided inclusion proof.
//
// At each level:
//   - If index is even: the current node is LEFT, so hash(current ∥ sibling)
//   - If index is odd:  the current node is RIGHT, so hash(sibling ∥ current)
//
// After processing all proof elements, the computed hash must equal the root.
func VerifyProof(leaf []byte, proof [][]byte, root []byte, index int) bool {
	current := make([]byte, len(leaf))
	copy(current, leaf)
	idx := index

	for _, sibling := range proof {
		if idx%2 == 0 {
			current = hashPair(current, sibling)
		} else {
			current = hashPair(sibling, current)
		}
		idx = idx / 2
	}

	if len(current) != len(root) {
		return false
	}
	for i := range current {
		if current[i] != root[i] {
			return false
		}
	}
	return true
}

// hashPair computes SHA256(left ∥ right).
func hashPair(left, right []byte) []byte {
	h := sha256.New()
	h.Write(left)
	h.Write(right)
	result := h.Sum(nil)
	return result
}
