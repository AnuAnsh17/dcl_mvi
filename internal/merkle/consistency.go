package merkle

import (
	"bytes"
	"errors"
	"fmt"
)

const hashSize = 32

// ConsistencyProof is an RFC 6962-style Merkle consistency proof.
type ConsistencyProof struct {
	Nodes [][]byte
}

// GenerateConsistencyProof builds a consistency proof showing that the tree
// of oldSize leaves is an append-only prefix of the tree of newSize leaves.
func GenerateConsistencyProof(leaves [][]byte, oldSize int, newSize int) (*ConsistencyProof, error) {
	if oldSize <= 0 {
		return nil, errors.New("oldSize must be > 0")
	}
	if newSize > len(leaves) {
		return nil, errors.New("newSize must be <= number of leaves")
	}
	if oldSize >= newSize {
		return nil, errors.New("oldSize must be < newSize")
	}

	memo := make(map[rangeKey][]byte)
	proof := make([][]byte, 0)

	var build func(start, m, n int, complete bool)
	build = func(start, m, n int, complete bool) {
		if m == n {
			if !complete {
				proof = append(proof, rangeRoot(leaves, start, n, memo))
			}
			return
		}

		k := largestPowerOfTwoLessThan(n)
		if m <= k {
			build(start, m, k, complete)
			proof = append(proof, rangeRoot(leaves, start+k, n-k, memo))
			return
		}

		build(start+k, m-k, n-k, false)
		proof = append(proof, rangeRoot(leaves, start, k, memo))
	}

	build(0, oldSize, newSize, true)

	return &ConsistencyProof{Nodes: cloneNodes(proof)}, nil
}

// VerifyConsistencyProof verifies that newRoot is an append-only extension of
// oldRoot for the given old/new tree sizes.
func VerifyConsistencyProof(
	oldRoot []byte,
	newRoot []byte,
	oldSize int,
	newSize int,
	proof *ConsistencyProof,
) error {
	if len(oldRoot) != hashSize {
		return fmt.Errorf("old root must be %d bytes", hashSize)
	}
	if len(newRoot) != hashSize {
		return fmt.Errorf("new root must be %d bytes", hashSize)
	}
	if proof == nil {
		return errors.New("proof is nil")
	}
	if len(proof.Nodes) == 0 {
		return errors.New("invalid proof length")
	}
	if oldSize <= 0 {
		return errors.New("oldSize must be > 0")
	}
	if newSize <= oldSize {
		return errors.New("newSize must be > oldSize")
	}

	for _, node := range proof.Nodes {
		if len(node) != hashSize {
			return errors.New("invalid proof node")
		}
	}

	fn := oldSize - 1
	sn := newSize - 1

	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}

	var fr []byte
	var sr []byte
	index := 0

	if isPowerOfTwo(oldSize) {
		fr = cloneBytes(oldRoot)
		sr = cloneBytes(oldRoot)
	} else {
		fr = cloneBytes(proof.Nodes[0])
		sr = cloneBytes(proof.Nodes[0])
		index = 1
	}

	for fn != 0 {
		if index >= len(proof.Nodes) {
			return errors.New("invalid proof length")
		}

		node := proof.Nodes[index]
		if fn&1 == 1 || fn == sn {
			fr = hashPair(node, fr)
			sr = hashPair(node, sr)
			for fn != 0 && fn&1 == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = hashPair(sr, node)
		}

		fn >>= 1
		sn >>= 1
		index++
	}

	for sn != 0 {
		if index >= len(proof.Nodes) {
			return errors.New("invalid proof length")
		}
		sr = hashPair(sr, proof.Nodes[index])
		sn >>= 1
		index++
	}

	if index != len(proof.Nodes) {
		return errors.New("invalid proof length")
	}
	if !bytes.Equal(fr, oldRoot) {
		return errors.New("old root mismatch")
	}
	if !bytes.Equal(sr, newRoot) {
		return errors.New("new root mismatch")
	}

	return nil
}

type rangeKey struct {
	start int
	size  int
}

func rangeRoot(leaves [][]byte, start, size int, memo map[rangeKey][]byte) []byte {
	key := rangeKey{start: start, size: size}
	if cached, ok := memo[key]; ok {
		return cloneBytes(cached)
	}

	if size == 1 {
		leaf := cloneBytes(leaves[start])
		memo[key] = leaf
		return cloneBytes(leaf)
	}

	k := largestPowerOfTwoLessThan(size)
	left := rangeRoot(leaves, start, k, memo)
	right := rangeRoot(leaves, start+k, size-k, memo)
	sum := hashPair(left, right)

	memo[key] = sum
	return cloneBytes(sum)
}

func largestPowerOfTwoLessThan(n int) int {
	if n <= 1 {
		return 0
	}
	p := 1
	for p<<1 < n {
		p <<= 1
	}
	return p
}

func isPowerOfTwo(n int) bool {
	return n > 0 && (n&(n-1)) == 0
}

func cloneBytes(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func cloneNodes(nodes [][]byte) [][]byte {
	out := make([][]byte, len(nodes))
	for i := range nodes {
		out[i] = cloneBytes(nodes[i])
	}
	return out
}
