package worker

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"
)

// HashRing implements consistent hashing with virtual nodes for sharded worker ownership.
type HashRing struct {
	mu       sync.RWMutex
	vnodes   int
	ring     []uint32
	nodeMap  map[uint32]string
}

// NewHashRing creates a consistent hash ring with the given nodes and virtual nodes per node.
func NewHashRing(nodes []string, vnodes int) *HashRing {
	if vnodes <= 0 {
		vnodes = 150
	}
	hr := &HashRing{
		vnodes:  vnodes,
		nodeMap: make(map[uint32]string),
	}
	for _, n := range nodes {
		hr.AddNode(n)
	}
	return hr
}

func (h *HashRing) AddNode(node string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := 0; i < h.vnodes; i++ {
		hash := hashKey(fmt.Sprintf("%s#%d", node, i))
		h.ring = append(h.ring, hash)
		h.nodeMap[hash] = node
	}
	sort.Slice(h.ring, func(i, j int) bool { return h.ring[i] < h.ring[j] })
}

// GetOwner returns the shard owner responsible for key.
func (h *HashRing) GetOwner(key string) string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.ring) == 0 {
		return ""
	}
	target := hashKey(key)
	idx := sort.Search(len(h.ring), func(i int) bool { return h.ring[i] >= target })
	if idx == len(h.ring) {
		idx = 0
	}
	return h.nodeMap[h.ring[idx]]
}

func hashKey(s string) uint32 {
	sum := sha256.Sum256([]byte(s))
	return binary.BigEndian.Uint32(sum[:4])
}
