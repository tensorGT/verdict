package cache

import (
	"container/list"
	"context"
	"strconv"
	"sync"
	"time"
)

type entry struct {
	key       string
	val       string
	expiresAt time.Time
}

// MemoryCache is a thread-safe in-memory LRU+TTL cache for Dev Mode only.
type MemoryCache struct {
	mu      sync.Mutex
	maxSize int
	items   map[string]*list.Element
	order   *list.List
}

// NewMemoryCache creates a bounded in-memory cache. Not meant for production multi-instance use.
func NewMemoryCache(maxSize int) *MemoryCache {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &MemoryCache{
		maxSize: maxSize,
		items:   make(map[string]*list.Element, maxSize),
		order:   list.New(),
	}
}

func (m *MemoryCache) ModeName() string {
	return "dev-inmemory"
}

func (m *MemoryCache) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	elem, ok := m.items[key]
	if !ok {
		return "", false, nil
	}
	ent := elem.Value.(*entry)
	if !ent.expiresAt.IsZero() && time.Now().After(ent.expiresAt) {
		m.removeElement(elem)
		return "", false, nil
	}
	m.order.MoveToFront(elem)
	return ent.val, true, nil
}

func (m *MemoryCache) Set(_ context.Context, key string, val string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	if elem, ok := m.items[key]; ok {
		ent := elem.Value.(*entry)
		ent.val = val
		ent.expiresAt = exp
		m.order.MoveToFront(elem)
		return nil
	}

	if m.order.Len() >= m.maxSize {
		oldest := m.order.Back()
		if oldest != nil {
			m.removeElement(oldest)
		}
	}
	elem := m.order.PushFront(&entry{key: key, val: val, expiresAt: exp})
	m.items[key] = elem
	return nil
}

func (m *MemoryCache) Del(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if elem, ok := m.items[key]; ok {
		m.removeElement(elem)
	}
	return nil
}

func (m *MemoryCache) IncrWithTTL(_ context.Context, key string, ttl time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	if elem, ok := m.items[key]; ok {
		ent := elem.Value.(*entry)
		if ent.expiresAt.IsZero() || now.Before(ent.expiresAt) {
			cur, err := strconv.ParseInt(ent.val, 10, 64)
			if err != nil {
				cur = 0
			}
			cur++
			ent.val = strconv.FormatInt(cur, 10)
			m.order.MoveToFront(elem)
			return cur, nil
		}
		m.removeElement(elem)
	}

	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}
	if m.order.Len() >= m.maxSize {
		if oldest := m.order.Back(); oldest != nil {
			m.removeElement(oldest)
		}
	}
	elem := m.order.PushFront(&entry{key: key, val: "1", expiresAt: exp})
	m.items[key] = elem
	return 1, nil
}

func (m *MemoryCache) SetNX(_ context.Context, key string, val string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	if elem, ok := m.items[key]; ok {
		ent := elem.Value.(*entry)
		if ent.expiresAt.IsZero() || now.Before(ent.expiresAt) {
			return false, nil
		}
		m.removeElement(elem)
	}

	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}
	if m.order.Len() >= m.maxSize {
		if oldest := m.order.Back(); oldest != nil {
			m.removeElement(oldest)
		}
	}
	elem := m.order.PushFront(&entry{key: key, val: val, expiresAt: exp})
	m.items[key] = elem
	return true, nil
}

func (m *MemoryCache) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = make(map[string]*list.Element)
	m.order.Init()
	return nil
}

func (m *MemoryCache) removeElement(elem *list.Element) {
	ent := elem.Value.(*entry)
	delete(m.items, ent.key)
	m.order.Remove(elem)
}
