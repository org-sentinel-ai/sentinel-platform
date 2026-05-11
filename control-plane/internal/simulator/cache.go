package simulator

import (
	"container/list"
	"sync"
	"time"
)

type cacheEntry struct {
	id        string
	result    *SimulationResult
	createdAt time.Time
}

// Cache is an in-memory LRU cache with TTL eviction.
type Cache struct {
	mu         sync.RWMutex
	entries    map[string]*list.Element
	ll         *list.List
	maxEntries int
	ttl        time.Duration
}

// NewCache creates a cache. maxEntries <= 0 means unlimited.
func NewCache(maxEntries int, ttl time.Duration) *Cache {
	return &Cache{
		entries:    make(map[string]*list.Element),
		ll:         list.New(),
		maxEntries: maxEntries,
		ttl:        ttl,
	}
}

// Get retrieves a result by ID. Expired entries are evicted on access.
func (c *Cache) Get(id string) (*SimulationResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[id]
	if !ok {
		return nil, false
	}

	entry := elem.Value.(*cacheEntry)
	if time.Since(entry.createdAt) > c.ttl {
		c.removeElement(elem)
		return nil, false
	}

	c.ll.MoveToFront(elem)
	return entry.result, true
}

// Put stores a result under the given ID.
func (c *Cache) Put(id string, result *SimulationResult) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[id]; ok {
		c.ll.MoveToFront(elem)
		elem.Value.(*cacheEntry).result = result
		elem.Value.(*cacheEntry).createdAt = time.Now()
		return
	}

	entry := &cacheEntry{
		id:        id,
		result:    result,
		createdAt: time.Now(),
	}
	elem := c.ll.PushFront(entry)
	c.entries[id] = elem

	if c.maxEntries > 0 && c.ll.Len() > c.maxEntries {
		c.evictOldest()
	}
}

func (c *Cache) evictOldest() {
	elem := c.ll.Back()
	if elem != nil {
		c.removeElement(elem)
	}
}

func (c *Cache) removeElement(elem *list.Element) {
	entry := elem.Value.(*cacheEntry)
	delete(c.entries, entry.id)
	c.ll.Remove(elem)
}
