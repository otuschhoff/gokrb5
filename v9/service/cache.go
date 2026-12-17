// Package service provides server side integrations for Kerberos authentication.
package service

import (
	"container/list"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/types"
)

// ReplayStore tracks presented authenticators to detect Kerberos replay attacks
// (RFC 4120 section 3.2.3).
type ReplayStore interface {
	IsReplay(sname types.PrincipalName, a types.Authenticator) bool
}

const (
	defaultReplayCacheMaxEntries = 65536
	replayShardCount             = 32
	fnvOffset32                  = 2166136261
	fnvPrime32                   = 16777619
)

type replayShard struct {
	entries      map[replayCacheClient]clientEntries
	order        *list.List
	mux          sync.Mutex
	maxEntries   int
	totalEntries int
}

// Cache is an in-memory [ReplayStore] tracking authenticators keyed by client
// principal, realm, service principal, and authenticator timestamp.
type Cache struct {
	replayShard
	shards    []replayShard
	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
}

type replayOrderEntry struct {
	client replayCacheClient
	key    replayCacheKey
}

type replayCacheClient struct {
	name  string
	realm string
}

type replayCacheKey struct {
	clientTime  time.Time
	serviceName string
}

// clientEntries holds entries of client details sent to the service.
type clientEntries struct {
	replayMap map[replayCacheKey]replayCacheEntry
}

// Cache entry tracking client time values of tickets sent to the service.
type replayCacheEntry struct {
	presentedTime time.Time
	elem          *list.Element
}

func encodePrincipalKey(components []string) string {
	total := 0
	for _, c := range components {
		total += len(c) + 4
	}
	var b strings.Builder
	b.Grow(total)
	var numBuf [20]byte
	for _, c := range components {
		b.Write(strconv.AppendInt(numBuf[:0], int64(len(c)), 10))
		b.WriteByte(':')
		b.WriteString(c)
		b.WriteByte(';')
	}
	return b.String()
}

func replayCacheKeys(sname types.PrincipalName, a types.Authenticator) (replayCacheClient, replayCacheKey) {
	// Length-prefixed components distinguish names containing "/" from multiple components.
	client := replayCacheClient{name: encodePrincipalKey(a.CName.NameString), realm: a.CRealm}
	key := replayCacheKey{
		clientTime:  a.CTime.Add(time.Duration(a.Cusec) * time.Microsecond).UTC(),
		serviceName: encodePrincipalKey(sname.NameString),
	}
	return client, key
}

// NewReplayCache creates a [Cache] bounded to [defaultReplayCacheMaxEntries]
// entries and starts a periodic cleanup goroutine with interval d when d > 0.
// Call [Cache.Close] to stop the cleanup goroutine.
func NewReplayCache(d time.Duration) *Cache {
	return NewReplayCacheWithLimit(d, defaultReplayCacheMaxEntries)
}

// NewReplayCacheWithLimit creates a [Cache] bounded to at most maxEntries
// tracked authenticators (evicting the oldest entry when full). When
// maxEntries <= 0, the cache size is unbounded.
func NewReplayCacheWithLimit(d time.Duration, maxEntries int) *Cache {
	c := &Cache{
		replayShard: replayShard{
			entries:    make(map[replayCacheClient]clientEntries),
			maxEntries: maxEntries,
		},
	}
	if maxEntries <= 0 || maxEntries >= replayShardCount {
		perShard := 0
		if maxEntries > 0 {
			perShard = maxEntries / replayShardCount
		}
		c.shards = make([]replayShard, replayShardCount)
		for i := range c.shards {
			c.shards[i].entries = make(map[replayCacheClient]clientEntries)
			c.shards[i].maxEntries = perShard
		}
	}
	if d > 0 {
		c.stopCh = make(chan struct{})
		c.doneCh = make(chan struct{})
		go c.cleanupLoop(d)
	}
	return c
}

func (c *Cache) shardFor(client replayCacheClient) *replayShard {
	if len(c.shards) == 0 {
		return &c.replayShard
	}
	h := uint32(fnvOffset32)
	for i := range len(client.name) {
		h ^= uint32(client.name[i])
		h *= fnvPrime32
	}
	h ^= 0
	h *= fnvPrime32
	for i := range len(client.realm) {
		h ^= uint32(client.realm[i])
		h *= fnvPrime32
	}
	return &c.shards[int(h%uint32(len(c.shards)))] // #nosec G115 -- len(c.shards) is replayShardCount (32).
}

func (c *Cache) cleanupLoop(d time.Duration) {
	defer close(c.doneCh)
	defer func() { _ = recover() }()
	ticker := time.NewTicker(d)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.ClearOldEntries(d)
		}
	}
}

// Close stops any background cleanup goroutine started by [NewReplayCache]
// and waits for it to exit. Calling Close multiple times is safe.
func (c *Cache) Close() error {
	if c == nil || c.stopCh == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		close(c.stopCh)
	})
	<-c.doneCh
	return nil
}

// AddEntry adds an entry to the Cache.
func (c *Cache) AddEntry(sname types.PrincipalName, a types.Authenticator) {
	client, key := replayCacheKeys(sname, a)
	s := c.shardFor(client)
	s.mux.Lock()
	defer s.mux.Unlock()
	s.addEntryWithKeysLocked(client, key)
}

// ClearOldEntries clears entries from the Cache that are older than the duration provided.
func (c *Cache) ClearOldEntries(d time.Duration) {
	now := time.Now().UTC()
	if len(c.shards) == 0 {
		c.clearOldEntries(now, d)
		return
	}
	for i := range c.shards {
		c.shards[i].clearOldEntries(now, d)
	}
}

func (s *replayShard) clearOldEntries(now time.Time, d time.Duration) {
	s.mux.Lock()
	defer s.mux.Unlock()
	if s.order != nil {
		s.clearOrderedEntriesLocked(now, d)
		return
	}
	s.clearUnorderedEntriesLocked(now, d)
}

func (s *replayShard) clearOrderedEntriesLocked(now time.Time, d time.Duration) {
	for front := s.order.Front(); front != nil; {
		next := front.Next()
		if !s.pruneOrderedElementLocked(front, now, d) {
			break
		}
		front = next
	}
}

func (s *replayShard) pruneOrderedElementLocked(elem *list.Element, now time.Time, d time.Duration) bool {
	ref, ok := elem.Value.(replayOrderEntry)
	if !ok {
		s.order.Remove(elem)
		return true
	}
	ce, exists := s.entries[ref.client]
	entry, keyExists := ce.replayMap[ref.key]
	if !exists || !keyExists {
		s.order.Remove(elem)
		return true
	}
	if now.Sub(entry.presentedTime) <= d {
		return false
	}
	s.order.Remove(elem)
	s.removeReplayKeyLocked(ref.client, ref.key)
	return true
}

func (s *replayShard) clearUnorderedEntriesLocked(now time.Time, d time.Duration) {
	for ke, ce := range s.entries {
		for k, e := range ce.replayMap {
			if now.Sub(e.presentedTime) > d {
				delete(ce.replayMap, k)
				s.totalEntries--
			}
		}
		if len(ce.replayMap) == 0 {
			delete(s.entries, ke)
		}
	}
}

func (s *replayShard) removeReplayKeyLocked(client replayCacheClient, key replayCacheKey) {
	ce, exists := s.entries[client]
	if !exists {
		return
	}
	if _, found := ce.replayMap[key]; !found {
		return
	}
	delete(ce.replayMap, key)
	s.totalEntries--
	if len(ce.replayMap) == 0 {
		delete(s.entries, client)
	}
}

// IsReplay reports whether the authenticator is already tracked and records it if not.
func (c *Cache) IsReplay(sname types.PrincipalName, a types.Authenticator) bool {
	client, key := replayCacheKeys(sname, a)
	s := c.shardFor(client)
	s.mux.Lock()
	defer s.mux.Unlock()
	if ce, ok := s.entries[client]; ok {
		if _, found := ce.replayMap[key]; found {
			return true
		}
	}
	s.addEntryWithKeysLocked(client, key)
	return false
}

func (s *replayShard) addEntryWithKeysLocked(client replayCacheClient, key replayCacheKey) {
	if s.entries == nil {
		s.entries = make(map[replayCacheClient]clientEntries)
	}
	if s.order == nil {
		s.order = list.New()
	}
	ce, clientExists := s.entries[client]
	existing, keyExists := ce.replayMap[key]
	if !keyExists && s.maxEntries > 0 && s.totalEntries >= s.maxEntries {
		s.evictOldestLocked()
		ce, clientExists = s.entries[client]
	}
	now := time.Now().UTC()
	var elem *list.Element
	if keyExists && existing.elem != nil {
		s.order.MoveToBack(existing.elem)
		elem = existing.elem
	} else {
		elem = s.order.PushBack(replayOrderEntry{client: client, key: key})
	}
	if clientExists {
		ce.replayMap[key] = replayCacheEntry{
			presentedTime: now,
			elem:          elem,
		}
		s.entries[client] = ce
	} else {
		s.entries[client] = clientEntries{
			replayMap: map[replayCacheKey]replayCacheEntry{
				key: {
					presentedTime: now,
					elem:          elem,
				},
			},
		}
	}
	if !keyExists {
		s.totalEntries++
	}
}

func (s *replayShard) evictOldestLocked() {
	if s.order == nil {
		return
	}
	for front := s.order.Front(); front != nil; {
		next := front.Next()
		s.order.Remove(front)
		ref, ok := front.Value.(replayOrderEntry)
		if !ok {
			front = next
			continue
		}
		ce, exists := s.entries[ref.client]
		if !exists {
			front = next
			continue
		}
		if _, found := ce.replayMap[ref.key]; !found {
			front = next
			continue
		}
		delete(ce.replayMap, ref.key)
		s.totalEntries--
		if len(ce.replayMap) == 0 {
			delete(s.entries, ref.client)
		}
		return
	}
}
