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

// Cache is an in-memory [ReplayStore] tracking authenticators keyed by client
// principal, realm, service principal, and authenticator timestamp.
type Cache struct {
	entries      map[replayCacheClient]clientEntries
	order        *list.List
	mux          sync.RWMutex
	maxEntries   int
	totalEntries int
	stopCh       chan struct{}
	doneCh       chan struct{}
	closeOnce    sync.Once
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
	seqNumber int64
	subKey    types.EncryptionKey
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

// NewReplayCache creates a [Cache] and starts a periodic cleanup goroutine
// with interval d when d > 0. Call [Cache.Close] to stop the cleanup goroutine.
func NewReplayCache(d time.Duration) *Cache {
	return NewReplayCacheWithLimit(d, 0)
}

// NewReplayCacheWithLimit creates a [Cache] bounded to at most maxEntries
// tracked authenticators (evicting the oldest entry when full). When
// maxEntries <= 0, the cache size is unbounded.
func NewReplayCacheWithLimit(d time.Duration, maxEntries int) *Cache {
	c := &Cache{
		entries:    make(map[replayCacheClient]clientEntries),
		maxEntries: maxEntries,
	}
	if d > 0 {
		c.stopCh = make(chan struct{})
		c.doneCh = make(chan struct{})
		go c.cleanupLoop(d)
	}
	return c
}

func (c *Cache) cleanupLoop(d time.Duration) {
	defer close(c.doneCh)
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
	c.mux.Lock()
	defer c.mux.Unlock()
	c.addEntryLocked(sname, a)
}

// ClearOldEntries clears entries from the Cache that are older than the duration provided.
func (c *Cache) ClearOldEntries(d time.Duration) {
	c.mux.Lock()
	defer c.mux.Unlock()
	now := time.Now().UTC()
	if c.order != nil {
		c.clearOrderedEntriesLocked(now, d)
		return
	}
	c.clearUnorderedEntriesLocked(now, d)
}

func (c *Cache) clearOrderedEntriesLocked(now time.Time, d time.Duration) {
	for front := c.order.Front(); front != nil; {
		next := front.Next()
		if !c.pruneOrderedElementLocked(front, now, d) {
			break
		}
		front = next
	}
}

func (c *Cache) pruneOrderedElementLocked(elem *list.Element, now time.Time, d time.Duration) bool {
	ref, ok := elem.Value.(replayOrderEntry)
	if !ok {
		c.order.Remove(elem)
		return true
	}
	ce, exists := c.entries[ref.client]
	entry, keyExists := ce.replayMap[ref.key]
	if !exists || !keyExists {
		c.order.Remove(elem)
		return true
	}
	if now.Sub(entry.presentedTime) <= d {
		return false
	}
	c.order.Remove(elem)
	c.removeReplayKeyLocked(ref.client, ref.key)
	return true
}

func (c *Cache) clearUnorderedEntriesLocked(now time.Time, d time.Duration) {
	for ke, ce := range c.entries {
		for k, e := range ce.replayMap {
			if now.Sub(e.presentedTime) > d {
				delete(ce.replayMap, k)
				c.totalEntries--
			}
		}
		if len(ce.replayMap) == 0 {
			ce.subKey.Clear()
			delete(c.entries, ke)
		}
	}
}

func (c *Cache) removeReplayKeyLocked(client replayCacheClient, key replayCacheKey) {
	ce, exists := c.entries[client]
	if !exists {
		return
	}
	if _, found := ce.replayMap[key]; !found {
		return
	}
	delete(ce.replayMap, key)
	c.totalEntries--
	if len(ce.replayMap) == 0 {
		ce.subKey.Clear()
		delete(c.entries, client)
	}
}

// IsReplay reports whether the authenticator is already tracked and records it if not.
func (c *Cache) IsReplay(sname types.PrincipalName, a types.Authenticator) bool {
	c.mux.Lock()
	defer c.mux.Unlock()
	client, key := replayCacheKeys(sname, a)
	if ce, ok := c.entries[client]; ok {
		if _, found := ce.replayMap[key]; found {
			return true
		}
	}
	c.addEntryWithKeysLocked(client, key, a)
	return false
}

func (c *Cache) addEntryLocked(sname types.PrincipalName, a types.Authenticator) {
	client, key := replayCacheKeys(sname, a)
	c.addEntryWithKeysLocked(client, key, a)
}

func (c *Cache) addEntryWithKeysLocked(client replayCacheClient, key replayCacheKey, a types.Authenticator) {
	if c.entries == nil {
		c.entries = make(map[replayCacheClient]clientEntries)
	}
	if c.order == nil {
		c.order = list.New()
	}
	ce, clientExists := c.entries[client]
	existing, keyExists := ce.replayMap[key]
	if !keyExists && c.maxEntries > 0 && c.totalEntries >= c.maxEntries {
		c.evictOldestLocked()
		ce, clientExists = c.entries[client]
	}
	now := time.Now().UTC()
	var elem *list.Element
	if keyExists && existing.elem != nil {
		c.order.MoveToBack(existing.elem)
		elem = existing.elem
	} else {
		elem = c.order.PushBack(replayOrderEntry{client: client, key: key})
	}
	if clientExists {
		ce.replayMap[key] = replayCacheEntry{
			presentedTime: now,
			elem:          elem,
		}
		ce.seqNumber = a.SeqNumber
		ce.subKey = a.SubKey
		c.entries[client] = ce
	} else {
		c.entries[client] = clientEntries{
			replayMap: map[replayCacheKey]replayCacheEntry{
				key: {
					presentedTime: now,
					elem:          elem,
				},
			},
			seqNumber: a.SeqNumber,
			subKey:    a.SubKey,
		}
	}
	if !keyExists {
		c.totalEntries++
	}
}

func (c *Cache) evictOldestLocked() {
	if c.order == nil {
		return
	}
	for front := c.order.Front(); front != nil; {
		next := front.Next()
		c.order.Remove(front)
		ref, ok := front.Value.(replayOrderEntry)
		if !ok {
			front = next
			continue
		}
		ce, exists := c.entries[ref.client]
		if !exists {
			front = next
			continue
		}
		if _, found := ce.replayMap[ref.key]; !found {
			front = next
			continue
		}
		delete(ce.replayMap, ref.key)
		c.totalEntries--
		if len(ce.replayMap) == 0 {
			ce.subKey.Clear()
			delete(c.entries, ref.client)
		}
		return
	}
}
