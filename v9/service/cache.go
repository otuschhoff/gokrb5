// Package service provides server side integrations for Kerberos authentication.
package service

import (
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
	mux          sync.RWMutex
	maxEntries   int
	totalEntries int
	stopCh       chan struct{}
	doneCh       chan struct{}
	closeOnce    sync.Once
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
	for ke, ce := range c.entries {
		for k, e := range ce.replayMap {
			if time.Now().UTC().Sub(e.presentedTime) > d {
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
	c.addEntryLocked(sname, a)
	return false
}

func (c *Cache) addEntryLocked(sname types.PrincipalName, a types.Authenticator) {
	if c.entries == nil {
		c.entries = make(map[replayCacheClient]clientEntries)
	}
	client, key := replayCacheKeys(sname, a)
	ce, clientExists := c.entries[client]
	_, keyExists := ce.replayMap[key]
	if !keyExists && c.maxEntries > 0 && c.totalEntries >= c.maxEntries {
		c.evictOldestLocked()
		ce, clientExists = c.entries[client]
	}
	if clientExists {
		ce.replayMap[key] = replayCacheEntry{
			presentedTime: time.Now().UTC(),
		}
		ce.seqNumber = a.SeqNumber
		ce.subKey = a.SubKey
		c.entries[client] = ce
	} else {
		c.entries[client] = clientEntries{
			replayMap: map[replayCacheKey]replayCacheEntry{
				key: {
					presentedTime: time.Now().UTC(),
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
	var (
		oldestClient replayCacheClient
		oldestKey    replayCacheKey
		oldestTime   time.Time
		found        bool
	)
	for cl, ce := range c.entries {
		for k, entry := range ce.replayMap {
			if !found || entry.presentedTime.Before(oldestTime) {
				oldestClient, oldestKey, oldestTime, found = cl, k, entry.presentedTime, true
			}
		}
	}
	if !found {
		return
	}
	ce := c.entries[oldestClient]
	delete(ce.replayMap, oldestKey)
	c.totalEntries--
	if len(ce.replayMap) == 0 {
		ce.subKey.Clear()
		delete(c.entries, oldestClient)
	}
}
