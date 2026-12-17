package client

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// Cache for service tickets held by the client.
type Cache struct {
	Entries map[string]CacheEntry
	mux     sync.RWMutex
}

// CacheEntry holds details for a cache entry.
type CacheEntry struct {
	SPN          string
	UserName     types.PrincipalName `json:"-"`
	UserRealm    string              `json:"-"`
	Ticket       messages.Ticket     `json:"-"`
	AuthTime     time.Time
	StartTime    time.Time
	EndTime      time.Time
	RenewTill    time.Time
	SessionKey   types.EncryptionKey            `json:"-"`
	TicketFlags  asn1.BitString                 `json:"-"`
	Addresses    []types.HostAddress            `json:"-"`
	AuthData     []types.AuthorizationDataEntry `json:"-"`
	IsSKey       bool                           `json:"-"`
	SecondTicket []byte                         `json:"-"`
}

// S4UTicketInfo exposes an impersonated ticket and its KDC-issued metadata.
type S4UTicketInfo struct {
	Ticket      messages.Ticket
	SessionKey  types.EncryptionKey
	Forwardable bool
	EndTime     time.Time
}

// NewCache creates a new client ticket cache instance.
func NewCache() *Cache {
	return &Cache{
		Entries: map[string]CacheEntry{},
		mux:     sync.RWMutex{},
	}
}

// JSON returns information about the cached service tickets in a JSON format.
func (c *Cache) JSON() (string, error) {
	c.mux.RLock()
	keys := make([]string, 0, len(c.Entries))
	for k := range c.Entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	es := make([]CacheEntry, len(keys))
	for i, k := range keys {
		es[i] = c.Entries[k]
	}
	c.mux.RUnlock()
	if len(es) == 0 {
		es = nil // Encode an empty cache as JSON null, not [].
	}
	b, err := json.MarshalIndent(&es, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode service ticket cache as JSON: %w", err)
	}
	return string(b), nil
}

// RemoveEntry removes the cache entry for the defined SPN.
func (c *Cache) RemoveEntry(spn string) {
	c.mux.Lock()
	defer c.mux.Unlock()
	delete(c.Entries, spn)
}

// getEntry returns a cache entry that matches the SPN with cloned key slices
// so concurrent cache eviction or Clear cannot race with the caller.
func (c *Cache) getEntry(spn string) (CacheEntry, bool) {
	c.mux.RLock()
	defer c.mux.RUnlock()
	e, ok := c.Entries[spn]
	if !ok {
		return e, false
	}
	e.SessionKey.KeyValue = bytes.Clone(e.SessionKey.KeyValue)
	e.Ticket.DecryptedEncPart.Key.KeyValue = bytes.Clone(e.Ticket.DecryptedEncPart.Key.KeyValue)
	return e, true
}

const maxServiceCacheEntries = 4096

// addEntry adds a ticket to the cache.
func (c *Cache) addEntry(
	tkt messages.Ticket, authTime, startTime, endTime, renewTill time.Time, sessionKey types.EncryptionKey,
) CacheEntry {
	return c.addEntryWithDetails(
		tkt, authTime, startTime, endTime, renewTill, sessionKey, types.NewKrbFlags(), nil, nil, false, nil,
	)
}

func (c *Cache) addEntryWithDetails(
	tkt messages.Ticket, authTime, startTime, endTime, renewTill time.Time,
	sessionKey types.EncryptionKey, ticketFlags asn1.BitString, addresses []types.HostAddress,
	authData []types.AuthorizationDataEntry, isSKey bool, secondTicket []byte,
) CacheEntry {
	spn := tkt.SName.PrincipalNameString()
	now := time.Now().UTC()
	storedKey := sessionKey
	storedKey.KeyValue = bytes.Clone(sessionKey.KeyValue)
	storedTkt := tkt
	storedTkt.DecryptedEncPart.Key.KeyValue = bytes.Clone(tkt.DecryptedEncPart.Key.KeyValue)

	c.mux.Lock()
	defer c.mux.Unlock()
	if _, exists := c.Entries[spn]; !exists && len(c.Entries) >= maxServiceCacheEntries {
		c.evictLocked(now, maxServiceCacheEntries)
	}
	var userName types.PrincipalName
	entry := CacheEntry{
		SPN:          spn,
		UserName:     userName,
		UserRealm:    "",
		Ticket:       storedTkt,
		AuthTime:     authTime,
		StartTime:    startTime,
		EndTime:      endTime,
		RenewTill:    renewTill,
		SessionKey:   storedKey,
		TicketFlags:  ticketFlags,
		Addresses:    append([]types.HostAddress(nil), addresses...),
		AuthData:     append([]types.AuthorizationDataEntry(nil), authData...),
		IsSKey:       isSKey,
		SecondTicket: append([]byte(nil), secondTicket...),
	}
	c.Entries[spn] = entry
	entry.SessionKey.KeyValue = bytes.Clone(entry.SessionKey.KeyValue)
	entry.Ticket.DecryptedEncPart.Key.KeyValue = bytes.Clone(entry.Ticket.DecryptedEncPart.Key.KeyValue)
	return entry
}

// clear deletes all the cache entries and zeroes their cached session keys.
func (c *Cache) clear() {
	c.mux.Lock()
	defer c.mux.Unlock()
	for k, entry := range c.Entries {
		entry.SessionKey.Clear()
		entry.Ticket.DecryptedEncPart.Key.Clear()
		delete(c.Entries, k)
	}
}

// GetCachedTicket returns a ticket from the cache for the SPN.
// Only a ticket that is currently valid will be returned.
func (cl *Client) GetCachedTicket(spn string) (messages.Ticket, types.EncryptionKey, bool) {
	return cl.getCachedTicketContext(context.Background(), spn)
}

func (cl *Client) getCachedTicketContext(ctx context.Context, spn string) (messages.Ticket, types.EncryptionKey, bool) {
	var tkt messages.Ticket
	var key types.EncryptionKey
	e, ok := cl.cache.getEntry(spn)
	if !ok {
		return tkt, key, false
	}
	now := time.Now().UTC()
	if now.After(e.StartTime) && now.Before(e.EndTime) {
		cl.LogAttrs(ctx, slog.LevelInfo, "ticket received from cache", slog.String("spn", spn))
		return e.Ticket, e.SessionKey, true
	}
	if now.Before(e.RenewTill) {
		renewed, rerr := cl.renewTicketContext(ctx, e)
		if rerr != nil {
			return e.Ticket, e.SessionKey, false
		}
		return renewed.Ticket, renewed.SessionKey, true
	}
	if !now.Before(e.EndTime) {
		cl.cache.evictExpiredEntry(spn, now)
	}
	return tkt, key, false
}

// CachedTicketEndTime returns the expiration time of a cached service ticket
// for spn, if present.
func (cl *Client) CachedTicketEndTime(spn string) (time.Time, bool) {
	if cl == nil || cl.cache == nil {
		return time.Time{}, false
	}
	e, ok := cl.cache.getEntry(spn)
	if !ok || e.EndTime.IsZero() {
		return time.Time{}, false
	}
	return e.EndTime, true
}

// GetCachedServiceTicketForUser returns a valid S4U ticket for a user and SPN.
func (cl *Client) GetCachedServiceTicketForUser(
	user types.PrincipalName, userRealm, spn string,
) (messages.Ticket, types.EncryptionKey, bool) {
	info, ok := cl.GetCachedServiceTicketForUserInfo(user, userRealm, spn)
	if ok {
		return info.Ticket, info.SessionKey, true
	}
	var ticket messages.Ticket
	var key types.EncryptionKey
	return ticket, key, false
}

const maxS4UCacheEntries = 4096

// GetCachedServiceTicketForUserInfo returns a valid S4U ticket with its
// forwardable state and expiry.
func (cl *Client) GetCachedServiceTicketForUserInfo(
	user types.PrincipalName, userRealm, spn string,
) (S4UTicketInfo, bool) {
	key := s4uCacheKey(user, userRealm, spn)
	entry, ok := cl.s4uCache.getEntry(key)
	if !ok {
		return S4UTicketInfo{}, false
	}
	now := time.Now().UTC()
	if now.After(entry.StartTime) && now.Before(entry.EndTime) {
		cl.LogAttrs(
			context.Background(),
			slog.LevelInfo,
			"S4U ticket received from cache",
			slog.String("spn", spn),
			slog.String("user", user.PrincipalNameString()),
			slog.String("user_realm", userRealm),
		)
		forwardable := len(entry.TicketFlags.Bytes) > flags.Forwardable/8 &&
			types.IsFlagSet(&entry.TicketFlags, flags.Forwardable)
		return S4UTicketInfo{
			Ticket:      entry.Ticket,
			SessionKey:  entry.SessionKey,
			Forwardable: forwardable,
			EndTime:     entry.EndTime,
		}, true
	}
	if !now.Before(entry.EndTime) {
		cl.s4uCache.evictExpiredEntry(key, now)
	}
	return S4UTicketInfo{}, false
}

func (c *Cache) evictExpiredEntry(key string, now time.Time) {
	c.mux.Lock()
	defer c.mux.Unlock()
	if entry, ok := c.Entries[key]; ok && !now.Before(entry.EndTime) {
		entry.SessionKey.Clear()
		entry.Ticket.DecryptedEncPart.Key.Clear()
		delete(c.Entries, key)
	}
}

func s4uCacheKey(user types.PrincipalName, userRealm, spn string) string {
	return strings.ToUpper(userRealm) + "\x00" + user.PrincipalNameString() + "\x00" + spn
}

func (cl *Client) addS4UCacheEntry(user types.PrincipalName, userRealm, spn string, tgsRep messages.TGSRep) {
	part := tgsRep.DecryptedEncPart
	key := s4uCacheKey(user, userRealm, spn)
	now := time.Now().UTC()
	storedKey := part.Key
	storedKey.KeyValue = bytes.Clone(part.Key.KeyValue)
	storedTkt := tgsRep.Ticket
	storedTkt.DecryptedEncPart.Key.KeyValue = bytes.Clone(tgsRep.Ticket.DecryptedEncPart.Key.KeyValue)

	cl.s4uCache.mux.Lock()
	defer cl.s4uCache.mux.Unlock()
	if _, exists := cl.s4uCache.Entries[key]; !exists && len(cl.s4uCache.Entries) >= maxS4UCacheEntries {
		cl.s4uCache.evictLocked(now, maxS4UCacheEntries)
	}
	cl.s4uCache.Entries[key] = CacheEntry{
		SPN:          spn,
		UserName:     user,
		UserRealm:    userRealm,
		Ticket:       storedTkt,
		AuthTime:     part.AuthTime,
		StartTime:    part.StartTime,
		EndTime:      part.EndTime,
		RenewTill:    part.RenewTill,
		SessionKey:   storedKey,
		TicketFlags:  part.Flags,
		Addresses:    append([]types.HostAddress(nil), part.CAddr...),
		AuthData:     nil,
		IsSKey:       false,
		SecondTicket: nil,
	}
}

func (c *Cache) evictLocked(now time.Time, maxEntries int) {
	var oldestKey string
	var oldestEnd time.Time
	hasOldest := false
	for k, entry := range c.Entries {
		if !now.Before(entry.EndTime) {
			entry.SessionKey.Clear()
			entry.Ticket.DecryptedEncPart.Key.Clear()
			delete(c.Entries, k)
			continue
		}
		if !hasOldest || entry.EndTime.Before(oldestEnd) {
			oldestKey = k
			oldestEnd = entry.EndTime
			hasOldest = true
		}
	}
	if len(c.Entries) >= maxEntries && hasOldest {
		entry := c.Entries[oldestKey]
		entry.SessionKey.Clear()
		entry.Ticket.DecryptedEncPart.Key.Clear()
		delete(c.Entries, oldestKey)
	}
}

func (cl *Client) s4uIdentityForTicket(ticket messages.Ticket) (types.PrincipalName, string, bool) {
	cl.s4uCache.mux.RLock()
	defer cl.s4uCache.mux.RUnlock()
	for _, entry := range cl.s4uCache.Entries {
		if ticketsEqual(entry.Ticket, ticket) {
			return entry.UserName, entry.UserRealm, true
		}
	}
	var user types.PrincipalName
	return user, "", false
}

func ticketsEqual(left, right messages.Ticket) bool {
	if left.TktVNO != right.TktVNO || !types.RealmEqual(left.Realm, right.Realm) || !left.SName.Equal(right.SName) {
		return false
	}
	return left.EncPart.EType == right.EncPart.EType &&
		left.EncPart.KVNO == right.EncPart.KVNO &&
		string(left.EncPart.Cipher) == string(right.EncPart.Cipher)
}

func (cl *Client) renewTicketContext(ctx context.Context, e CacheEntry) (CacheEntry, error) {
	spn := e.Ticket.SName
	_, _, err := cl.TGSREQGenerateAndExchangeContext(ctx, spn, e.Ticket.Realm, e.Ticket, e.SessionKey, true)
	if err != nil {
		return e, err
	}
	e, ok := cl.cache.getEntry(e.Ticket.SName.PrincipalNameString())
	if !ok {
		return e, errors.New("ticket was not added to cache")
	}
	cl.LogAttrs(
		ctx,
		slog.LevelInfo,
		"ticket renewed",
		slog.String("spn", spn.PrincipalNameString()),
		slog.Time("end_time", e.EndTime),
	)
	return e, nil
}
