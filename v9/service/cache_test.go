package service

import (
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestReplayCacheTracksDistinctTimestamps(t *testing.T) {
	var cache Cache
	name := types.NewPrincipalName(1, "user")
	service := types.NewPrincipalName(2, "HTTP/host")
	authenticator := replayTestAuthenticator(name, time.Now().UTC())
	cache.AddEntry(service, authenticator)
	authenticator.Cusec = 1
	cache.AddEntry(service, authenticator)
	entry, ok := cache.entries[replayCacheClient{name: encodePrincipalKey([]string{"user"}), realm: ""}]
	if !ok || len(entry.replayMap) != 2 {
		t.Fatalf("updated cache entry = %+v, found %v", entry, ok)
	}
}

func TestNewReplayCacheDefaultsBounded(t *testing.T) {
	rc := NewReplayCache(0)
	if rc.maxEntries != defaultReplayCacheMaxEntries {
		t.Fatalf("default maxEntries = %d, want %d", rc.maxEntries, defaultReplayCacheMaxEntries)
	}
}

func TestReplayCacheSeparatesServicesAndRealms(t *testing.T) {
	var cache Cache
	authenticator := replayTestAuthenticator(types.NewPrincipalName(1, "user"), time.Now().UTC())
	authenticator.CRealm = "FIRST.EXAMPLE"
	first := types.NewPrincipalName(2, "HTTP/first")
	second := types.NewPrincipalName(2, "HTTP/second")
	if cache.IsReplay(first, authenticator) || cache.IsReplay(second, authenticator) {
		t.Fatal("distinct services were treated as replays")
	}
	if !cache.IsReplay(first, authenticator) || !cache.IsReplay(second, authenticator) {
		t.Fatal("a second service evicted the first service's replay record")
	}
	authenticator.CRealm = "SECOND.EXAMPLE"
	if cache.IsReplay(first, authenticator) {
		t.Fatal("distinct client realms were treated as replays")
	}
	if !cache.IsReplay(first, authenticator) {
		t.Fatal("the second realm's replay record was not retained")
	}
}

func TestReplayCachePrincipalComponentsAndTimeIdentity(t *testing.T) {
	var cache Cache
	authenticator := replayTestAuthenticator(types.NewPrincipalName(1, "user"), time.Now().UTC())
	first := types.PrincipalName{NameType: 0, NameString: []string{testHTTPService, "a/b"}}
	second := types.PrincipalName{NameType: 0, NameString: []string{"HTTP/a", "b"}}
	if cache.IsReplay(first, authenticator) || cache.IsReplay(second, authenticator) {
		t.Fatal("distinct service name components were treated as replays")
	}
	authenticator.CTime = authenticator.CTime.In(time.FixedZone("test", 3600))
	if !cache.IsReplay(first, authenticator) || !cache.IsReplay(second, authenticator) {
		t.Fatal("equivalent timestamp locations changed replay identity")
	}
	authenticator.CName = types.PrincipalName{NameType: 0, NameString: []string{"a/b"}}
	if cache.IsReplay(first, authenticator) {
		t.Fatal("a new client name was treated as a replay")
	}
	authenticator.CName = types.PrincipalName{NameType: 0, NameString: []string{"a", "b"}}
	if cache.IsReplay(first, authenticator) {
		t.Fatal("distinct client name components were treated as replays")
	}
}

func TestReplayCacheConcurrentDistinctUpdates(t *testing.T) {
	const workers = 32
	var cache Cache
	now := time.Now().UTC()
	name := types.NewPrincipalName(1, "user")
	service := types.NewPrincipalName(2, "HTTP/host")
	var workersDone sync.WaitGroup
	for index := range workers {
		workersDone.Go(func() {
			authenticator := replayTestAuthenticator(name, now)
			authenticator.Cusec = index
			cache.AddEntry(service, authenticator)
			cache.ClearOldEntries(time.Hour)
		})
	}
	workersDone.Wait()
	entry := cache.entries[replayCacheClient{name: encodePrincipalKey([]string{"user"}), realm: ""}]
	if len(entry.replayMap) != workers {
		t.Fatalf("retained %d replay records, want %d", len(entry.replayMap), workers)
	}
}

func TestReplayCacheConcurrentCheckAndInsert(t *testing.T) {
	const workers = 32
	var cache Cache
	name := types.NewPrincipalName(1, "user")
	service := types.NewPrincipalName(2, "HTTP/host")
	authenticator := replayTestAuthenticator(name, time.Now().UTC())
	start := make(chan struct{})
	results := make(chan bool, workers)
	var workersDone sync.WaitGroup
	for range workers {
		workersDone.Go(func() {
			<-start
			results <- cache.IsReplay(service, authenticator)
		})
	}

	close(start)
	workersDone.Wait()
	close(results)
	accepted := 0
	for replay := range results {
		if !replay {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d identical concurrent authenticators, want 1", accepted)
	}
}

func TestNewReplayCacheCloseStopsCleanup(t *testing.T) {
	rc := NewReplayCache(5 * time.Millisecond)
	name := types.NewPrincipalName(1, "user")
	svc := types.NewPrincipalName(2, "HTTP/host")
	auth := replayTestAuthenticator(name, time.Now().UTC())
	if rc.IsReplay(svc, auth) {
		t.Fatal("first presentation marked as replay")
	}
	if !rc.IsReplay(svc, auth) {
		t.Fatal("second presentation not marked as replay")
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	// Closing twice must be idempotent and non-blocking.
	if err := rc.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}

func TestNewReplayCacheWithLimitEvictsOldest(t *testing.T) {
	rc := NewReplayCacheWithLimit(0, 2)
	svc := types.NewPrincipalName(2, "HTTP/host")
	now := time.Now().UTC()

	a1 := replayTestAuthenticator(types.NewPrincipalName(1, "user1"), now)
	a2 := replayTestAuthenticator(types.NewPrincipalName(1, "user2"), now.Add(time.Millisecond))
	a3 := replayTestAuthenticator(types.NewPrincipalName(1, "user3"), now.Add(2*time.Millisecond))

	if rc.IsReplay(svc, a1) || rc.IsReplay(svc, a2) || rc.IsReplay(svc, a3) {
		t.Fatal("distinct authenticators should not be marked as replays")
	}
	if rc.totalEntries != 2 {
		t.Fatalf("totalEntries = %d, want 2", rc.totalEntries)
	}
	if !rc.IsReplay(svc, a2) || !rc.IsReplay(svc, a3) {
		t.Fatal("most recent authenticators were evicted prematurely")
	}
}

func BenchmarkReplayCacheIsReplay(b *testing.B) {
	rc := NewReplayCacheWithLimit(0, 65536)
	svc := types.NewPrincipalName(2, "HTTP/server.example.com")
	auth := replayTestAuthenticator(types.NewPrincipalName(1, "alice"), time.Now().UTC())
	auth.CRealm = "EXAMPLE.COM"
	rc.IsReplay(svc, auth)

	b.ReportAllocs()
	for b.Loop() {
		if !rc.IsReplay(svc, auth) {
			b.Fatal("expected replay hit")
		}
	}
}

func replayTestAuthenticator(name types.PrincipalName, timestamp time.Time) types.Authenticator {
	var authenticator types.Authenticator
	authenticator.CName = name
	authenticator.CTime = timestamp
	return authenticator
}
