package credentials

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func sampleTestCCache(user, realm string) *CCache {
	princ := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, user)
	c := NewCCache(princ, realm)
	c.SetKDCTimeOffset(3 * time.Second)
	now := time.Unix(1700000000, 0).UTC()
	c.AddCredential(&Credential{
		Client: Principal{Realm: realm, PrincipalName: princ},
		Server: Principal{
			Realm:         realm,
			PrincipalName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+realm),
		},
		Key: types.EncryptionKey{
			KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
			KeyValue: make([]byte, 32),
		},
		AuthTime:    now,
		StartTime:   now,
		EndTime:     now.Add(10 * time.Hour),
		RenewTill:   now.Add(24 * time.Hour),
		TicketFlags: types.NewKrbFlags(),
		Ticket:      []byte("sample-tgt-ticket"),
	})
	_ = c.SetConfig("fast_avail", "krbtgt/"+realm+"@"+realm, "yes")
	return c
}

func TestMemoryCCacheBackendLifecycle(t *testing.T) {
	t.Parallel()

	name := "MEMORY:test-lifecycle-" + t.Name()
	t.Cleanup(func() { _ = DestroyCCache(name) })

	_, err := LoadCCache(name)
	require.ErrorIs(t, err, fs.ErrNotExist)

	orig := sampleTestCCache("alice", "EXAMPLE.COM")
	require.NoError(t, orig.WriteFile(name))
	assert.Equal(t, name, orig.Path)

	loaded, err := LoadCCache(name)
	require.NoError(t, err)
	assert.Equal(t, name, loaded.Path)
	assert.Equal(t, "alice", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())
	assert.Equal(t, "EXAMPLE.COM", loaded.DefaultPrincipal.Realm)
	require.Len(t, loaded.Credentials, 2)
	val, ok := loaded.GetConfig("fast_avail", "krbtgt/EXAMPLE.COM@EXAMPLE.COM")
	assert.True(t, ok)
	assert.Equal(t, "yes", val)

	// Mutating loaded must not corrupt the stored copy.
	loaded.DefaultPrincipal.Realm = "MUTATED"
	reloaded, err := LoadCCache(name)
	require.NoError(t, err)
	assert.Equal(t, "EXAMPLE.COM", reloaded.DefaultPrincipal.Realm)

	listed, err := ListCCaches(name)
	require.NoError(t, err)
	assert.Contains(t, listed, name)

	require.NoError(t, DestroyCCache(name))
	_, err = LoadCCache(name)
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.ErrorIs(t, DestroyCCache(name), fs.ErrNotExist)
}

func TestDirCCacheBackendLifecycle(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "krb5cc")
	dirName := "DIR:" + dir

	_, err := LoadCCache(dirName)
	require.ErrorIs(t, err, fs.ErrNotExist)

	// Writing to DIR:/path creates directory, subsidiary tkt* file, and primary file.
	alice := sampleTestCCache("alice", "EXAMPLE.COM")
	require.NoError(t, alice.WriteFile(dirName))
	assert.Contains(t, alice.Path, "DIR::"+dir)

	loaded, err := LoadCCache(dirName)
	require.NoError(t, err)
	assert.Equal(t, "alice", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())
	assert.Equal(t, alice.Path, loaded.Path)

	// Add a second subsidiary cache and switch primary to it.
	bobSub := "DIR::" + filepath.Join(dir, "tkt_bob")
	bob := sampleTestCCache("bob", "EXAMPLE.ORG")
	require.NoError(t, bob.WriteFile(bobSub))
	assert.Equal(t, bobSub, bob.Path)

	// Primary is still alice until switched.
	loaded, err = LoadCCache(dirName)
	require.NoError(t, err)
	assert.Equal(t, "alice", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())

	// List returns primary first, followed by other subsidiary caches.
	listed, err := ListCCaches(dirName)
	require.NoError(t, err)
	require.Len(t, listed, 2)
	assert.Equal(t, alice.Path, listed[0])
	assert.Equal(t, bobSub, listed[1])

	// Switch primary to bob.
	require.NoError(t, SwitchDirPrimary(dirName, bobSub))
	loaded, err = LoadCCache(dirName)
	require.NoError(t, err)
	assert.Equal(t, "bob", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())

	// Direct subsidiary load still reads alice.
	loadedAlice, err := LoadCCache(alice.Path)
	require.NoError(t, err)
	assert.Equal(t, "alice", loadedAlice.DefaultPrincipal.PrincipalName.PrincipalNameString())

	// Destroying DIR:/path removes the current primary subsidiary cache (bob).
	require.NoError(t, DestroyCCache(dirName))
	_, err = LoadCCache(bobSub)
	require.ErrorIs(t, err, fs.ErrNotExist)

	// Reject path traversal in primary file.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "primary"), []byte("../escape\n"), 0o600))
	_, err = LoadCCache(dirName)
	require.ErrorIs(t, err, ErrInvalidCCachePath)
}

func TestCCacheContextCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := LoadCCacheContext(ctx, "MEMORY:ctx-test")
	require.ErrorIs(t, err, context.Canceled)

	err = WriteCCacheContext(ctx, "MEMORY:ctx-test", new(CCache))
	require.ErrorIs(t, err, context.Canceled)

	err = DestroyCCacheContext(ctx, "MEMORY:ctx-test")
	require.ErrorIs(t, err, context.Canceled)

	_, err = ListCCachesContext(ctx, "MEMORY:ctx-test")
	require.ErrorIs(t, err, context.Canceled)

	bg := context.Background()
	memName := "MEMORY:ctx-roundtrip"
	cache := NewCCache(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), "EXAMPLE.COM")
	require.NoError(t, WriteCCacheContext(bg, memName, cache))
	loaded, err := LoadCCacheContext(bg, memName)
	require.NoError(t, err)
	assert.Equal(t, "alice", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())
	listed, err := ListCCachesContext(bg, memName)
	require.NoError(t, err)
	assert.Contains(t, listed, memName)
	require.NoError(t, DestroyCCacheContext(bg, memName))
}

// fakeKeyringOps is an in-memory simulation of Linux kernel keyctl for deterministic unit tests.
type fakeKeyringOps struct {
	mu       sync.Mutex
	nextID   int
	anchors  map[string]int
	keys     map[int]*fakeKey
	children map[int][]int
}

type fakeKey struct {
	id          int
	keyType     string
	description string
	payload     []byte
}

func newFakeKeyringOps() *fakeKeyringOps {
	ops := &fakeKeyringOps{
		nextID:   100,
		anchors:  make(map[string]int),
		keys:     make(map[int]*fakeKey),
		children: make(map[int][]int),
	}
	for _, anchor := range []keyringAnchor{
		keyringAnchorThread, keyringAnchorProcess, keyringAnchorSession, keyringAnchorUser,
	} {
		id := ops.nextID
		ops.nextID++
		ops.anchors[string(anchor)] = id
		ops.keys[id] = &fakeKey{id: id, keyType: keyringTypeKeyring, description: string(anchor)}
	}
	return ops
}

func (f *fakeKeyringOps) anchorID(anchor keyringAnchor, uid int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := string(anchor)
	if anchor == keyringAnchorPersistent {
		key = fmt.Sprintf("persistent:%d", uid)
		if id, ok := f.anchors[key]; ok {
			return id, nil
		}
		id := f.nextID
		f.nextID++
		f.anchors[key] = id
		f.keys[id] = &fakeKey{id: id, keyType: keyringTypeKeyring, description: key}
		return id, nil
	}
	id, ok := f.anchors[key]
	if !ok {
		return 0, fs.ErrNotExist
	}
	return id, nil
}

func (f *fakeKeyringOps) search(ringID int, keyType, description string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, cid := range f.children[ringID] {
		k := f.keys[cid]
		if k != nil && k.keyType == keyType && k.description == description {
			return cid, nil
		}
	}
	return 0, fmt.Errorf("search %s/%s: %w", keyType, description, fs.ErrNotExist)
}

func (f *fakeKeyringOps) addKey(keyType, description string, payload []byte, ringID int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Update existing key with same type+description in ringID (matching Linux add_key).
	for _, cid := range f.children[ringID] {
		k := f.keys[cid]
		if k != nil && k.keyType == keyType && k.description == description {
			k.payload = slices.Clone(payload)
			return cid, nil
		}
	}
	id := f.nextID
	f.nextID++
	f.keys[id] = &fakeKey{
		id:          id,
		keyType:     keyType,
		description: description,
		payload:     slices.Clone(payload),
	}
	f.children[ringID] = append(f.children[ringID], id)
	return id, nil
}

func (f *fakeKeyringOps) readKey(id int) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return slices.Clone(k.payload), nil
}

func (f *fakeKeyringOps) readKeyringChildren(ringID int) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.children[ringID]), nil
}

func (f *fakeKeyringOps) describe(id int) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	if !ok {
		return "", "", fs.ErrNotExist
	}
	return k.keyType, k.description, nil
}

func (f *fakeKeyringOps) unlink(id, ringID int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	kids := f.children[ringID]
	idx := slices.Index(kids, id)
	if idx < 0 {
		return fs.ErrNotExist
	}
	f.children[ringID] = slices.Delete(kids, idx, idx+1)
	return nil
}

func (f *fakeKeyringOps) clear(ringID int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.children[ringID] = nil
	return nil
}

func TestKeyringStoreLifecycle(t *testing.T) {
	t.Parallel()

	ops := newFakeKeyringOps()
	store := &keyringStore{reader: ops, writer: ops}

	t.Run("persistent collection with primary and subsidiary caches", func(t *testing.T) {
		_, err := store.load("persistent:1000")
		require.ErrorIs(t, err, fs.ErrNotExist)

		alice := sampleTestCCache("alice", "EXAMPLE.COM")
		require.NoError(t, store.write("persistent:1000", alice))
		assert.Contains(t, alice.Path, "KEYRING:persistent:1000:tkt")

		loaded, err := store.load("persistent:1000")
		require.NoError(t, err)
		assert.Equal(t, "alice", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())
		assert.Equal(t, "EXAMPLE.COM", loaded.DefaultPrincipal.Realm)
		require.Len(t, loaded.Credentials, 2)
		offset, ok := loaded.KDCTimeOffset()
		assert.True(t, ok)
		assert.Equal(t, 3*time.Second, offset)

		bob := sampleTestCCache("bob", "EXAMPLE.ORG")
		require.NoError(t, store.write("persistent:1000:bobsub", bob))
		assert.Equal(t, "KEYRING:persistent:1000:bobsub", bob.Path)

		listed, err := store.list("persistent:1000")
		require.NoError(t, err)
		require.Len(t, listed, 2)
		assert.Equal(t, alice.Path, listed[0])
		assert.Equal(t, "KEYRING:persistent:1000:bobsub", listed[1])

		require.NoError(t, store.destroy("persistent:1000"))
		_, err = store.load("persistent:1000")
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("session and legacy keyrings", func(t *testing.T) {
		c := sampleTestCCache("carol", "EXAMPLE.NET")
		require.NoError(t, store.write("session:mycoll:sub1", c))
		loaded, err := store.load("session:mycoll")
		require.NoError(t, err)
		assert.Equal(t, "carol", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())

		legacy := sampleTestCCache("dave", "LEGACY.TEST")
		require.NoError(t, store.write("legacy_cache", legacy))
		loadedLegacy, err := store.load("legacy:legacy_cache")
		require.NoError(t, err)
		assert.Equal(t, "dave", loadedLegacy.DefaultPrincipal.PrincipalName.PrincipalNameString())
		require.NoError(t, store.destroy("legacy_cache"))
		_, err = store.load("legacy_cache")
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("invalid keyring residuals fail closed", func(t *testing.T) {
		for _, bad := range []string{
			"KEYRING:",
			"KEYRING:persistent:notanumber",
			"KEYRING:unknown:foo",
			"KEYRING:session:",
			"KEYRING:legacy:",
		} {
			_, err := ParseCCacheName(bad)
			require.ErrorIs(t, err, ErrInvalidCCachePath, "input=%q", bad)
		}
	})

	t.Run("primary payload encode/decode validation", func(t *testing.T) {
		raw := encodeKeyringPrimaryPayload("tkt123")
		got, err := decodeKeyringPrimaryPayload(raw)
		require.NoError(t, err)
		assert.Equal(t, "tkt123", got)

		_, err = decodeKeyringPrimaryPayload([]byte{0, 0, 0, 2, 0, 0, 0, 1, 'a'})
		assert.Error(t, err)
		_, err = decodeKeyringPrimaryPayload([]byte{0, 0, 0})
		assert.Error(t, err)
		_, err = decodeKeyringPrimaryPayload([]byte{0, 0, 0, 1, 0, 0, 0, 99, 'a'})
		assert.Error(t, err)
	})

	t.Run("KCMError unwraps not-found codes to fs.ErrNotExist", func(t *testing.T) {
		assert.True(t, errors.Is(&KCMError{Op: kcmOpGetPrincipal, Code: krb5ErrFCCNoFile}, fs.ErrNotExist))
		assert.True(t, errors.Is(&KCMError{Op: kcmOpGetPrincipal, Code: krb5ErrCCNotFound}, fs.ErrNotExist))
		assert.False(t, errors.Is(&KCMError{Op: kcmOpGetPrincipal, Code: -1}, fs.ErrNotExist))
	})

	t.Run("nil CCache WriteFile fails closed", func(t *testing.T) {
		var nilCache *CCache
		err := nilCache.WriteFile("MEMORY:nil-test")
		require.ErrorIs(t, err, errNilCCache)
	})

	t.Run("KEYRING uses big_key for credentials larger than user key limit", func(t *testing.T) {
		big := sampleTestCCache("biguser", "EXAMPLE.COM")
		big.Credentials[0].Ticket = make([]byte, keyringUserKeyMaxSize+512)
		require.NoError(t, store.write("session:bigcoll:bigsub", big))

		loaded, err := store.load("session:bigcoll:bigsub")
		require.NoError(t, err)
		require.Len(t, loaded.Credentials, 2)
		assert.Len(t, loaded.Credentials[0].Ticket, keyringUserKeyMaxSize+512)
	})

	t.Run("DIR rejects oversized primary file", func(t *testing.T) {
		dir := t.TempDir()
		oversized := make([]byte, maxDirPrimarySize+16)
		for i := range oversized {
			oversized[i] = 'a'
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, dirPrimaryFilename), oversized, 0o600))
		_, err := LoadCCache("DIR:" + dir)
		require.ErrorIs(t, err, ErrInvalidCCachePath)
	})
}

func TestCCacheBackendEdgeCasesAndCoverage(t *testing.T) {
	t.Parallel()

	t.Run("ValidateCCacheFilePath and error formatting", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateCCacheFilePath(filepath.Join(t.TempDir(), "ccache")))
		require.ErrorIs(t, ValidateCCacheFilePath("relative/path"), ErrInvalidCCachePath)

		tokErr := &UnexpandableCCacheTokenError{Token: "%{username}", Reason: "unavailable", Source: CCacheSourceEnv}
		assert.Contains(t, tokErr.Error(), "%{username}")
		kcmErr := &KCMError{Op: kcmOpGetPrincipal, Code: -1}
		assert.Contains(t, kcmErr.Error(), "KCM op 8")
		cfgErr := &ConfigResolutionError{Kind: ErrConfigMalformed}
		assert.Equal(t, ErrConfigMalformed.Error(), cfgErr.Error())
		assert.ErrorIs(t, cfgErr, ErrConfigMalformed)
	})

	t.Run("FILE and DIR ListCCaches, DestroyCCache, and SwitchDirPrimary branches", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		filePath := filepath.Join(dir, "single.ccache")
		listed, err := ListCCaches("FILE:" + filePath)
		require.NoError(t, err)
		assert.Empty(t, listed)

		c := sampleTestCCache("alice", "EXAMPLE.COM")
		require.NoError(t, c.WriteFile("FILE:"+filePath))
		listed, err = ListCCaches("FILE:" + filePath)
		require.NoError(t, err)
		assert.Equal(t, []string{"FILE:" + filePath}, listed)
		require.NoError(t, DestroyCCache("FILE:"+filePath))
		require.ErrorIs(t, DestroyCCache("FILE:"+filePath), fs.ErrNotExist)

		// DIR subsidiary list (missing then present) and destroy.
		dirColl := filepath.Join(dir, "dircoll")
		subPath := filepath.Join(dirColl, "tkt_sub1")
		subName := "DIR::" + subPath
		listed, err = ListCCaches(subName)
		require.NoError(t, err)
		assert.Empty(t, listed)
		listed, err = ListCCaches("DIR:" + dirColl)
		require.NoError(t, err)
		assert.Empty(t, listed)

		require.NoError(t, c.WriteFile(subName))
		listed, err = ListCCaches(subName)
		require.NoError(t, err)
		assert.Equal(t, []string{subName}, listed)
		require.NoError(t, DestroyCCache(subName))
		require.ErrorIs(t, DestroyCCache(subName), fs.ErrNotExist)

		// SwitchDirPrimary validation branches.
		require.ErrorIs(t, SwitchDirPrimary("FILE:"+filePath, "tkt1"), ErrInvalidCCachePath)
		require.ErrorIs(t, SwitchDirPrimary("DIR:"+dirColl, "DIR::"+filepath.Join(dir, "other", "tkt1")), ErrInvalidCCachePath)
		require.ErrorIs(t, SwitchDirPrimary("DIR:"+dirColl, "../bad"), ErrInvalidCCachePath)
		require.NoError(t, SwitchDirPrimary("DIR:"+dirColl, "tkt_manual"))
	})

	t.Run("WithConfigPath explicit path resolution", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "krb5.conf")
		cachePath := filepath.Join(dir, "cache")
		require.NoError(t, os.WriteFile(cfgPath, []byte("[libdefaults]\ndefault_ccache_name = FILE:"+cachePath+"\n"), 0o600))

		res, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithConfigPath(cfgPath),
		)
		require.NoError(t, err)
		assert.Equal(t, CCacheSourceConfig, res.Source)
		assert.Equal(t, cachePath, res.Path)

		_, err = ResolveDefaultCCache(WithEnvLookup(mapEnvLookup(nil)), WithConfigPath("   "))
		require.ErrorIs(t, err, ErrConfigMissing)
	})

	t.Run("KEYRING legacy list and empty collection list", func(t *testing.T) {
		t.Parallel()

		ops := newFakeKeyringOps()
		store := &keyringStore{reader: ops, writer: ops}

		listed, err := store.list("session:nonexistent")
		require.NoError(t, err)
		assert.Empty(t, listed)

		listed, err = store.list("legacy:missing_legacy")
		require.NoError(t, err)
		assert.Empty(t, listed)

		c := sampleTestCCache("eve", "EXAMPLE.COM")
		require.NoError(t, store.write("legacy:present_legacy", c))
		listed, err = store.list("legacy:present_legacy")
		require.NoError(t, err)
		assert.Equal(t, []string{"KEYRING:present_legacy"}, listed)

		// Windows drive detection helper coverage.
		assert.True(t, isWindowsDriveName(`C:\tmp\cache`, 1))
		assert.True(t, isWindowsDriveName(`c:/tmp/cache`, 1))
		assert.False(t, isWindowsDriveName(`1:\tmp\cache`, 1))
		assert.False(t, isWindowsDriveName(`KCM:1000`, 3))
	})
}

func BenchmarkMemoryCCacheWriteLoad(b *testing.B) {
	name := "MEMORY:bench-memory"
	b.Cleanup(func() { _ = DestroyCCache(name) })
	c := sampleTestCCache("bench", "EXAMPLE.COM")
	b.ReportAllocs()
	for b.Loop() {
		if err := c.WriteFile(name); err != nil {
			b.Fatal(err)
		}
		if _, err := LoadCCache(name); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkKeyringStoreWriteLoad(b *testing.B) {
	ops := newFakeKeyringOps()
	store := &keyringStore{reader: ops, writer: ops}
	c := sampleTestCCache("bench", "EXAMPLE.COM")
	b.ReportAllocs()
	for b.Loop() {
		if err := store.write("session:benchcoll:sub", c); err != nil {
			b.Fatal(err)
		}
		if _, err := store.load("session:benchcoll:sub"); err != nil {
			b.Fatal(err)
		}
	}
}
