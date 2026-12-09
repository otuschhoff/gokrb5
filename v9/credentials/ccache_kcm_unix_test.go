//go:build aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package credentials

import (
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockKCMCache struct {
	uuid      [kcmUUIDSize]byte
	principal []byte
	kdcOffset int32
	creds     []mockKCMCred
}

type mockKCMCred struct {
	uuid [kcmUUIDSize]byte
	raw  []byte
}

type mockKCMServer struct {
	mu          sync.Mutex
	defaultName string
	caches      map[string]*mockKCMCache
	nextSeq     byte
	ln          net.Listener
}

func startMockKCMServer(t *testing.T, defaultName string) (string, *mockKCMServer) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "kcm.sock")
	ln, err := net.Listen("unix", sockPath)
	require.NoError(t, err)

	srv := &mockKCMServer{
		defaultName: defaultName,
		caches:      make(map[string]*mockKCMCache),
		nextSeq:     1,
		ln:          ln,
	}
	go srv.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return sockPath, srv
}

func (s *mockKCMServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *mockKCMServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	reqLen := binary.BigEndian.Uint32(lenBuf[:])
	req := make([]byte, reqLen)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if len(req) < kcmHeaderSize || req[0] != kcmProtocolMajor || req[1] != kcmProtocolMinor {
		return
	}
	op := binary.BigEndian.Uint16(req[2:4])
	args := req[4:]

	status, reply := s.dispatch(op, args)
	out := make([]byte, 8+len(reply))
	binary.BigEndian.PutUint32(out[0:4], uint32(4+len(reply))) // #nosec G115 -- mock test reply fits in uint32.
	binary.BigEndian.PutUint32(out[4:8], uint32(status))       // #nosec G115 -- KCM wire status is signed int32 bit pattern.
	copy(out[8:], reply)
	_, _ = conn.Write(out)
}

func (s *mockKCMServer) nextUUID() [kcmUUIDSize]byte {
	var u [kcmUUIDSize]byte
	u[15] = s.nextSeq
	s.nextSeq++
	return u
}

func splitNulArg(b []byte) (string, []byte) {
	before, after, found := bytes.Cut(b, []byte{0})
	if !found {
		return string(b), nil
	}
	return string(before), after
}

func (s *mockKCMServer) dispatch(op uint16, args []byte) (int32, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch op {
	case kcmOpGetDefaultCache:
		return 0, encodeKCMString(s.defaultName)
	case kcmOpGenNew:
		return 0, encodeKCMString("1000:generated")
	case kcmOpInitialize:
		name, princ := splitNulArg(args)
		s.caches[name] = &mockKCMCache{
			uuid:      s.nextUUID(),
			principal: slices.Clone(princ),
		}
		return 0, nil
	case kcmOpGetPrincipal:
		name, _ := splitNulArg(args)
		c, ok := s.caches[name]
		if !ok {
			return krb5ErrFCCNoFile, nil
		}
		return 0, slices.Clone(c.principal)
	case kcmOpSetKDCOffset:
		name, rest := splitNulArg(args)
		c, ok := s.caches[name]
		if !ok {
			return krb5ErrFCCNoFile, nil
		}
		if len(rest) >= 4 {
			c.kdcOffset = int32(binary.BigEndian.Uint32(rest[:4])) // #nosec G115 -- KCM KDC offset is signed int32 on the wire.
		}
		return 0, nil
	case kcmOpGetKDCOffset:
		name, _ := splitNulArg(args)
		c, ok := s.caches[name]
		if !ok {
			return krb5ErrFCCNoFile, nil
		}
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(c.kdcOffset)) // #nosec G115 -- KCM KDC offset wire bit pattern.
		return 0, buf[:]
	case kcmOpStore:
		name, cred := splitNulArg(args)
		c, ok := s.caches[name]
		if !ok {
			return krb5ErrFCCNoFile, nil
		}
		c.creds = append(c.creds, mockKCMCred{uuid: s.nextUUID(), raw: slices.Clone(cred)})
		return 0, nil
	case kcmOpGetCredUUIDList:
		name, _ := splitNulArg(args)
		c, ok := s.caches[name]
		if !ok {
			return krb5ErrFCCNoFile, nil
		}
		out := make([]byte, 0, len(c.creds)*kcmUUIDSize)
		for _, cred := range c.creds {
			out = append(out, cred.uuid[:]...)
		}
		return 0, out
	case kcmOpGetCredByUUID:
		name, uuid := splitNulArg(args)
		c, ok := s.caches[name]
		if !ok {
			return krb5ErrFCCNoFile, nil
		}
		for _, cred := range c.creds {
			if bytes.Equal(cred.uuid[:], uuid) {
				return 0, slices.Clone(cred.raw)
			}
		}
		return krb5ErrCCNotFound, nil
	case kcmOpDestroy:
		name, _ := splitNulArg(args)
		if _, ok := s.caches[name]; !ok {
			return krb5ErrFCCNoFile, nil
		}
		delete(s.caches, name)
		return 0, nil
	case kcmOpGetCacheUUIDList:
		out := make([]byte, 0, len(s.caches)*kcmUUIDSize)
		for _, c := range s.caches {
			out = append(out, c.uuid[:]...)
		}
		return 0, out
	case kcmOpGetCacheByUUID:
		for name, c := range s.caches {
			if bytes.Equal(c.uuid[:], args) {
				return 0, encodeKCMString(name)
			}
		}
		return krb5ErrCCNotFound, nil
	default:
		return -1, nil
	}
}

func TestKCMCCacheBackendEndToEnd(t *testing.T) {
	sockPath, _ := startMockKCMServer(t, "1000")
	t.Setenv("KRB5_KCM_SOCKET", sockPath)

	_, err := LoadCCache("KCM:")
	require.ErrorIs(t, err, fs.ErrNotExist)

	// Write to default KCM: cache (resolved to "1000").
	alice := sampleTestCCache("alice", "EXAMPLE.COM")
	require.NoError(t, alice.WriteFile("KCM:"))
	assert.Equal(t, "KCM:1000", alice.Path)

	// Load back via KCM: and via explicit KCM:1000.
	loaded, err := LoadCCache("KCM:")
	require.NoError(t, err)
	assert.Equal(t, "KCM:1000", loaded.Path)
	assert.Equal(t, "alice", loaded.DefaultPrincipal.PrincipalName.PrincipalNameString())
	assert.Equal(t, "EXAMPLE.COM", loaded.DefaultPrincipal.Realm)
	require.Len(t, loaded.Credentials, 2)
	offset, ok := loaded.KDCTimeOffset()
	assert.True(t, ok)
	assert.Equal(t, 3*time.Second, offset)

	// Write a second named KCM cache and list all KCM caches.
	bob := sampleTestCCache("bob", "EXAMPLE.ORG")
	require.NoError(t, bob.WriteFile("KCM:1000:secondary"))
	assert.Equal(t, "KCM:1000:secondary", bob.Path)

	listed, err := ListCCaches("KCM:")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"KCM:1000", "KCM:1000:secondary"}, listed)

	// Destroy default KCM: cache.
	require.NoError(t, DestroyCCache("KCM:"))
	_, err = LoadCCache("KCM:1000")
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.ErrorIs(t, DestroyCCache("KCM:1000"), fs.ErrNotExist)
}
