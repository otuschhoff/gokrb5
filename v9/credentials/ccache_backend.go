package credentials

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/internal/fileio"
)

const (
	// CCacheSchemeFile is the standard FILE credential cache scheme.
	CCacheSchemeFile = "FILE"
	// CCacheSchemeMemory is the in-process MEMORY credential cache scheme.
	CCacheSchemeMemory = "MEMORY"
	// CCacheSchemeDir is the MIT Kerberos DIR directory collection scheme.
	CCacheSchemeDir = "DIR"
	// CCacheSchemeKCM is the Heimdal/MIT/SSSD KCM daemon socket scheme.
	CCacheSchemeKCM = "KCM"
	// CCacheSchemeKeyring is the Linux kernel KEYRING credential cache scheme.
	CCacheSchemeKeyring = "KEYRING"

	randomCachePrefix    = "tkt"
	randomCacheByteCount = 6
)

var errNilCCache = errors.New("credential cache is nil")

// CCacheRef is a parsed, token-expanded, and validated credential cache reference.
type CCacheRef struct {
	// Scheme is the normalized backend scheme ("FILE", "MEMORY", "DIR", "KCM", or "KEYRING").
	Scheme string
	// Residual is the token-expanded scheme-specific portion after "SCHEME:".
	Residual string
	// Name is the canonical "SCHEME:residual" cache name.
	Name string
	// Path is the validated filesystem path for FILE and DIR caches, and empty otherwise.
	Path string
}

// ParseCCacheName parses, expands tokens in, and validates a credential cache name
// for any supported backend (FILE, MEMORY, DIR, KCM, KEYRING).
func ParseCCacheName(name string) (CCacheRef, error) {
	return parseCCacheNameWith(name, "", defaultTokenResolver())
}

func parseCCacheNameWith(name string, source CCacheSource, resolver tokenResolver) (CCacheRef, error) {
	if name == "" {
		return CCacheRef{}, &InvalidCCachePathError{Reason: "empty path", Source: source}
	}
	if strings.ContainsRune(name, 0) {
		return CCacheRef{}, &InvalidCCachePathError{Reason: "path contains NUL byte", Source: source}
	}
	scheme, rawResidual, err := splitCCacheScheme(name, source)
	if err != nil {
		return CCacheRef{}, err
	}
	expanded, err := expandCCacheTokens(rawResidual, source, resolver)
	if err != nil {
		return CCacheRef{}, err
	}
	if strings.ContainsRune(expanded, 0) {
		return CCacheRef{}, &InvalidCCachePathError{Reason: "path contains NUL byte", Source: source}
	}
	return validateCCacheRef(scheme, expanded, source)
}

func splitCCacheScheme(name string, source CCacheSource) (string, string, error) {
	index := strings.IndexByte(name, ':')
	if index < 0 || isWindowsDriveName(name, index) {
		return CCacheSchemeFile, name, nil
	}
	if index == 0 {
		return "", "", &InvalidCCachePathError{Reason: "empty cache scheme", Source: source}
	}
	scheme := strings.ToUpper(strings.TrimSpace(name[:index]))
	residual := name[index+1:]
	switch scheme {
	case CCacheSchemeFile, CCacheSchemeMemory, CCacheSchemeDir, CCacheSchemeKCM, CCacheSchemeKeyring:
		return scheme, residual, nil
	default:
		return "", "", &UnsupportedCCacheSchemeError{Scheme: scheme, Source: source}
	}
}

func validateCCacheRef(scheme, residual string, source CCacheSource) (CCacheRef, error) {
	switch scheme {
	case CCacheSchemeFile:
		if err := validateCCacheFilePath(residual, source); err != nil {
			return CCacheRef{}, err
		}
		return CCacheRef{
			Scheme:   scheme,
			Residual: residual,
			Name:     scheme + ":" + residual,
			Path:     residual,
		}, nil
	case CCacheSchemeDir:
		dirPath := residual
		if subPath, isSub := strings.CutPrefix(residual, ":"); isSub {
			dirPath = subPath
		}
		if err := validateCCacheFilePath(dirPath, source); err != nil {
			return CCacheRef{}, err
		}
		return CCacheRef{
			Scheme:   scheme,
			Residual: residual,
			Name:     scheme + ":" + residual,
			Path:     dirPath,
		}, nil
	case CCacheSchemeMemory:
		return CCacheRef{
			Scheme:   scheme,
			Residual: residual,
			Name:     scheme + ":" + residual,
		}, nil
	case CCacheSchemeKCM:
		return CCacheRef{
			Scheme:   scheme,
			Residual: residual,
			Name:     scheme + ":" + residual,
		}, nil
	case CCacheSchemeKeyring:
		if err := validateKeyringResidual(residual, source); err != nil {
			return CCacheRef{}, err
		}
		return CCacheRef{
			Scheme:   scheme,
			Residual: residual,
			Name:     scheme + ":" + residual,
		}, nil
	default:
		return CCacheRef{}, &UnsupportedCCacheSchemeError{Scheme: scheme, Source: source}
	}
}

// LoadCCacheContext loads a credential cache identified by name using ctx for
// cancellation and deadline propagation (notably for KCM socket RPCs).
func LoadCCacheContext(ctx context.Context, name string) (*CCache, error) {
	if err := ctx.Err(); err != nil {
		return new(CCache), fmt.Errorf("load credential cache cancelled: %w", err)
	}
	ref, err := ParseCCacheName(name)
	if err != nil {
		return new(CCache), err
	}
	return loadCCacheByRefContext(ctx, ref)
}

// WriteCCacheContext writes c to the credential cache identified by name using ctx.
func WriteCCacheContext(ctx context.Context, name string, c *CCache) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("write credential cache cancelled: %w", err)
	}
	ref, err := ParseCCacheName(name)
	if err != nil {
		return err
	}
	return writeCCacheByRefContext(ctx, ref, c)
}

func loadCCacheByRef(ref CCacheRef) (*CCache, error) {
	return loadCCacheByRefContext(context.Background(), ref)
}

func loadCCacheByRefContext(ctx context.Context, ref CCacheRef) (*CCache, error) {
	switch ref.Scheme {
	case CCacheSchemeFile:
		return loadFileCCache(ref.Path)
	case CCacheSchemeMemory:
		return loadMemoryCCache(ref.Residual)
	case CCacheSchemeDir:
		return loadDirCCache(ref.Residual)
	case CCacheSchemeKCM:
		return loadKCMCCacheContext(ctx, ref.Residual)
	case CCacheSchemeKeyring:
		return loadKeyringCCache(ref.Residual)
	default:
		return new(CCache), &UnsupportedCCacheSchemeError{Scheme: ref.Scheme}
	}
}

func writeCCacheByRef(ref CCacheRef, c *CCache) error {
	return writeCCacheByRefContext(context.Background(), ref, c)
}

func writeCCacheByRefContext(ctx context.Context, ref CCacheRef, c *CCache) error {
	if c == nil {
		return errNilCCache
	}
	switch ref.Scheme {
	case CCacheSchemeFile:
		return writeFileCCache(ref.Path, c)
	case CCacheSchemeMemory:
		return writeMemoryCCache(ref.Residual, c)
	case CCacheSchemeDir:
		return writeDirCCache(ref.Residual, c)
	case CCacheSchemeKCM:
		return writeKCMCCacheContext(ctx, ref.Residual, c)
	case CCacheSchemeKeyring:
		return writeKeyringCCache(ref.Residual, c)
	default:
		return &UnsupportedCCacheSchemeError{Scheme: ref.Scheme}
	}
}

// DestroyCCache removes the credential cache identified by name for any
// supported backend (FILE, MEMORY, DIR, KCM, KEYRING).
// If the cache does not exist, an error wrapping [fs.ErrNotExist] is returned.
func DestroyCCache(name string) error {
	return DestroyCCacheContext(context.Background(), name)
}

// DestroyCCacheContext removes the credential cache identified by name using ctx.
func DestroyCCacheContext(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("destroy credential cache cancelled: %w", err)
	}
	ref, err := ParseCCacheName(name)
	if err != nil {
		return err
	}
	switch ref.Scheme {
	case CCacheSchemeFile:
		if err := os.Remove(ref.Path); err != nil {
			return fmt.Errorf("destroy credential cache file: %w", err)
		}
		return nil
	case CCacheSchemeMemory:
		return destroyMemoryCCache(ref.Residual)
	case CCacheSchemeDir:
		return destroyDirCCache(ref.Residual)
	case CCacheSchemeKCM:
		return destroyKCMCCacheContext(ctx, ref.Residual)
	case CCacheSchemeKeyring:
		return destroyKeyringCCache(ref.Residual)
	default:
		return &UnsupportedCCacheSchemeError{Scheme: ref.Scheme}
	}
}

// ListCCaches returns the canonical cache names in the collection identified
// by name. For a single FILE cache, it returns the cache name if the file exists.
func ListCCaches(name string) ([]string, error) {
	return ListCCachesContext(context.Background(), name)
}

// ListCCachesContext returns the canonical cache names in the collection using ctx.
func ListCCachesContext(ctx context.Context, name string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list credential caches cancelled: %w", err)
	}
	ref, err := ParseCCacheName(name)
	if err != nil {
		return nil, err
	}
	switch ref.Scheme {
	case CCacheSchemeFile:
		if _, err := os.Stat(ref.Path); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("stat credential cache file: %w", err)
		}
		return []string{ref.Name}, nil
	case CCacheSchemeMemory:
		return listMemoryCCaches(), nil
	case CCacheSchemeDir:
		return listDirCCachesContext(ctx, ref.Residual)
	case CCacheSchemeKCM:
		return listKCMCCachesContext(ctx)
	case CCacheSchemeKeyring:
		return listKeyringCCaches(ref.Residual)
	default:
		return nil, &UnsupportedCCacheSchemeError{Scheme: ref.Scheme}
	}
}

const maxCCacheFileSize = fileio.DefaultMaxFileSize

func loadFileCCache(path string) (*CCache, error) {
	c := new(CCache)
	b, err := fileio.ReadRegularFile(path, maxCCacheFileSize)
	if err != nil {
		return c, fmt.Errorf("read credential cache file: %w", err)
	}
	if err := c.Unmarshal(b); err != nil {
		return c, err
	}
	c.Path = path
	return c, nil
}

func writeFileCCache(path string, c *CCache) error {
	b, err := c.Marshal()
	if err != nil {
		return err
	}
	if err := fileio.AtomicWrite(path, b); err != nil {
		return fmt.Errorf("write credential cache: %w", err)
	}
	c.Path = path
	return nil
}

func marshalV4PrincipalInto(out *bytes.Buffer, p Principal) error {
	out.Reset()
	return marshalPrincipal(out, p)
}

func unmarshalV4Principal(b []byte) (Principal, error) {
	var e binary.ByteOrder = binary.BigEndian
	c := &CCache{Version: ccacheVersion4}
	p := 0
	princ, err := parsePrincipal(b, &p, c, &e)
	if err != nil {
		return Principal{}, err
	}
	return princ, nil
}

func marshalV4CredentialInto(out *bytes.Buffer, cred *Credential) error {
	if cred == nil {
		return errors.New("credential is nil")
	}
	out.Reset()
	return marshalCredential(out, cred, ccacheVersion4)
}

func unmarshalV4Credential(b []byte) (*Credential, error) {
	var e binary.ByteOrder = binary.BigEndian
	c := &CCache{Version: ccacheVersion4}
	p := 0
	return parseCredential(b, &p, c, &e)
}

func generateRandomCacheName() (string, error) {
	var raw [randomCacheByteCount]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate credential cache name: %w", err)
	}
	var encoded [len(randomCachePrefix) + 2*randomCacheByteCount]byte
	copy(encoded[:], randomCachePrefix)
	hex.Encode(encoded[len(randomCachePrefix):], raw[:])
	return string(encoded[:]), nil
}

func isSafeSingleFilename(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsRune(name, 0) || strings.ContainsAny(name, `/\`) {
		return false
	}
	return filepath.Base(name) == name
}
