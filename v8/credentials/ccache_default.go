package credentials

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	posixpath "path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/otuschhoff/gokrb5/v8/config"
)

const (
	defaultCCacheName = "FILE:/tmp/krb5cc_%{euid}"
	ccacheSchemeFile  = "FILE"
)

var (
	// ErrUnsupportedCCacheScheme reports a non-FILE credential cache scheme (such as KCM, DIR, or KEYRING).
	ErrUnsupportedCCacheScheme = errors.New("unsupported credential cache scheme")
	// ErrInvalidCCachePath reports an empty, relative, non-clean, or NUL-containing FILE credential cache path.
	ErrInvalidCCachePath = errors.New("invalid credential cache path")
	// ErrUnexpandableCCacheToken reports a template token in a credential cache name that could not be expanded.
	ErrUnexpandableCCacheToken = errors.New("unexpandable credential cache token")
)

// CCacheSource identifies where a resolved credential cache name originated.
type CCacheSource string

const (
	// CCacheSourceOverride indicates an explicit caller-supplied cache name override.
	CCacheSourceOverride CCacheSource = "override"
	// CCacheSourceEnv indicates the KRB5CCNAME environment variable.
	CCacheSourceEnv CCacheSource = "KRB5CCNAME"
	// CCacheSourceConfig indicates default_ccache_name from krb5.conf.
	CCacheSourceConfig CCacheSource = "krb5.conf"
	// CCacheSourceDefault indicates the built-in FILE:/tmp/krb5cc_%{euid} fallback.
	CCacheSourceDefault CCacheSource = "default"
)

// UnsupportedCCacheSchemeError reports a non-FILE credential cache scheme
// without leaking raw paths, usernames, or environment variable values.
type UnsupportedCCacheSchemeError struct {
	Scheme string
	Source CCacheSource
}

// Error implements the error interface.
func (e *UnsupportedCCacheSchemeError) Error() string {
	return fmt.Sprintf("unsupported credential cache scheme %q", e.Scheme)
}

// Unwrap returns ErrUnsupportedCCacheScheme for errors.Is matching.
func (e *UnsupportedCCacheSchemeError) Unwrap() error {
	return ErrUnsupportedCCacheScheme
}

// InvalidCCachePathError reports an invalid FILE credential cache path
// without leaking raw paths, usernames, or environment variable values.
type InvalidCCachePathError struct {
	Reason string
	Source CCacheSource
}

// Error implements the error interface.
func (e *InvalidCCachePathError) Error() string {
	return "invalid credential cache path: " + e.Reason
}

// Unwrap returns ErrInvalidCCachePath for errors.Is matching.
func (e *InvalidCCachePathError) Unwrap() error {
	return ErrInvalidCCachePath
}

// UnexpandableCCacheTokenError reports a template token that could not be
// expanded without leaking raw usernames, paths, or environment variable values.
type UnexpandableCCacheTokenError struct {
	Token  string
	Reason string
	Source CCacheSource
}

// Error implements the error interface.
func (e *UnexpandableCCacheTokenError) Error() string {
	return fmt.Sprintf("unexpandable credential cache token %s: %s", e.Token, e.Reason)
}

// Unwrap returns ErrUnexpandableCCacheToken for errors.Is matching.
func (e *UnexpandableCCacheTokenError) Unwrap() error {
	return ErrUnexpandableCCacheToken
}

type tokenResolver struct {
	lookupUIDs     func() (string, string)
	lookupUsername func() (string, error)
	lookupTempDir  func() string
}

func defaultTokenResolver() tokenResolver {
	return tokenResolver{
		lookupUIDs:     currentCacheUIDs,
		lookupUsername: currentCacheUsername,
		lookupTempDir:  os.TempDir,
	}
}

func currentCacheUsername() (string, error) {
	current, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("lookup current user: %w", err)
	}
	return current.Username, nil
}

// DefaultCCacheName resolves the default credential cache name.
// For FILE caches, it returns the filesystem path without the "FILE:" prefix
// for backward compatibility. For other supported backends (MEMORY, DIR, KCM,
// KEYRING), it returns the canonical "SCHEME:residual" name.
func DefaultCCacheName(cfg *config.Config) (string, error) {
	name := os.Getenv("KRB5CCNAME")
	source := CCacheSourceEnv
	if name == "" && cfg != nil && cfg.LibDefaults.DefaultCCacheName != "" {
		name = cfg.LibDefaults.DefaultCCacheName
		if cfg.LibDefaults.DefaultCCacheNameExplicit() {
			source = CCacheSourceConfig
		} else {
			source = CCacheSourceDefault
		}
	}
	if name == "" {
		name = defaultCCacheName
		source = CCacheSourceDefault
	}
	ref, err := parseCCacheNameWith(name, source, defaultTokenResolver())
	if err != nil {
		return "", err
	}
	if ref.Scheme == CCacheSchemeFile {
		return ref.Path, nil
	}
	return ref.Name, nil
}

// ResolveCCacheName resolves a FILE credential cache name to a validated
// filesystem path without opening or creating the cache file.
func ResolveCCacheName(name string) (string, error) {
	return resolveCCacheNameWith(name, "", defaultTokenResolver())
}

// ValidateCCacheFilePath checks that a resolved FILE credential cache path is
// non-empty, contains no NUL bytes, is absolute, and is clean.
func ValidateCCacheFilePath(path string) error {
	return validateCCacheFilePath(path, "")
}

func validateCCacheFilePath(p string, source CCacheSource) error {
	if p == "" {
		return &InvalidCCachePathError{Reason: "empty path", Source: source}
	}
	if strings.ContainsRune(p, 0) {
		return &InvalidCCachePathError{Reason: "path contains NUL byte", Source: source}
	}
	if runtime.GOOS == "windows" && !strings.ContainsRune(p, '\\') && strings.HasPrefix(p, "/") {
		if posixpath.Clean(p) != p {
			return &InvalidCCachePathError{Reason: "path is not clean", Source: source}
		}
		return nil
	}
	if !filepath.IsAbs(p) {
		return &InvalidCCachePathError{Reason: "path is not absolute", Source: source}
	}
	if filepath.Clean(p) != p {
		return &InvalidCCachePathError{Reason: "path is not clean", Source: source}
	}
	return nil
}

func resolveCCacheNameWith(name string, source CCacheSource, resolver tokenResolver) (string, error) {
	if name == "" {
		return "", &InvalidCCachePathError{Reason: "empty path", Source: source}
	}
	if strings.ContainsRune(name, 0) {
		return "", &InvalidCCachePathError{Reason: "path contains NUL byte", Source: source}
	}
	residual, err := stripCCacheScheme(name, source)
	if err != nil {
		return "", err
	}
	expanded, err := expandCCacheTokens(residual, source, resolver)
	if err != nil {
		return "", err
	}
	if err := validateCCacheFilePath(expanded, source); err != nil {
		return "", err
	}
	return expanded, nil
}

func stripCCacheScheme(name string, source CCacheSource) (string, error) {
	if path, ok := strings.CutPrefix(name, ccacheSchemeFile+":"); ok {
		return path, nil
	}
	index := strings.IndexByte(name, ':')
	if index < 0 || isWindowsDriveName(name, index) {
		return name, nil
	}
	if index == 0 {
		return "", &InvalidCCachePathError{Reason: "empty cache scheme", Source: source}
	}
	scheme := strings.ToUpper(strings.TrimSpace(name[:index]))
	return "", &UnsupportedCCacheSchemeError{Scheme: scheme, Source: source}
}

func expandCCacheTokens(p string, source CCacheSource, resolver tokenResolver) (string, error) {
	p, err := expandUIDTokens(p, source, resolver)
	if err != nil {
		return "", err
	}
	p, err = expandUserAndTempTokens(p, source, resolver)
	if err != nil {
		return "", err
	}
	if idx := strings.Index(p, "%{"); idx >= 0 {
		return "", &UnexpandableCCacheTokenError{
			Token:  extractUnknownToken(p[idx:]),
			Reason: "unsupported token",
			Source: source,
		}
	}
	return p, nil
}

func expandUIDTokens(p string, source CCacheSource, resolver tokenResolver) (string, error) {
	needUID := strings.Contains(p, "%{uid}")
	needEUID := strings.Contains(p, "%{euid}")
	if !needUID && !needEUID {
		return p, nil
	}
	uid, euid := resolver.lookupUIDs()
	if needUID {
		if !isNonNegativeNumericID(uid) {
			return "", &UnexpandableCCacheTokenError{Token: "%{uid}", Reason: "numeric UID unavailable", Source: source}
		}
		p = strings.ReplaceAll(p, "%{uid}", uid)
	}
	if needEUID {
		if !isNonNegativeNumericID(euid) {
			return "", &UnexpandableCCacheTokenError{Token: "%{euid}", Reason: "numeric EUID unavailable", Source: source}
		}
		p = strings.ReplaceAll(p, "%{euid}", euid)
	}
	return p, nil
}

func expandUserAndTempTokens(p string, source CCacheSource, resolver tokenResolver) (string, error) {
	if strings.Contains(p, "%{username}") {
		username, err := resolver.lookupUsername()
		if err != nil || strings.TrimSpace(username) == "" || strings.ContainsRune(username, 0) {
			return "", &UnexpandableCCacheTokenError{Token: "%{username}", Reason: "username unavailable", Source: source}
		}
		p = strings.ReplaceAll(p, "%{username}", username)
	}
	if strings.Contains(p, "%{TEMP}") {
		tempDir := resolver.lookupTempDir()
		if strings.TrimSpace(tempDir) == "" || strings.ContainsRune(tempDir, 0) {
			return "", &UnexpandableCCacheTokenError{Token: "%{TEMP}", Reason: "temporary directory unavailable", Source: source}
		}
		p = strings.ReplaceAll(p, "%{TEMP}", filepath.Clean(tempDir))
	}
	return p, nil
}

func isNonNegativeNumericID(id string) bool {
	if id == "" {
		return false
	}
	for i := range len(id) {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(id, 10, 64)
	return err == nil
}

func extractUnknownToken(s string) string {
	end := strings.IndexByte(s, '}')
	if end < 0 || end > 32 {
		return "%{...}"
	}
	return s[:end+1]
}

func isWindowsDriveName(name string, colon int) bool {
	if colon != 1 || len(name) <= 2 {
		return false
	}
	drive := name[0]
	isLetter := (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')
	return isLetter && (name[2] == '\\' || name[2] == '/')
}
