package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultMaxConfigFileSize  int64 = 1 << 20 // 1 MiB per file
	defaultMaxTotalConfigSize int64 = 4 << 20 // 4 MiB across all included files
	defaultMaxIncludeDepth          = 16
	defaultMaxIncludedFiles         = 128
)

type loadOptions struct {
	disableIncludes  bool
	aesOnly          bool
	maxFileSize      int64
	maxTotalSize     int64
	maxIncludeDepth  int
	maxIncludedFiles int
}

// LoadOption configures filesystem Kerberos configuration loading in [LoadWithOptions].
type LoadOption func(*loadOptions)

// WithAESOnly enforces AES-only encryption types on the loaded configuration
// by calling [Config.EnforceAESOnly] after parsing completes.
func WithAESOnly() LoadOption {
	return func(o *loadOptions) {
		o.aesOnly = true
	}
}

// WithDisableIncludes disables filesystem resolution of include and includedir
// directives so encountering them fails closed with [ErrUnsupportedDirective].
func WithDisableIncludes() LoadOption {
	return func(o *loadOptions) {
		o.disableIncludes = true
	}
}

// WithMaxFileSize sets the maximum number of bytes read from a single krb5.conf file.
// Non-positive values keep the default limit (1 MiB).
func WithMaxFileSize(limit int64) LoadOption {
	return func(o *loadOptions) {
		if limit > 0 {
			o.maxFileSize = limit
		}
	}
}

// WithMaxTotalSize sets the maximum cumulative bytes read across a krb5.conf file
// and all of its included files. Non-positive values keep the default limit (4 MiB).
func WithMaxTotalSize(limit int64) LoadOption {
	return func(o *loadOptions) {
		if limit > 0 {
			o.maxTotalSize = limit
		}
	}
}

// WithMaxIncludeDepth sets the maximum nesting depth for include and includedir
// directives. Negative values keep the default limit (16).
func WithMaxIncludeDepth(depth int) LoadOption {
	return func(o *loadOptions) {
		if depth >= 0 {
			o.maxIncludeDepth = depth
		}
	}
}

// WithMaxIncludedFiles sets the maximum number of additional files loaded via
// include and includedir directives. Negative values keep the default limit (128).
func WithMaxIncludedFiles(count int) LoadOption {
	return func(o *loadOptions) {
		if count >= 0 {
			o.maxIncludedFiles = count
		}
	}
}

func defaultLoadOptions() loadOptions {
	return loadOptions{
		maxFileSize:      defaultMaxConfigFileSize,
		maxTotalSize:     defaultMaxTotalConfigSize,
		maxIncludeDepth:  defaultMaxIncludeDepth,
		maxIncludedFiles: defaultMaxIncludedFiles,
	}
}

type configLoader struct {
	opts          loadOptions
	cfg           *Config
	activeFiles   []fs.FileInfo
	includedFiles int
	totalBytes    int64
}

// LoadWithOptions parses Kerberos configuration from cfgPath using bounded,
// non-blocking regular-file reads and configurable include handling.
//
// By default, MIT-compatible include and includedir directives are resolved
// recursively with cycle detection, depth limits, file-count limits, and size
// caps. The module directive always fails closed with [ErrUnsupportedDirective].
// Fatal errors return (nil, err); non-fatal warnings are recorded on the
// returned [Config] and accessible via [Config.Warnings] or [LoadWithWarnings].
func LoadWithOptions(cfgPath string, opts ...LoadOption) (*Config, error) {
	cfg, _, err := LoadWithWarnings(cfgPath, opts...)
	return cfg, err
}

// LoadWithWarnings parses Kerberos configuration from cfgPath and returns
// non-fatal warnings separately from fatal errors.
func LoadWithWarnings(cfgPath string, opts ...LoadOption) (*Config, []Warning, error) {
	resolvedOpts := defaultLoadOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&resolvedOpts)
		}
	}
	loader := &configLoader{
		opts: resolvedOpts,
		cfg:  New(),
	}
	if err := loader.loadFile(cfgPath, 0); err != nil {
		return nil, nil, err
	}
	if resolvedOpts.aesOnly {
		loader.cfg.EnforceAESOnly()
	}
	return loader.cfg, loader.cfg.Warnings(), nil
}

func (l *configLoader) loadFile(path string, depth int) error {
	data, info, err := l.readRegularFile(path)
	if err != nil {
		return err
	}
	if l.isActiveFile(info) {
		return fmt.Errorf("%w: %s", ErrIncludeCycle, path)
	}
	l.activeFiles = append(l.activeFiles, info)
	defer func() {
		l.activeFiles = l.activeFiles[:len(l.activeFiles)-1]
	}()

	scanner := bufio.NewScanner(bytes.NewReader(data))
	chunks, err := scanConfigChunks(scanner)
	if err != nil {
		return fmt.Errorf("error reading Kerberos configuration: %w", err)
	}
	return l.applyChunks(chunks, depth)
}

func (l *configLoader) readRegularFile(path string) ([]byte, fs.FileInfo, error) {
	fh, err := openConfigFile(path)
	if err != nil {
		return nil, nil, err
	}
	info, statErr := fh.Stat()
	if statErr != nil {
		_ = fh.Close()
		return nil, nil, fmt.Errorf("stat krb5 config %s: %w", path, statErr)
	}
	if !info.Mode().IsRegular() {
		_ = fh.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}
	remaining := l.opts.maxTotalSize - l.totalBytes
	if remaining < 0 {
		_ = fh.Close()
		return nil, nil, fmt.Errorf("%w: total size limit exceeded", ErrConfigTooLarge)
	}
	readCap := min(l.opts.maxFileSize, remaining)
	data, readErr := io.ReadAll(io.LimitReader(fh, readCap+1))
	closeErr := fh.Close()
	if readErr != nil {
		return nil, nil, fmt.Errorf("read krb5 config %s: %w", path, readErr)
	}
	if closeErr != nil {
		return nil, nil, fmt.Errorf("close krb5 config %s: %w", path, closeErr)
	}
	if int64(len(data)) > readCap {
		return nil, nil, fmt.Errorf("%w: %s", ErrConfigTooLarge, path)
	}
	l.totalBytes += int64(len(data))
	return data, info, nil
}

func (l *configLoader) isActiveFile(info fs.FileInfo) bool {
	for _, active := range l.activeFiles {
		if os.SameFile(active, info) {
			return true
		}
	}
	return false
}

func (l *configLoader) applyChunks(chunks []configChunk, depth int) error {
	for _, chunk := range chunks {
		if chunk.directiveKind != "" {
			if err := l.applyDirective(chunk.directiveKind, chunk.directiveArg, depth); err != nil {
				return err
			}
			continue
		}
		sectionWarning, err := parseConfigSection(l.cfg, chunk.section, chunk.lines)
		if err != nil {
			return err
		}
		if sectionWarning != nil {
			l.cfg.recordWarning(warningFromError(sectionWarning))
		}
	}
	return nil
}

func (l *configLoader) applyDirective(kind, arg string, depth int) error {
	if kind == "module" {
		l.cfg.recordUnresolvedDirective(kind)
		return UnsupportedDirective{
			directive: kind,
			text:      "module directive is not supported",
		}
	}
	if l.opts.disableIncludes {
		l.cfg.recordUnresolvedDirective(kind)
		return UnsupportedDirective{
			directive: kind,
			text:      kind + " directive is disabled",
		}
	}
	if err := validateIncludeArg(kind, arg); err != nil {
		return err
	}
	if depth >= l.opts.maxIncludeDepth {
		return fmt.Errorf("%w: max depth %d", ErrIncludeDepthExceeded, l.opts.maxIncludeDepth)
	}
	switch kind {
	case "include":
		return l.loadIncludedFile(arg, depth+1)
	case "includedir":
		return l.loadIncludedDir(arg, depth+1)
	default:
		l.cfg.recordUnresolvedDirective(kind)
		return UnsupportedDirective{
			directive: kind,
			text:      kind + " directive is not supported",
		}
	}
}

func validateIncludeArg(kind, arg string) error {
	if arg == "" || strings.ContainsRune(arg, 0) || !filepath.IsAbs(arg) {
		return InvalidErrorf("%s directive requires an absolute path", kind)
	}
	return nil
}

func (l *configLoader) loadIncludedFile(path string, depth int) error {
	if l.includedFiles >= l.opts.maxIncludedFiles {
		return fmt.Errorf("%w: %w: max files %d", ErrInclude, ErrIncludeFileLimitExceeded, l.opts.maxIncludedFiles)
	}
	l.includedFiles++
	if err := l.loadFile(path, depth); err != nil {
		return fmt.Errorf("%w: %w", ErrInclude, err)
	}
	return nil
}

func (l *configLoader) loadIncludedDir(dir string, depth int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%w: read krb5 includedir %s: %w", ErrInclude, dir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !isValidIncludeDirFilename(name) || entry.IsDir() {
			continue
		}
		childPath := filepath.Join(dir, name)
		if entry.Type()&fs.ModeSymlink != 0 {
			info, statErr := os.Stat(childPath)
			if statErr != nil {
				return fmt.Errorf("%w: stat krb5 includedir entry %s: %w", ErrInclude, childPath, statErr)
			}
			if info.IsDir() {
				continue
			}
		}
		if err := l.loadIncludedFile(childPath, depth); err != nil {
			return err
		}
	}
	return nil
}

// isValidIncludeDirFilename matches the MIT krb5 includedir rule: filenames
// must consist exclusively of ASCII alphanumeric characters, hyphens, and underscores.
func isValidIncludeDirFilename(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// IsUnsupportedDirective reports whether err is or wraps [ErrUnsupportedDirective].
func IsUnsupportedDirective(err error) bool {
	return errors.Is(err, ErrUnsupportedDirective)
}
