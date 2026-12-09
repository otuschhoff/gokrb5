package credentials

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/otuschhoff/gokrb5/v8/config"
)

const defaultKRB5ConfigPath = "/etc/krb5.conf"

var (
	// ErrConfigMissing reports that an explicit krb5.conf or required include file does not exist.
	ErrConfigMissing = errors.New("krb5.conf does not exist")
	// ErrConfigUnreadable reports that krb5.conf (or an included file) could not be read safely.
	ErrConfigUnreadable = errors.New("krb5.conf could not be read")
	// ErrConfigMalformed reports a syntax or value error in krb5.conf.
	ErrConfigMalformed = errors.New("krb5.conf is malformed")
	// ErrUnsupportedConfigDirective reports an unresolved include, includedir, or module directive in krb5.conf.
	ErrUnsupportedConfigDirective = errors.New("krb5.conf contains unsupported directive")
)

// ConfigResolutionError reports a classified krb5.conf failure during default
// credential cache resolution without exposing raw profile contents or environment values.
type ConfigResolutionError struct {
	Kind      error
	Directive string
	Err       error
}

// Error implements the error interface without leaking raw profile contents.
func (e *ConfigResolutionError) Error() string {
	if e.Directive != "" {
		return fmt.Sprintf("%s %q", e.Kind.Error(), e.Directive)
	}
	return e.Kind.Error()
}

// Unwrap exposes both the sentinel Kind and the underlying cause for errors.Is / errors.As.
func (e *ConfigResolutionError) Unwrap() []error {
	if e.Err == nil {
		return []error{e.Kind}
	}
	return []error{e.Kind, e.Err}
}

// DefaultCCacheResolution describes the resolved default credential cache and its provenance.
type DefaultCCacheResolution struct {
	// Source identifies which configuration layer supplied the cache name.
	Source CCacheSource
	// Scheme is the normalized credential cache type ("FILE", "MEMORY", "DIR", "KCM", or "KEYRING").
	Scheme string
	// Name is the canonical "SCHEME:residual" cache name with expanded tokens.
	Name string
	// Residual is the token-expanded residual portion after "SCHEME:".
	Residual string
	// Path is the resolved and validated filesystem path for FILE and DIR caches, and empty otherwise.
	Path string
	// ConfigPath is the krb5.conf path that supplied the setting (or was consulted), if any.
	ConfigPath string
}

type defaultCCacheOptions struct {
	override          string
	cfg               *config.Config
	hasConfig         bool
	configPath        string
	hasConfigPath     bool
	defaultConfigPath string
	lookupEnv         func(string) (string, bool)
	configLoadOpts    []config.LoadOption
	tokens            tokenResolver
}

// DefaultCCacheOption configures [ResolveDefaultCCache].
type DefaultCCacheOption func(*defaultCCacheOptions)

// WithCCacheOverride sets an explicit highest-precedence credential cache name.
func WithCCacheOverride(name string) DefaultCCacheOption {
	return func(o *defaultCCacheOptions) {
		o.override = name
	}
}

// WithConfig supplies an already-parsed Kerberos configuration instead of reading
// KRB5_CONFIG or /etc/krb5.conf from disk.
func WithConfig(cfg *config.Config) DefaultCCacheOption {
	return func(o *defaultCCacheOptions) {
		o.cfg = cfg
		o.hasConfig = cfg != nil
	}
}

// WithConfigPath sets an explicit krb5.conf path (treated like KRB5_CONFIG:
// it must exist and be readable and valid).
func WithConfigPath(path string) DefaultCCacheOption {
	return func(o *defaultCCacheOptions) {
		o.configPath = path
		o.hasConfigPath = true
	}
}

// WithDefaultConfigPath overrides the fallback krb5.conf path used when
// KRB5_CONFIG is unset (defaults to "/etc/krb5.conf").
func WithDefaultConfigPath(path string) DefaultCCacheOption {
	return func(o *defaultCCacheOptions) {
		if path != "" {
			o.defaultConfigPath = path
		}
	}
}

// WithEnvLookup overrides environment variable lookup (defaults to [os.LookupEnv]).
func WithEnvLookup(fn func(string) (string, bool)) DefaultCCacheOption {
	return func(o *defaultCCacheOptions) {
		if fn != nil {
			o.lookupEnv = fn
		}
	}
}

// WithConfigLoadOptions appends options passed to [config.LoadWithOptions]
// when reading krb5.conf from disk.
func WithConfigLoadOptions(opts ...config.LoadOption) DefaultCCacheOption {
	return func(o *defaultCCacheOptions) {
		o.configLoadOpts = append(o.configLoadOpts, opts...)
	}
}

func withTokenResolver(r tokenResolver) DefaultCCacheOption {
	return func(o *defaultCCacheOptions) {
		o.tokens = r
	}
}

func newDefaultCCacheOptions(opts []DefaultCCacheOption) defaultCCacheOptions {
	o := defaultCCacheOptions{
		defaultConfigPath: defaultKRB5ConfigPath,
		lookupEnv:         os.LookupEnv,
		tokens:            defaultTokenResolver(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// ResolveDefaultCCache resolves the default FILE credential cache following
// MIT Kerberos precedence without opening or creating the cache file:
//
//  1. Explicit override ([WithCCacheOverride]), if non-empty
//  2. KRB5CCNAME environment variable, if non-empty
//  3. default_ccache_name from [WithConfig], [WithConfigPath], KRB5_CONFIG, or /etc/krb5.conf
//  4. Built-in FILE:/tmp/krb5cc_%{euid} default
//
// When KRB5_CONFIG (or [WithConfigPath]) is explicitly set, the file must exist
// and be readable and valid. When KRB5_CONFIG is unset, a missing /etc/krb5.conf
// falls back to the built-in default, while an unreadable or malformed
// /etc/krb5.conf fails closed.
func ResolveDefaultCCache(opts ...DefaultCCacheOption) (DefaultCCacheResolution, error) {
	o := newDefaultCCacheOptions(opts)

	if o.override != "" {
		return finalizeCCacheResolution(o.override, CCacheSourceOverride, "", o.tokens)
	}
	if envName, ok := o.lookupEnv("KRB5CCNAME"); ok && envName != "" {
		return finalizeCCacheResolution(envName, CCacheSourceEnv, "", o.tokens)
	}

	name, source, cfgPath, err := resolveFromConfigLayer(&o)
	if err != nil {
		return DefaultCCacheResolution{}, err
	}
	return finalizeCCacheResolution(name, source, cfgPath, o.tokens)
}

func finalizeCCacheResolution(raw string, source CCacheSource, cfgPath string, tokens tokenResolver) (DefaultCCacheResolution, error) {
	ref, err := parseCCacheNameWith(raw, source, tokens)
	if err != nil {
		return DefaultCCacheResolution{}, err
	}
	return DefaultCCacheResolution{
		Source:     source,
		Scheme:     ref.Scheme,
		Name:       ref.Name,
		Residual:   ref.Residual,
		Path:       ref.Path,
		ConfigPath: cfgPath,
	}, nil
}

func resolveFromConfigLayer(o *defaultCCacheOptions) (string, CCacheSource, string, error) {
	if o.hasConfig {
		return resolveFromParsedConfig(o.cfg, "")
	}
	if o.hasConfigPath {
		if strings.TrimSpace(o.configPath) == "" {
			return "", "", "", &ConfigResolutionError{Kind: ErrConfigMissing}
		}
		return resolveFromExplicitPaths([]string{o.configPath}, o.configLoadOpts)
	}
	if envCfg, ok := o.lookupEnv("KRB5_CONFIG"); ok && envCfg != "" {
		paths := strings.Split(envCfg, string(os.PathListSeparator))
		return resolveFromExplicitPaths(paths, o.configLoadOpts)
	}
	return resolveFromImplicitDefaultConfig(o.defaultConfigPath, o.configLoadOpts)
}

func resolveFromParsedConfig(cfg *config.Config, cfgPath string) (string, CCacheSource, string, error) {
	if cfg.HasUnresolvedDirectives() {
		directives := cfg.UnresolvedDirectives()
		return "", "", "", &ConfigResolutionError{
			Kind:      ErrUnsupportedConfigDirective,
			Directive: directives[0],
		}
	}
	if cfg.LibDefaults.DefaultCCacheNameExplicit() {
		return cfg.LibDefaults.DefaultCCacheName, CCacheSourceConfig, cfgPath, nil
	}
	return defaultCCacheName, CCacheSourceDefault, cfgPath, nil
}

func resolveFromExplicitPaths(paths []string, loadOpts []config.LoadOption) (string, CCacheSource, string, error) {
	var chosenName string
	var chosenPath string
	var firstPath string

	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			return "", "", "", &ConfigResolutionError{Kind: ErrConfigMissing}
		}
		if firstPath == "" {
			firstPath = p
		}
		cfg, err := loadCheckedConfig(p, loadOpts)
		if err != nil {
			return "", "", "", classifyConfigError(err)
		}
		if chosenName == "" && cfg.LibDefaults.DefaultCCacheNameExplicit() {
			chosenName = cfg.LibDefaults.DefaultCCacheName
			chosenPath = p
		}
	}
	if chosenName != "" {
		return chosenName, CCacheSourceConfig, chosenPath, nil
	}
	return defaultCCacheName, CCacheSourceDefault, firstPath, nil
}

func resolveFromImplicitDefaultConfig(defaultPath string, loadOpts []config.LoadOption) (string, CCacheSource, string, error) {
	cfg, err := loadCheckedConfig(defaultPath, loadOpts)
	if err != nil {
		if !errors.Is(err, config.ErrInclude) && errors.Is(err, fs.ErrNotExist) {
			return defaultCCacheName, CCacheSourceDefault, "", nil
		}
		return "", "", "", classifyConfigError(err)
	}
	return resolveFromParsedConfig(cfg, defaultPath)
}

func loadCheckedConfig(path string, loadOpts []config.LoadOption) (*config.Config, error) {
	cfg, err := config.LoadWithOptions(path, loadOpts...)
	if err != nil && cfg == nil {
		return nil, fmt.Errorf("load krb5 config: %w", err)
	}
	if cfg != nil && cfg.HasUnresolvedDirectives() {
		return nil, fmt.Errorf("load krb5 config: %w", err)
	}
	return cfg, nil
}

func classifyConfigError(err error) *ConfigResolutionError {
	if ud, ok := errors.AsType[config.UnsupportedDirective](err); ok {
		return &ConfigResolutionError{
			Kind:      ErrUnsupportedConfigDirective,
			Directive: ud.Directive(),
			Err:       err,
		}
	}
	if errors.Is(err, config.ErrUnsupportedDirective) {
		return &ConfigResolutionError{Kind: ErrUnsupportedConfigDirective, Err: err}
	}
	if _, ok := errors.AsType[config.Invalid](err); ok {
		return &ConfigResolutionError{Kind: ErrConfigMalformed, Err: err}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return &ConfigResolutionError{Kind: ErrConfigMissing, Err: err}
	}
	return &ConfigResolutionError{Kind: ErrConfigUnreadable, Err: err}
}
