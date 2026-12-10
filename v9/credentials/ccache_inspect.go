package credentials

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	defaultInspectClockSkew = 5 * time.Minute
	tgtServiceComponent     = "krbtgt"
	tgtComponentCount       = 2
)

var (
	// ErrNoValidTGT indicates that a credential cache has no non-expired TGT
	// for its default realm.
	ErrNoValidTGT = errors.New("credential cache does not contain a valid TGT")
	// ErrCCachePrincipalMismatch indicates that the ccache default principal
	// does not match the requested username or principal.
	ErrCCachePrincipalMismatch = errors.New("credential cache principal does not match")
	// ErrCCacheRealmMismatch indicates that the ccache default realm does not
	// match the requested realm.
	ErrCCacheRealmMismatch = errors.New("credential cache realm does not match")
)

// CCacheInspection summarizes the identity and TGT validity of a local
// credential cache without contacting a KDC.
type CCacheInspection struct {
	Principal    types.PrincipalName
	Realm        string
	HasValidTGT  bool
	TGTStartTime time.Time
	TGTEndTime   time.Time
	TGTKeyType   int32
}

type inspectOptions struct {
	username          string
	realm             string
	permittedEnctypes []int32
	clockSkew         time.Duration
	now               time.Time
	requireValidTGT   bool
}

// InspectOption configures [InspectCCache] and [CCache.Inspect].
type InspectOption func(*inspectOptions)

// InspectWithUsername validates that the cache's default client principal
// matches username, which may be a bare username ("alice") or include a realm
// ("alice@EXAMPLE.ORG").
func InspectWithUsername(username string) InspectOption {
	return func(o *inspectOptions) {
		o.username = strings.TrimSpace(username)
	}
}

// InspectWithRealm validates that the cache's default realm matches realm
// (case-insensitively).
func InspectWithRealm(realm string) InspectOption {
	return func(o *inspectOptions) {
		o.realm = strings.TrimSpace(realm)
	}
}

// InspectWithPermittedEnctypes validates that all non-configuration entries in
// the cache use one of the specified IANA encryption type IDs.
func InspectWithPermittedEnctypes(ids ...int32) InspectOption {
	cloned := slices.Clone(ids)
	return func(o *inspectOptions) {
		o.permittedEnctypes = slices.Clone(cloned)
	}
}

// InspectWithAESOnly validates that all non-configuration entries in the cache
// use supported AES encryption types.
func InspectWithAESOnly() InspectOption {
	return InspectWithPermittedEnctypes(etypeid.AESEnctypeIDs()...)
}

// InspectWithClockSkew sets the allowed clock skew when checking TGT start
// time validity. Negative values are ignored (default: 5m).
func InspectWithClockSkew(skew time.Duration) InspectOption {
	return func(o *inspectOptions) {
		if skew >= 0 {
			o.clockSkew = skew
		}
	}
}

// InspectWithNow overrides the reference timestamp used for TGT validity checks.
func InspectWithNow(now time.Time) InspectOption {
	return func(o *inspectOptions) {
		o.now = now
	}
}

// InspectRequireValidTGT causes inspection to return [ErrNoValidTGT] if no
// non-expired TGT is present for the cache's default realm.
func InspectRequireValidTGT(required bool) InspectOption {
	return func(o *inspectOptions) {
		o.requireValidTGT = required
	}
}

// InspectCCache loads the credential cache at path (supporting any scheme
// accepted by [LoadCCache]) and inspects its identity, TGT validity, and
// optional policy constraints without contacting a KDC.
func InspectCCache(path string, opts ...InspectOption) (CCacheInspection, error) {
	cc, err := LoadCCache(path)
	if err != nil {
		return CCacheInspection{}, fmt.Errorf("load credential cache for inspection: %w", err)
	}
	return cc.Inspect(opts...)
}

// Inspect reports the default client principal, realm, and TGT validity of c
// and checks any configured username, realm, or permitted-enctype constraints.
func (c *CCache) Inspect(opts ...InspectOption) (CCacheInspection, error) {
	if c == nil {
		return CCacheInspection{}, errors.New("credential cache is nil")
	}
	cfg := inspectOptions{
		clockSkew: defaultInspectClockSkew,
		now:       time.Now().UTC(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	result := CCacheInspection{
		Principal: types.PrincipalName{
			NameType:   c.DefaultPrincipal.PrincipalName.NameType,
			NameString: slices.Clone(c.DefaultPrincipal.PrincipalName.NameString),
		},
		Realm: c.DefaultPrincipal.Realm,
	}

	if tgt := c.findBestTGT(cfg.now, cfg.clockSkew); tgt != nil {
		result.HasValidTGT = true
		result.TGTStartTime = tgt.StartTime
		result.TGTEndTime = tgt.EndTime
		result.TGTKeyType = tgt.Key.KeyType
	}

	if err := validateInspectIdentity(result, cfg.username, cfg.realm); err != nil {
		return result, err
	}
	if len(cfg.permittedEnctypes) > 0 {
		if err := c.ValidateEnctypes(cfg.permittedEnctypes); err != nil {
			return result, err
		}
	}
	if cfg.requireValidTGT && !result.HasValidTGT {
		return result, ErrNoValidTGT
	}
	return result, nil
}

func (c *CCache) findBestTGT(now time.Time, clockSkew time.Duration) *Credential {
	var best *Credential
	for _, cred := range c.GetEntries() {
		name := cred.Server.PrincipalName.NameString
		if len(name) != tgtComponentCount || name[0] != tgtServiceComponent ||
			!types.RealmEqual(name[1], c.DefaultPrincipal.Realm) {
			continue
		}
		if !cred.EndTime.After(now) {
			continue
		}
		if !cred.StartTime.IsZero() && cred.StartTime.After(now.Add(clockSkew)) {
			continue
		}
		if best == nil || cred.EndTime.After(best.EndTime) {
			best = cred
		}
	}
	return best
}

func validateInspectIdentity(info CCacheInspection, expectedUser, expectedRealm string) error {
	if expectedUser != "" {
		wantPrinc, wantRealm := splitExpectedUser(expectedUser)
		gotPrinc := info.Principal.PrincipalNameString()
		if gotPrinc != wantPrinc {
			return fmt.Errorf("%w: got %q, want %q", ErrCCachePrincipalMismatch, gotPrinc, wantPrinc)
		}
		if wantRealm != "" && !types.RealmEqual(info.Realm, wantRealm) {
			return fmt.Errorf("%w: got %q, want %q", ErrCCacheRealmMismatch, info.Realm, wantRealm)
		}
	}
	if expectedRealm != "" && !types.RealmEqual(info.Realm, expectedRealm) {
		return fmt.Errorf("%w: got %q, want %q", ErrCCacheRealmMismatch, info.Realm, expectedRealm)
	}
	return nil
}

func splitExpectedUser(user string) (string, string) {
	if idx := strings.LastIndex(user, "@"); idx >= 0 {
		return user[:idx], user[idx+1:]
	}
	return user, ""
}
