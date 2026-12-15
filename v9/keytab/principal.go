package keytab

import (
	"errors"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// Principal identifies a keytab principal.
type Principal struct {
	Realm      string
	Components []string
	NameType   int32
}

func (p Principal) String() string {
	components := make([]string, len(p.Components))
	for i, component := range p.Components {
		components[i] = escapePrincipalPart(component)
	}
	name := strings.Join(components, "/")
	return name + "@" + escapePrincipalPart(p.Realm)
}

func escapePrincipalPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '/', '@', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case 0:
			b.WriteString(`\0`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ParsePrincipal parses a principal name with MIT-style backslash escapes.
func ParsePrincipal(s string) (Principal, error) {
	enterprise, err := classifyPrincipalName(s)
	if err != nil {
		return Principal{}, err
	}
	return splitPrincipalName(s, enterprise)
}

// classifyPrincipalName counts the unescaped realm separators in s and reports
// whether the name is an enterprise principal with an embedded '@'.
func classifyPrincipalName(s string) (bool, error) {
	const enterpriseSeparatorCount = 2
	escaped := false
	unescapedAts := 0
	for _, r := range s {
		if escaped {
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '@':
			unescapedAts++
		}
	}
	if unescapedAts > enterpriseSeparatorCount {
		return false, errors.New("principal contains too many realm separators")
	}
	return unescapedAts == enterpriseSeparatorCount, nil
}

// principalSplitter holds the state while splitting a principal name into
// components and realm.
type principalSplitter struct {
	p                 Principal
	part              strings.Builder
	inRealm           bool
	enterprise        bool
	firstEnterpriseAt bool
}

// splitPrincipalName splits s into components and realm. Enterprise names keep
// the first unescaped '@' literally inside the component.
func splitPrincipalName(s string, enterprise bool) (Principal, error) {
	var sp principalSplitter
	sp.enterprise = enterprise
	sp.firstEnterpriseAt = true
	escaped := false
	for _, r := range s {
		if escaped {
			writePrincipalEscape(&sp.part, r)
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '@':
			if err := sp.realmSeparator(); err != nil {
				return Principal{}, err
			}
		case '/':
			if err := sp.componentSeparator(r); err != nil {
				return Principal{}, err
			}
		default:
			sp.part.WriteRune(r)
		}
	}
	if escaped {
		return Principal{}, errors.New("principal ends with an incomplete escape")
	}
	return sp.finish()
}

// writePrincipalEscape writes the escaped form of r to part.
func writePrincipalEscape(part *strings.Builder, r rune) {
	switch r {
	case 'n':
		part.WriteByte('\n')
	case 't':
		part.WriteByte('\t')
	case 'b':
		part.WriteByte('\b')
	case '0':
		part.WriteByte(0)
	default:
		part.WriteRune(r)
	}
}

// appendPart ends the current component and appends it to the principal.
func (sp *principalSplitter) appendPart() error {
	if sp.part.Len() == 0 {
		return errors.New("principal contains an empty component")
	}
	sp.p.Components = append(sp.p.Components, sp.part.String())
	sp.part.Reset()
	return nil
}

// realmSeparator handles an unescaped '@'.
func (sp *principalSplitter) realmSeparator() error {
	if sp.enterprise && sp.firstEnterpriseAt {
		sp.part.WriteByte('@')
		sp.firstEnterpriseAt = false
		return nil
	}
	if sp.inRealm {
		return errors.New("principal contains multiple realm separators")
	}
	if err := sp.appendPart(); err != nil {
		return err
	}
	sp.inRealm = true
	return nil
}

// componentSeparator handles an unescaped '/'; enterprise names keep it
// literally.
func (sp *principalSplitter) componentSeparator(r rune) error {
	if sp.enterprise {
		sp.part.WriteRune(r)
		return nil
	}
	if sp.inRealm {
		return errors.New("realm contains an unescaped component separator")
	}
	return sp.appendPart()
}

// finish stores the final part as the realm or last component and assigns the
// name type.
func (sp *principalSplitter) finish() (Principal, error) {
	if sp.part.Len() == 0 {
		if sp.inRealm {
			return Principal{}, errors.New("principal contains an empty realm")
		}
		return Principal{}, errors.New("principal contains an empty component")
	}
	if sp.inRealm {
		sp.p.Realm = sp.part.String()
	} else {
		sp.p.Components = append(sp.p.Components, sp.part.String())
	}
	if sp.enterprise {
		sp.p.NameType = nametype.KRB_NT_ENTERPRISE
	} else {
		sp.p.NameType = nametype.KRB_NT_PRINCIPAL
	}
	return sp.p, nil
}

func principalMatches(candidate, requested Principal) bool {
	if requested.Realm != "" && !types.RealmEqual(candidate.Realm, requested.Realm) {
		return false
	}
	if len(candidate.Components) != len(requested.Components) {
		return false
	}
	for i := range requested.Components {
		if candidate.Components[i] != requested.Components[i] {
			return false
		}
	}
	return true
}
