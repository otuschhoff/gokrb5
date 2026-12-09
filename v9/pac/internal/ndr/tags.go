package ndr

import (
	"reflect"
	"slices"
	"strings"
)

const ndrNameSpace = "ndr"

type tags struct {
	// Keep common combinations such as pointer,conformant,varying inline.
	inline   [3]string
	count    int
	overflow []string
	Map      map[string]string
}

// parse the struct field tags and extract the ndr related ones.
// format of tag ndr:"value,key:value1,value2"
func parseTags(st reflect.StructTag) tags {
	s := st.Get(ndrNameSpace)
	var t tags
	if s != "" {
		ndrTags := strings.Trim(s, `"`)
		for tag := range strings.SplitSeq(ndrTags, ",") {
			if key, value, ok := strings.Cut(tag, ":"); ok {
				t.set(key, value)
			} else {
				t.addFlag(tag)
			}
		}
	}
	return t
}

func appendTag(t reflect.StructTag, s string) reflect.StructTag {
	ts := t.Get(ndrNameSpace)
	ts = ndrNameSpace + ":\"" + ts + "," + s + "\""
	return reflect.StructTag(ts)
}

// deferredReferentTag avoids serializing the common PAC pointer tags. Match
// the whole tag so all other flag combinations and metadata use the parser.
func deferredReferentTag(original reflect.StructTag, parsed *tags) reflect.StructTag {
	switch original {
	case `ndr:"` + TagPointer + `"`:
		return `ndr:""`
	case `ndr:"` + TagPointer + `,` + TagConformant + `"`:
		return `ndr:"` + TagConformant + `"`
	case `ndr:"` + TagPointer + `,` + TagConformant + `,` + TagVarying + `"`:
		return `ndr:"` + TagConformant + `,` + TagVarying + `"`
	default:
		parsed.delete(TagPointer)
		return parsed.StructTag()
	}
}

func (t *tags) StructTag() reflect.StructTag {
	mv := t.flags()
	if len(t.Map) != 0 {
		// Copy into separate storage before appending so inline tags can stay on the stack.
		values := make([]string, len(mv), len(mv)+len(t.Map))
		copy(values, mv)
		for key, val := range t.Map {
			values = append(values, key+":"+val)
		}
		mv = values
	}
	s := ndrNameSpace + ":" + `"` + strings.Join(mv, ",") + `"`
	return reflect.StructTag(s)
}

func (t *tags) HasValue(s string) bool {
	return slices.Contains(t.flags(), s)
}

func (t *tags) flags() []string {
	if t.overflow != nil {
		return t.overflow
	}
	return t.inline[:t.count]
}

func (t *tags) addFlag(flag string) {
	if t.overflow == nil && t.count < len(t.inline) {
		t.inline[t.count] = flag
		t.count++
		return
	}
	if t.overflow == nil {
		t.overflow = make([]string, len(t.inline), len(t.inline)+1)
		copy(t.overflow, t.inline[:])
	}
	t.overflow = append(t.overflow, flag)
}

func (t *tags) set(key, value string) {
	if t.Map == nil {
		t.Map = make(map[string]string)
	}
	t.Map[key] = value
}

func (t *tags) delete(s string) {
	if t.overflow != nil {
		if i := slices.Index(t.overflow, s); i >= 0 {
			t.overflow = slices.Delete(t.overflow, i, i+1)
		}
	} else if i := slices.Index(t.inline[:t.count], s); i >= 0 {
		t.count = len(slices.Delete(t.inline[:t.count], i, i+1))
	}
	delete(t.Map, s)
}
