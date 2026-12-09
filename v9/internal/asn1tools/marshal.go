package asn1tools

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

type fieldTag struct {
	optional      bool
	omitempty     bool
	explicit      bool
	generalString bool
	hasTag        bool
	tag           int
	application   bool
	set           bool
	rawParams     string
}

func parseASN1Tag(raw string) fieldTag {
	ft := fieldTag{rawParams: raw}
	if raw == "" {
		return ft
	}
	for part := range strings.SplitSeq(raw, ",") {
		switch {
		case part == "optional":
			ft.optional = true
		case part == "omitempty":
			ft.omitempty = true
		case part == "explicit":
			ft.explicit = true
		case part == "generalstring":
			ft.generalString = true
		case part == "application":
			ft.application = true
		case part == "set":
			ft.set = true
		case strings.HasPrefix(part, "tag:"):
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "tag:")); err == nil {
				ft.hasTag = true
				ft.tag = n
			}
		}
	}
	return ft
}

// Marshal encodes v using Go's standard encoding/asn1, adding support for
// RFC 4120 GeneralString (universal tag 27) on struct fields and string slices
// tagged with `asn1:"generalstring,..."`.
func Marshal(v any) ([]byte, error) {
	if v == nil {
		return nil, errors.New("asn1tools: cannot marshal nil")
	}
	rv := reflect.ValueOf(v)
	if !typeHasGeneralString(rv.Type()) {
		b, err := asn1.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("marshal asn1: %w", err)
		}
		return b, nil
	}
	return marshalValue(rv)
}

func typeHasGeneralString(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct {
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			if strings.Contains(f.Tag.Get("asn1"), "generalstring") || typeHasGeneralString(f.Type) {
				return true
			}
		}
		return false
	}
	if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		return typeHasGeneralString(t.Elem())
	}
	return false
}

func marshalValue(rv reflect.Value) ([]byte, error) {
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil, errors.New("asn1tools: cannot marshal nil pointer")
		}
		rv = rv.Elem()
	}
	if rv.Kind() == reflect.Struct {
		return marshalStruct(rv)
	}
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		return marshalSlice(rv)
	}
	b, err := asn1.Marshal(rv.Interface())
	if err != nil {
		return nil, fmt.Errorf("marshal asn1 value: %w", err)
	}
	return b, nil
}

func marshalSlice(rv reflect.Value) ([]byte, error) {
	var buf bytes.Buffer
	for i := range rv.Len() {
		elemBytes, err := marshalValue(rv.Index(i))
		if err != nil {
			return nil, err
		}
		buf.Write(elemBytes)
	}
	b, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      buf.Bytes(),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal asn1 sequence: %w", err)
	}
	return b, nil
}

func marshalStruct(rv reflect.Value) ([]byte, error) {
	rt := rv.Type()
	var buf bytes.Buffer
	for i := range rt.NumField() {
		sf := rt.Field(i)
		if !sf.IsExported() {
			continue
		}
		fv := rv.Field(i)
		ft := parseASN1Tag(sf.Tag.Get("asn1"))
		if (ft.optional || ft.omitempty) && isASN1Empty(fv) {
			continue
		}
		encoded, err := marshalStructField(fv, ft)
		if err != nil {
			return nil, fmt.Errorf("marshal field %s: %w", sf.Name, err)
		}
		buf.Write(encoded)
	}
	b, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      buf.Bytes(),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal asn1 struct: %w", err)
	}
	return b, nil
}

func marshalStructField(fv reflect.Value, ft fieldTag) ([]byte, error) {
	if ft.generalString {
		return marshalGeneralStringField(fv, ft)
	}
	if !typeHasGeneralString(fv.Type()) {
		return marshalStdField(fv, ft)
	}
	inner, err := marshalValue(fv)
	if err != nil {
		return nil, err
	}
	return wrapTagIfNeeded(inner, ft)
}

func marshalStdField(fv reflect.Value, ft fieldTag) ([]byte, error) {
	if ft.rawParams == "" {
		b, err := asn1.Marshal(fv.Interface())
		if err != nil {
			return nil, fmt.Errorf("marshal field: %w", err)
		}
		return b, nil
	}
	b, err := asn1.MarshalWithParams(fv.Interface(), ft.rawParams)
	if err != nil {
		return nil, fmt.Errorf("marshal field with params %q: %w", ft.rawParams, err)
	}
	return b, nil
}

func marshalGeneralStringField(fv reflect.Value, ft fieldTag) ([]byte, error) {
	inner, err := marshalGeneralStringValue(fv)
	if err != nil {
		return nil, err
	}
	return wrapTagIfNeeded(inner, ft)
}

func marshalGeneralStringValue(fv reflect.Value) ([]byte, error) {
	if fv.Kind() == reflect.String {
		b, err := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagGeneralString,
			IsCompound: false,
			Bytes:      []byte(fv.String()),
		})
		if err != nil {
			return nil, fmt.Errorf("marshal generalstring: %w", err)
		}
		return b, nil
	}
	if fv.Kind() != reflect.Slice || fv.Type().Elem().Kind() != reflect.String {
		return nil, fmt.Errorf("generalstring unsupported on %s", fv.Type())
	}
	elems := make([]asn1.RawValue, fv.Len())
	for i := range fv.Len() {
		elems[i] = asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagGeneralString,
			IsCompound: false,
			Bytes:      []byte(fv.Index(i).String()),
		}
	}
	b, err := asn1.Marshal(elems)
	if err != nil {
		return nil, fmt.Errorf("marshal generalstring slice: %w", err)
	}
	return b, nil
}

func wrapTagIfNeeded(inner []byte, ft fieldTag) ([]byte, error) {
	if !ft.hasTag {
		return inner, nil
	}
	class := asn1.ClassContextSpecific
	if ft.application {
		class = asn1.ClassApplication
	}
	if ft.explicit {
		b, err := asn1.Marshal(asn1.RawValue{
			Class:      class,
			Tag:        ft.tag,
			IsCompound: true,
			Bytes:      inner,
		})
		if err != nil {
			return nil, fmt.Errorf("wrap explicit tag %d: %w", ft.tag, err)
		}
		return b, nil
	}
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(inner, &rv); err != nil {
		return nil, fmt.Errorf("unwrap implicit tag %d: %w", ft.tag, err)
	}
	rv.Class = class
	rv.Tag = ft.tag
	rv.FullBytes = nil
	b, err := asn1.Marshal(rv)
	if err != nil {
		return nil, fmt.Errorf("wrap implicit tag %d: %w", ft.tag, err)
	}
	return b, nil
}

func isASN1Empty(v reflect.Value) bool {
	k := v.Kind()
	if k == reflect.Slice || k == reflect.Map || k == reflect.String {
		return v.Len() == 0
	}
	if k == reflect.Pointer || k == reflect.Interface {
		return v.IsNil()
	}
	return v.IsZero()
}
