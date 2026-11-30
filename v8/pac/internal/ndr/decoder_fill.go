package ndr

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
)

type unionSelection struct {
	tag   reflect.Value
	field string
}

func (dec *Decoder) fillStruct(v reflect.Value, localDef *deferredQueue) error {
	dec.current = append(dec.current, v.Type().Name())
	var selection unionSelection
	for i := 0; i < v.NumField(); i++ {
		fieldName := v.Type().Field(i).Name
		if !v.Field(i).CanSet() {
			return fmt.Errorf("NDR field %s cannot be set", fieldName)
		}
		dec.current = append(dec.current, fieldName)
		skip, err := dec.skipUnionField(v, i, &selection)
		if err != nil {
			return err
		}
		if skip {
			dec.current = dec.current[:len(dec.current)-1]
			continue
		}
		if err := dec.fillStructField(v, i, localDef); err != nil {
			return err
		}
		dec.current = dec.current[:len(dec.current)-1]
	}
	// Keep the full field path on errors, including errors in nested structs.
	dec.current = dec.current[:len(dec.current)-1]
	return nil
}

func (dec *Decoder) skipUnionField(v reflect.Value, i int, selection *unionSelection) (bool, error) {
	structTag := v.Type().Field(i).Tag
	ndrTag := parseTags(structTag)
	if !selection.tag.IsValid() {
		selection.tag = dec.isUnion(v.Field(i), structTag)
		return false, nil
	}
	if selection.field == "" {
		var err error
		selection.field, err = unionSelectedField(v, selection.tag)
		if err != nil {
			return false, fmt.Errorf("could not determine selected union value field for %s with discriminat"+
				" tag %s: %v", v.Type().Name(), selection.tag, err)
		}
	}
	return ndrTag.HasValue(TagUnionField) && v.Type().Field(i).Name != selection.field, nil
}

func (dec *Decoder) fillStructField(parent reflect.Value, i int, localDef *deferredQueue) error {
	v := parent.Field(i)
	tag := parent.Type().Field(i).Tag
	if v.Type().Implements(reflect.TypeFor[RawBytes]()) &&
		v.Type().Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		return dec.fillRawField(parent, v, tag, localDef)
	}
	if err := dec.fill(v, tag, localDef); err != nil {
		return fmt.Errorf("could not fill struct field(%s): %w", strings.Join(dec.current, "/"), err)
	}
	return nil
}

func (dec *Decoder) fillRawField(
	parent reflect.Value,
	v reflect.Value,
	tag reflect.StructTag,
	localDef *deferredQueue,
) error {
	tag, err := addSizeToTag(parent, v, tag)
	if err != nil {
		return fmt.Errorf("could not get rawbytes field(%s) size: %w", strings.Join(dec.current, "/"), err)
	}
	ptr, err := dec.isPointer(v, tag, localDef)
	if err != nil {
		return fmt.Errorf("could not process struct field(%s): %w", strings.Join(dec.current, "/"), err)
	}
	if ptr {
		return nil
	}
	if err := dec.readRawBytes(v, tag); err != nil {
		return fmt.Errorf("could not fill raw bytes struct field(%s): %w", strings.Join(dec.current, "/"), err)
	}
	return nil
}

func (dec *Decoder) fillScalar(v reflect.Value) error {
	// Avoid boxing uint32 without changing reflect.Set's behavior for defined types.
	if v.CanSet() && v.Type() == reflect.TypeFor[uint32]() {
		n, err := dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not fill uint32: %w", err)
		}
		v.SetUint(uint64(n))
		return nil
	}

	i, err := dec.readScalar(v.Kind())
	if err != nil {
		return fmt.Errorf("could not fill %s: %w", v.Type().Name(), err)
	}
	v.Set(reflect.ValueOf(i))
	return nil
}

func (dec *Decoder) readScalar(kind reflect.Kind) (any, error) {
	switch kind {
	case reflect.Bool:
		return dec.readBool()
	case reflect.Float32:
		return dec.readFloat32()
	case reflect.Float64:
		return dec.readFloat64()
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return dec.readInteger(kind)
	case reflect.Invalid, reflect.Int, reflect.Uint, reflect.Uintptr, reflect.Complex64, reflect.Complex128,
		reflect.Array, reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer,
		reflect.Slice, reflect.String, reflect.Struct, reflect.UnsafePointer:
	}
	return nil, errors.New("unsupported type")
}

func (dec *Decoder) readInteger(kind reflect.Kind) (any, error) {
	switch kind {
	case reflect.Uint8:
		return dec.readUint8()
	case reflect.Uint16:
		return dec.readUint16()
	case reflect.Uint32:
		return dec.readUint32()
	case reflect.Uint64:
		return dec.readUint64()
	case reflect.Int8:
		return dec.readInt8()
	case reflect.Int16:
		return dec.readInt16()
	case reflect.Int32:
		return dec.readInt32()
	case reflect.Int64:
		return dec.readInt64()
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Uint, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128,
		reflect.Array, reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer,
		reflect.Slice, reflect.String, reflect.Struct, reflect.UnsafePointer:
	}
	return nil, errors.New("unsupported type")
}

func (dec *Decoder) fillString(v reflect.Value, tag reflect.StructTag) error {
	// Strings are always varying, even without an explicit tag.
	ndrTag := parseTags(tag)
	conformant := ndrTag.HasValue(TagConformant)
	s, err := dec.readScalarString(conformant)
	if err != nil {
		if conformant {
			return fmt.Errorf("could not fill with conformant varying string: %w", err)
		}
		return fmt.Errorf("could not fill with varying string: %w", err)
	}
	// Avoid boxing without accepting defined string types that reflect.Set rejects.
	if v.CanSet() && v.Type() == reflect.TypeFor[string]() {
		v.SetString(s)
		return nil
	}
	v.Set(reflect.ValueOf(s))
	return nil
}

func (dec *Decoder) fillSlice(v reflect.Value, tag reflect.StructTag, localDef *deferredQueue) error {
	if v.Type().Implements(reflect.TypeFor[RawBytes]()) && v.Type().Elem().Kind() == reflect.Uint8 {
		if err := dec.readRawBytes(v, tag); err != nil {
			return fmt.Errorf("could not fill raw bytes struct field(%s): %w", strings.Join(dec.current, "/"), err)
		}
		return nil
	}
	ndrTag := parseTags(tag)
	conformant := ndrTag.HasValue(TagConformant)
	varying := ndrTag.HasValue(TagVarying)
	if ndrTag.HasValue(TagPipe) {
		return dec.fillPipe(v, tag)
	}
	_, t := sliceDimensions(v.Type())
	if t.Kind() == reflect.String && !ndrTag.HasValue(subStringArrayValue) {
		return dec.readStringsArray(v, tag, localDef)
	}
	if conformant && varying {
		return dec.fillConformantVaryingArray(v, tag, localDef)
	}
	if varying {
		return dec.fillVaryingArray(v, tag, localDef)
	}
	return dec.fillConformantArray(v, tag, localDef)
}
