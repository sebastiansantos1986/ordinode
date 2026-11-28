package plist

import (
	"fmt"
	"math"
	"reflect"
	"strconv"
	"time"
)

// UnmarshalTypeError reports a plist value that cannot be stored in the Go
// value at Path (e.g. "Command.RequestType", "Items[3]").
type UnmarshalTypeError struct {
	Path  string       // key path of the offending value
	Value string       // plist type: "string", "integer", "dict", ...
	Type  reflect.Type // Go destination type
	Msg   string       // optional detail (e.g. "overflows int8")
}

func (e *UnmarshalTypeError) Error() string {
	msg := fmt.Sprintf("plist: cannot unmarshal %s into Go value of type %s at %q", e.Value, e.Type, e.Path)
	if e.Msg != "" {
		msg += ": " + e.Msg
	}
	return msg
}

func plistKind(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "bool"
	case int64, uint64:
		return "integer"
	case float64:
		return "real"
	case time.Time:
		return "date"
	case []byte:
		return "data"
	case map[string]any:
		return "dict"
	case []any:
		return "array"
	case nil:
		return "null"
	}
	return fmt.Sprintf("%T", v)
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// assign stores generic value src into dst (settable).
func assign(dst reflect.Value, src any, path string) error {
	if src == nil {
		return nil // binary null: leave untouched
	}
	mismatch := func(msg string) error {
		p := path
		if p == "" {
			p = "<root>"
		}
		return &UnmarshalTypeError{Path: p, Value: plistKind(src), Type: dst.Type(), Msg: msg}
	}

	// Pointers: allocate and descend.
	if dst.Kind() == reflect.Pointer {
		if dst.IsNil() {
			nv := reflect.New(dst.Type().Elem())
			if err := assign(nv.Elem(), src, path); err != nil {
				return err
			}
			dst.Set(nv)
			return nil
		}
		return assign(dst.Elem(), src, path)
	}

	if dst.Kind() == reflect.Interface {
		if dst.NumMethod() != 0 {
			gv := reflect.ValueOf(src)
			if gv.Type().AssignableTo(dst.Type()) {
				dst.Set(gv)
				return nil
			}
			return mismatch("")
		}
		dst.Set(reflect.ValueOf(src))
		return nil
	}

	if dst.Type() == timeType {
		t, ok := src.(time.Time)
		if !ok {
			return mismatch("")
		}
		dst.Set(reflect.ValueOf(t))
		return nil
	}

	switch dst.Kind() {
	case reflect.String:
		s, ok := src.(string)
		if !ok {
			return mismatch("")
		}
		dst.SetString(s)
		return nil
	case reflect.Bool:
		b, ok := src.(bool)
		if !ok {
			return mismatch("")
		}
		dst.SetBool(b)
		return nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		var i int64
		switch n := src.(type) {
		case int64:
			i = n
		case uint64:
			return mismatch("overflows " + dst.Type().String())
		case float64:
			if n != math.Trunc(n) || n < math.MinInt64 || n >= math.MaxInt64 {
				return mismatch("not an integral value in range")
			}
			i = int64(n)
		default:
			return mismatch("")
		}
		if dst.OverflowInt(i) {
			return mismatch(strconv.FormatInt(i, 10) + " overflows " + dst.Type().String())
		}
		dst.SetInt(i)
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		var u uint64
		switch n := src.(type) {
		case int64:
			if n < 0 {
				return mismatch("negative value " + strconv.FormatInt(n, 10))
			}
			u = uint64(n)
		case uint64:
			u = n
		case float64:
			if n != math.Trunc(n) || n < 0 || n >= math.MaxUint64 {
				return mismatch("not an integral value in range")
			}
			u = uint64(n)
		default:
			return mismatch("")
		}
		if dst.OverflowUint(u) {
			return mismatch(strconv.FormatUint(u, 10) + " overflows " + dst.Type().String())
		}
		dst.SetUint(u)
		return nil
	case reflect.Float32, reflect.Float64:
		var f float64
		switch n := src.(type) {
		case float64:
			f = n
		case int64:
			f = float64(n)
		case uint64:
			f = float64(n)
		default:
			return mismatch("")
		}
		if dst.Kind() == reflect.Float32 && !math.IsInf(f, 0) && !math.IsNaN(f) && math.Abs(f) > math.MaxFloat32 {
			return mismatch("overflows float32")
		}
		dst.SetFloat(f)
		return nil
	case reflect.Slice:
		if dst.Type().Elem().Kind() == reflect.Uint8 {
			b, ok := src.([]byte)
			if !ok {
				return mismatch("")
			}
			nb := reflect.MakeSlice(dst.Type(), len(b), len(b))
			reflect.Copy(nb, reflect.ValueOf(b))
			dst.Set(nb)
			return nil
		}
		a, ok := src.([]any)
		if !ok {
			return mismatch("")
		}
		ns := reflect.MakeSlice(dst.Type(), len(a), len(a))
		for i, e := range a {
			if err := assign(ns.Index(i), e, path+"["+strconv.Itoa(i)+"]"); err != nil {
				return err
			}
		}
		dst.Set(ns)
		return nil
	case reflect.Array:
		if b, ok := src.([]byte); ok && dst.Type().Elem().Kind() == reflect.Uint8 {
			if len(b) != dst.Len() {
				return mismatch(fmt.Sprintf("data length %d != %d", len(b), dst.Len()))
			}
			reflect.Copy(dst, reflect.ValueOf(b))
			return nil
		}
		a, ok := src.([]any)
		if !ok {
			return mismatch("")
		}
		if len(a) > dst.Len() {
			return mismatch(fmt.Sprintf("array length %d exceeds %d", len(a), dst.Len()))
		}
		for i := 0; i < dst.Len(); i++ {
			if i < len(a) {
				if err := assign(dst.Index(i), a[i], path+"["+strconv.Itoa(i)+"]"); err != nil {
					return err
				}
			} else {
				dst.Index(i).SetZero()
			}
		}
		return nil
	case reflect.Map:
		if dst.Type().Key().Kind() != reflect.String {
			return mismatch("map key type is not a string")
		}
		d, ok := src.(map[string]any)
		if !ok {
			return mismatch("")
		}
		if dst.IsNil() {
			dst.Set(reflect.MakeMapWithSize(dst.Type(), len(d)))
		}
		et := dst.Type().Elem()
		kt := dst.Type().Key()
		for k, v := range d {
			ev := reflect.New(et).Elem()
			if v == nil {
				continue
			}
			if err := assign(ev, v, joinPath(path, k)); err != nil {
				return err
			}
			dst.SetMapIndex(reflect.ValueOf(k).Convert(kt), ev)
		}
		return nil
	case reflect.Struct:
		d, ok := src.(map[string]any)
		if !ok {
			return mismatch("")
		}
		for _, f := range cachedFields(dst.Type()) {
			v, present := d[f.name]
			if !present || v == nil {
				continue
			}
			fv, err := fieldForSet(dst, f.index)
			if err != nil {
				return fmt.Errorf("plist: %s: %w", joinPath(path, f.name), err)
			}
			if err := assign(fv, v, joinPath(path, f.name)); err != nil {
				return err
			}
		}
		return nil
	}
	return mismatch("unsupported destination type")
}

// fieldForSet walks index, allocating nil embedded pointers.
func fieldForSet(v reflect.Value, index []int) (reflect.Value, error) {
	for i, x := range index {
		if i > 0 && v.Kind() == reflect.Pointer {
			if v.IsNil() {
				if !v.CanSet() {
					return reflect.Value{}, fmt.Errorf("cannot set embedded pointer to unexported struct %s", v.Type().Elem())
				}
				v.Set(reflect.New(v.Type().Elem()))
			}
			v = v.Elem()
		}
		v = v.Field(x)
	}
	return v, nil
}
