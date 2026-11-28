package storetest

import (
	"fmt"
	"reflect"
	"strings"
	"time"
)

var timeType = reflect.TypeOf(time.Time{})

// diff compares got and want structurally. time.Time values are compared
// with Equal (and must be in UTC on the got side); nil and empty slices or
// maps are equal. It returns a list of human-readable differences.
func diff(got, want any) []string {
	var out []string
	diffValue(reflect.ValueOf(got), reflect.ValueOf(want), "", &out)
	return out
}

func joinDiffs(d []string) string {
	if len(d) > 20 {
		d = append(d[:20:20], fmt.Sprintf("... and %d more", len(d)-20))
	}
	return "  " + strings.Join(d, "\n  ")
}

func diffValue(g, w reflect.Value, path string, out *[]string) {
	if !g.IsValid() || !w.IsValid() {
		if g.IsValid() != w.IsValid() {
			*out = append(*out, fmt.Sprintf("%s: validity got=%v want=%v", path, g.IsValid(), w.IsValid()))
		}
		return
	}
	if g.Type() != w.Type() {
		*out = append(*out, fmt.Sprintf("%s: type got=%v want=%v", path, g.Type(), w.Type()))
		return
	}
	if g.Type() == timeType {
		gt := g.Interface().(time.Time)
		wt := w.Interface().(time.Time)
		if !gt.Equal(wt) {
			*out = append(*out, fmt.Sprintf("%s: got %s want %s", path, gt.Format(time.RFC3339Nano), wt.Format(time.RFC3339Nano)))
		} else if !gt.IsZero() && gt.Location() != time.UTC {
			*out = append(*out, fmt.Sprintf("%s: time not in UTC (location %v)", path, gt.Location()))
		}
		return
	}
	switch g.Kind() {
	case reflect.Pointer, reflect.Interface:
		if g.IsNil() || w.IsNil() {
			if g.IsNil() != w.IsNil() {
				*out = append(*out, fmt.Sprintf("%s: nil got=%v want=%v", path, g.IsNil(), w.IsNil()))
			}
			return
		}
		diffValue(g.Elem(), w.Elem(), path, out)
	case reflect.Struct:
		for i := 0; i < g.NumField(); i++ {
			f := g.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			diffValue(g.Field(i), w.Field(i), path+"."+f.Name, out)
		}
	case reflect.Slice, reflect.Array:
		if g.Len() != w.Len() {
			*out = append(*out, fmt.Sprintf("%s: len got=%d want=%d", path, g.Len(), w.Len()))
			return
		}
		for i := 0; i < g.Len(); i++ {
			diffValue(g.Index(i), w.Index(i), fmt.Sprintf("%s[%d]", path, i), out)
		}
	case reflect.Map:
		if g.Len() != w.Len() {
			*out = append(*out, fmt.Sprintf("%s: map len got=%d want=%d", path, g.Len(), w.Len()))
			return
		}
		for _, k := range w.MapKeys() {
			gv := g.MapIndex(k)
			if !gv.IsValid() {
				*out = append(*out, fmt.Sprintf("%s[%v]: missing", path, k))
				continue
			}
			diffValue(gv, w.MapIndex(k), fmt.Sprintf("%s[%v]", path, k), out)
		}
	default:
		if g.Interface() != w.Interface() {
			*out = append(*out, fmt.Sprintf("%s: got %#v want %#v", path, g.Interface(), w.Interface()))
		}
	}
}
