package plist

import (
	"reflect"
	"sort"
	"strings"
	"sync"
)

// field describes one plist-visible struct field after embedded structs have
// been flattened.
type field struct {
	name      string // plist key
	index     []int  // reflect index path (through embedded structs)
	typ       reflect.Type
	omitEmpty bool
	tagged    bool // name came from a tag
}

var fieldCache sync.Map // reflect.Type -> []field

// cachedFields returns the flattened plist fields of struct type t.
func cachedFields(t reflect.Type) []field {
	if f, ok := fieldCache.Load(t); ok {
		return f.([]field)
	}
	f, _ := fieldCache.LoadOrStore(t, typeFields(t))
	return f.([]field)
}

// parseTag splits a `plist:"Name,opt,..."` tag.
func parseTag(tag string) (name string, omitEmpty bool) {
	name, opts, _ := strings.Cut(tag, ",")
	for opts != "" {
		var o string
		o, opts, _ = strings.Cut(opts, ",")
		if o == "omitempty" {
			omitEmpty = true
		}
	}
	return name, omitEmpty
}

// typeFields walks t breadth-first like encoding/json: fields of embedded
// structs are promoted; on a name conflict the shallowest field wins, then a
// tagged field; remaining ties drop the name entirely.
func typeFields(t reflect.Type) []field {
	type queued struct {
		typ   reflect.Type
		index []int
	}
	current := []queued{}
	next := []queued{{typ: t}}
	visited := map[reflect.Type]bool{}
	taken := map[string]bool{} // names claimed (or made ambiguous) at a shallower depth
	var fields []field

	for len(next) > 0 {
		current, next = next, current[:0]
		var depthFields []field
		for _, q := range current {
			if visited[q.typ] {
				continue
			}
			visited[q.typ] = true
			for i := 0; i < q.typ.NumField(); i++ {
				sf := q.typ.Field(i)
				tag := sf.Tag.Get("plist")
				if tag == "-" {
					continue
				}
				if sf.Anonymous {
					ft := sf.Type
					if ft.Kind() == reflect.Pointer {
						ft = ft.Elem()
					}
					if !sf.IsExported() && ft.Kind() != reflect.Struct {
						continue
					}
				} else if !sf.IsExported() {
					continue
				}
				name, omit := parseTag(tag)
				index := make([]int, len(q.index)+1)
				copy(index, q.index)
				index[len(q.index)] = i

				ft := sf.Type
				if ft.Name() == "" && ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if sf.Anonymous && name == "" && ft.Kind() == reflect.Struct && ft != timeType {
					next = append(next, queued{typ: ft, index: index})
					continue
				}
				if sf.Anonymous && !sf.IsExported() {
					// unexported embedded non-struct (or tagged unexported): skip
					continue
				}
				f := field{name: name, index: index, typ: sf.Type, omitEmpty: omit, tagged: name != ""}
				if f.name == "" {
					f.name = sf.Name
				}
				depthFields = append(depthFields, f)
			}
		}
		// Resolve conflicts at this depth.
		byName := map[string][]field{}
		for _, f := range depthFields {
			byName[f.name] = append(byName[f.name], f)
		}
		for _, f := range depthFields {
			if taken[f.name] {
				continue // shallower field dominates (or already resolved)
			}
			cands := byName[f.name]
			taken[f.name] = true
			if len(cands) == 1 {
				fields = append(fields, cands[0])
				continue
			}
			var tagged []field
			for _, c := range cands {
				if c.tagged {
					tagged = append(tagged, c)
				}
			}
			if len(tagged) == 1 {
				fields = append(fields, tagged[0])
			}
			// otherwise ambiguous: dropped
		}
	}
	sort.SliceStable(fields, func(i, j int) bool {
		a, b := fields[i].index, fields[j].index
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
	return fields
}
