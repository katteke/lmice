package toml

import (
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// Decode fills v, a pointer to a struct, from a table Parse gave. A field
// takes the key its `toml:"key"` tag names (a field without one, or with
// "-", takes none). Supported field types: string, bool, int, int64,
// uint64, float64, a pointer to one of those (nil when the key is missing),
// a struct, a slice and a map[string] of any of them, and any (the value
// as Parse gave it). A key that is missing leaves its field as it was, so
// a default is set before Decode.
//
// A value of the wrong type is an error naming its key. A key with no
// field is not: Decode returns those keys, dotted and sorted, so a setting
// a newer program wrote is named rather than fatal (an entry of an array of
// tables is named by its name key when it has one, else by its index:
// device.laptop.future, fleet.restore.0.future).
func Decode(t map[string]any, v any) (unknown []string, err error) {
	target := reflect.ValueOf(v)
	if target.Kind() != reflect.Pointer || target.Elem().Kind() != reflect.Struct {
		return nil, fmt.Errorf("toml.Decode needs a pointer to a struct, not %T", v)
	}
	d := &decoder{}
	if err := d.structValue(t, target.Elem(), ""); err != nil {
		return nil, err
	}
	sort.Strings(d.unknown)
	return d.unknown, nil
}

type decoder struct{ unknown []string }

// tagged is a struct's fields by their key.
func tagged(t reflect.Type) map[string]int {
	out := map[string]int{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("toml"), ",")
		if key != "" && key != "-" && f.IsExported() {
			out[key] = i
		}
	}
	return out
}

func (d *decoder) structValue(t map[string]any, v reflect.Value, at string) error {
	fields := tagged(v.Type())
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		i, ok := fields[k]
		if !ok {
			d.unknown = append(d.unknown, at+k)
			continue
		}
		if err := d.value(t[k], v.Field(i), at+k); err != nil {
			return err
		}
	}
	return nil
}

// kind names a value's TOML type, for an error.
func kind(value any) string {
	switch value.(type) {
	case string:
		return "a string"
	case int64:
		return "an integer"
	case float64:
		return "a float"
	case bool:
		return "true or false"
	case []any:
		return "an array"
	case map[string]any:
		return "a table"
	}
	return fmt.Sprintf("%T", value)
}

func (d *decoder) value(value any, v reflect.Value, at string) error {
	wrong := func(want string) error {
		return fmt.Errorf("%s is %s, not %s", at, want, kind(value))
	}
	switch v.Kind() {
	case reflect.Interface:
		v.Set(reflect.ValueOf(value))
	case reflect.Pointer:
		inner := reflect.New(v.Type().Elem())
		if err := d.value(value, inner.Elem(), at); err != nil {
			return err
		}
		v.Set(inner)
	case reflect.String:
		s, ok := value.(string)
		if !ok {
			return wrong("a string")
		}
		v.SetString(s)
	case reflect.Bool:
		b, ok := value.(bool)
		if !ok {
			return wrong("true or false")
		}
		v.SetBool(b)
	case reflect.Int, reflect.Int64:
		n, ok := value.(int64)
		if !ok {
			return wrong("an integer")
		}
		if v.OverflowInt(n) {
			return fmt.Errorf("%s: %d is too large", at, n)
		}
		v.SetInt(n)
	case reflect.Uint64:
		n, ok := value.(int64)
		if !ok {
			return wrong("a whole number")
		}
		if n < 0 {
			return fmt.Errorf("%s is a whole number, not %d", at, n)
		}
		v.SetUint(uint64(n))
	case reflect.Float64:
		switch n := value.(type) {
		case float64:
			v.SetFloat(n)
		case int64:
			if math.Abs(float64(n)) > 1<<53 {
				return fmt.Errorf("%s: %d is too large for a float", at, n)
			}
			v.SetFloat(float64(n))
		default:
			return wrong("a number")
		}
	case reflect.Slice:
		items, ok := value.([]any)
		if !ok {
			return wrong("an array")
		}
		out := reflect.MakeSlice(v.Type(), len(items), len(items))
		for i, item := range items {
			name := strconv.Itoa(i)
			if t, ok := item.(map[string]any); ok {
				if s, ok := t["name"].(string); ok {
					name = s
				}
			}
			if err := d.value(item, out.Index(i), at+"."+name); err != nil {
				return err
			}
		}
		v.Set(out)
	case reflect.Map:
		t, ok := value.(map[string]any)
		if !ok || v.Type().Key().Kind() != reflect.String {
			return wrong("a table")
		}
		out := reflect.MakeMapWithSize(v.Type(), len(t))
		for k, item := range t {
			inner := reflect.New(v.Type().Elem()).Elem()
			if err := d.value(item, inner, at+"."+k); err != nil {
				return err
			}
			out.SetMapIndex(reflect.ValueOf(k).Convert(v.Type().Key()), inner)
		}
		v.Set(out)
	case reflect.Struct:
		t, ok := value.(map[string]any)
		if !ok {
			return wrong("a table")
		}
		return d.structValue(t, v, at+".")
	default:
		return fmt.Errorf("%s: toml.Decode cannot fill a %s", at, v.Type())
	}
	return nil
}
