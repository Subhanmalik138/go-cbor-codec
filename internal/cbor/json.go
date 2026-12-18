package cbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// ToJSON converts a Value to JSON. CBOR is a superset of JSON, so the items
// JSON cannot express get explicit wrappers instead of being silently
// mangled:
//
//	byte string  -> {"$cbor_bytes": "<hex>"}
//	tag          -> {"$cbor_tag": 1, "value": ...}
//	undefined    -> {"$cbor_undefined": true}
//	simple(n)    -> {"$cbor_simple": n}
//
// Map keys must be text, integers or booleans; integer and boolean keys are
// stringified ("10", "true"). Array/map keys and non-finite floats are an
// error. Integers keep full precision.
func ToJSON(v *Value) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJSON(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJSON(buf *bytes.Buffer, v *Value) error {
	switch v.Kind {
	case KindInt:
		buf.WriteString(v.Int.String())
	case KindBytes:
		fmt.Fprintf(buf, `{"$cbor_bytes":%q}`, hex.EncodeToString(v.Bytes))
	case KindText:
		raw, _ := json.Marshal(v.Text)
		buf.Write(raw)
	case KindArray:
		buf.WriteByte('[')
		for i, item := range v.Array {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJSON(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case KindMap:
		// Sort keys for stable output; the wire order is not meaningful
		// once keys have been stringified.
		type kv struct{ key, val string }
		var entries []kv
		for _, p := range v.Map {
			key, err := jsonKey(p.Key)
			if err != nil {
				return err
			}
			var vb bytes.Buffer
			if err := writeJSON(&vb, p.Value); err != nil {
				return err
			}
			entries = append(entries, kv{key, vb.String()})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].key < entries[j].key })
		buf.WriteByte('{')
		for i, e := range entries {
			if i > 0 {
				buf.WriteByte(',')
			}
			raw, _ := json.Marshal(e.key)
			buf.Write(raw)
			buf.WriteByte(':')
			buf.WriteString(e.val)
		}
		buf.WriteByte('}')
	case KindTag:
		fmt.Fprintf(buf, `{"$cbor_tag":%d,"value":`, v.Tag)
		if err := writeJSON(buf, v.Inner); err != nil {
			return err
		}
		buf.WriteByte('}')
	case KindBool:
		buf.WriteString(strconv.FormatBool(v.Bool))
	case KindNull:
		buf.WriteString("null")
	case KindUndefined:
		buf.WriteString(`{"$cbor_undefined":true}`)
	case KindSimple:
		fmt.Fprintf(buf, `{"$cbor_simple":%d}`, v.Simple)
	case KindFloat:
		if math.IsNaN(v.Float) || math.IsInf(v.Float, 0) {
			return errNotFinite
		}
		buf.WriteString(strconv.FormatFloat(v.Float, 'g', -1, 64))
	default:
		return fmt.Errorf("cbor: unknown kind %d", int(v.Kind))
	}
	return nil
}

func jsonKey(k *Value) (string, error) {
	switch k.Kind {
	case KindText:
		return k.Text, nil
	case KindInt:
		return k.Int.String(), nil
	case KindBool:
		return strconv.FormatBool(k.Bool), nil
	}
	return "", fmt.Errorf("cbor: map key %s has no JSON representation", Diagnostic(k))
}

// FromJSON parses JSON into a Value. Integer-syntax numbers become CBOR
// integers at full precision; numbers with a fraction or exponent become
// floats. The wrapper objects produced by ToJSON are recognised and turned
// back into the original CBOR items, so JSON round-trips losslessly for
// byte strings, tags, undefined and simple values.
func FromJSON(data []byte) (*Value, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("cbor: invalid JSON: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("cbor: trailing data after JSON value")
	}
	return fromJSONValue(raw)
}

func fromJSONValue(raw any) (*Value, error) {
	switch t := raw.(type) {
	case nil:
		return Null(), nil
	case bool:
		return Bool(t), nil
	case string:
		return Text(t), nil
	case json.Number:
		s := t.String()
		if !strings.ContainsAny(s, ".eE") {
			if n, ok := new(big.Int).SetString(s, 10); ok {
				return BigInt(n), nil
			}
		}
		f, err := t.Float64()
		if err != nil {
			return nil, fmt.Errorf("cbor: bad JSON number %q", s)
		}
		return Float(f), nil
	case []any:
		items := make([]*Value, 0, len(t))
		for _, e := range t {
			v, err := fromJSONValue(e)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
		}
		return &Value{Kind: KindArray, Array: items}, nil
	case map[string]any:
		if v, handled, err := fromJSONWrapper(t); handled {
			return v, err
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]Pair, 0, len(t))
		for _, k := range keys {
			v, err := fromJSONValue(t[k])
			if err != nil {
				return nil, err
			}
			pairs = append(pairs, Pair{Key: Text(k), Value: v})
		}
		return &Value{Kind: KindMap, Map: pairs}, nil
	}
	return nil, fmt.Errorf("cbor: unsupported JSON value %T", raw)
}

func fromJSONWrapper(m map[string]any) (*Value, bool, error) {
	if hexStr, ok := m["$cbor_bytes"]; ok && len(m) == 1 {
		s, ok := hexStr.(string)
		if !ok {
			return nil, true, fmt.Errorf("cbor: $cbor_bytes must be a hex string")
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, true, fmt.Errorf("cbor: bad $cbor_bytes hex: %w", err)
		}
		return Bytes(b), true, nil
	}
	if _, ok := m["$cbor_undefined"]; ok && len(m) == 1 {
		return Undefined(), true, nil
	}
	if code, ok := m["$cbor_simple"]; ok && len(m) == 1 {
		n, err := jsonUint(code)
		if err != nil || n > 255 {
			return nil, true, fmt.Errorf("cbor: $cbor_simple must be an integer in 0..255")
		}
		return SimpleValue(uint8(n)), true, nil
	}
	if tag, ok := m["$cbor_tag"]; ok && len(m) == 2 {
		innerRaw, hasValue := m["value"]
		if !hasValue {
			return nil, true, fmt.Errorf("cbor: $cbor_tag wrapper needs a \"value\" field")
		}
		n, err := jsonUint(tag)
		if err != nil {
			return nil, true, fmt.Errorf("cbor: $cbor_tag must be a non-negative integer")
		}
		inner, err := fromJSONValue(innerRaw)
		if err != nil {
			return nil, true, err
		}
		return Tagged(n, inner), true, nil
	}
	return nil, false, nil
}

func jsonUint(raw any) (uint64, error) {
	num, ok := raw.(json.Number)
	if !ok {
		return 0, fmt.Errorf("not a number")
	}
	return strconv.ParseUint(num.String(), 10, 64)
}
