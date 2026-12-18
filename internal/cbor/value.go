// Package cbor implements a zero-dependency codec for CBOR, the Concise
// Binary Object Representation defined by RFC 8949.
//
// Decoding produces a generic Value tree that preserves everything the wire
// format can express: arbitrary-precision integers (major types 0 and 1),
// byte and text strings, arrays, maps with non-string keys, tags, simple
// values and half/single/double floats. Encoding always emits the RFC 8949
// section 4.2 core deterministic form: shortest-form arguments, definite
// lengths, map keys sorted by their encoded bytes, and the shortest float
// width that round-trips.
package cbor

import (
	"fmt"
	"math/big"
)

// Kind identifies which CBOR data item a Value holds.
type Kind int

const (
	KindInt       Kind = iota // major type 0 or 1, arbitrary precision
	KindBytes                 // major type 2
	KindText                  // major type 3
	KindArray                 // major type 4
	KindMap                   // major type 5
	KindTag                   // major type 6 wrapping another Value
	KindBool                  // simple values 20 and 21
	KindNull                  // simple value 22
	KindUndefined             // simple value 23
	KindSimple                // any other simple value
	KindFloat                 // half, single or double precision float
)

func (k Kind) String() string {
	switch k {
	case KindInt:
		return "int"
	case KindBytes:
		return "bytes"
	case KindText:
		return "text"
	case KindArray:
		return "array"
	case KindMap:
		return "map"
	case KindTag:
		return "tag"
	case KindBool:
		return "bool"
	case KindNull:
		return "null"
	case KindUndefined:
		return "undefined"
	case KindSimple:
		return "simple"
	case KindFloat:
		return "float"
	}
	return fmt.Sprintf("kind(%d)", int(k))
}

// Pair is one key/value entry of a CBOR map. Keys are full Values: CBOR
// allows integers, arrays and even maps as keys, unlike JSON.
type Pair struct {
	Key   *Value
	Value *Value
}

// Value is one decoded CBOR data item. Only the fields matching Kind are
// meaningful.
type Value struct {
	Kind  Kind
	Int   *big.Int // KindInt
	Bytes []byte   // KindBytes
	Text  string   // KindText
	Array []*Value // KindArray
	Map   []Pair   // KindMap, in wire order
	Tag   uint64   // KindTag: the tag number
	Inner *Value   // KindTag: the tagged item
	Bool  bool     // KindBool
	// Simple holds the simple-value code for KindSimple (0-19 and 32-255;
	// 20-23 decode to the dedicated bool/null/undefined kinds).
	Simple uint8
	Float  float64 // KindFloat

	// Indefinite reports that an array, map, byte string or text string was
	// encoded with indefinite length. It is metadata for inspection only:
	// re-encoding always produces definite lengths.
	Indefinite bool
}

// Constructors keep call sites readable.

func Int(n int64) *Value { return &Value{Kind: KindInt, Int: big.NewInt(n)} }

func Uint(n uint64) *Value {
	return &Value{Kind: KindInt, Int: new(big.Int).SetUint64(n)}
}

func BigInt(n *big.Int) *Value { return &Value{Kind: KindInt, Int: new(big.Int).Set(n)} }

func Bytes(b []byte) *Value {
	cp := make([]byte, len(b))
	copy(cp, b)
	return &Value{Kind: KindBytes, Bytes: cp}
}

func Text(s string) *Value { return &Value{Kind: KindText, Text: s} }

func Array(items ...*Value) *Value { return &Value{Kind: KindArray, Array: items} }

func Map(pairs ...Pair) *Value { return &Value{Kind: KindMap, Map: pairs} }

func Tagged(tag uint64, inner *Value) *Value {
	return &Value{Kind: KindTag, Tag: tag, Inner: inner}
}

func Bool(b bool) *Value { return &Value{Kind: KindBool, Bool: b} }

func Null() *Value { return &Value{Kind: KindNull} }

func Undefined() *Value { return &Value{Kind: KindUndefined} }

func SimpleValue(code uint8) *Value { return &Value{Kind: KindSimple, Simple: code} }

func Float(f float64) *Value { return &Value{Kind: KindFloat, Float: f} }

// Lookup returns the value for a text key in a map, or nil.
func (v *Value) Lookup(key string) *Value {
	if v == nil || v.Kind != KindMap {
		return nil
	}
	for _, p := range v.Map {
		if p.Key.Kind == KindText && p.Key.Text == key {
			return p.Value
		}
	}
	return nil
}
