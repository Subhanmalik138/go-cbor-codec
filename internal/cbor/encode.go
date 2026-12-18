package cbor

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"sort"
	"unicode/utf8"
)

// Encode serializes v in RFC 8949 section 4.2 core deterministic form:
// shortest-form arguments, definite lengths, map keys sorted length-first
// then bytewise by their encoding, and floats at the shortest width that
// round-trips (NaN becomes the canonical half-precision 0xf97e00).
// Deterministic output is what makes CBOR usable for signing and hashing:
// the same value always produces the same bytes.
func Encode(v *Value) ([]byte, error) {
	var buf bytes.Buffer
	if err := encode(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeHead(buf *bytes.Buffer, major byte, arg uint64) {
	mt := major << 5
	switch {
	case arg < 24:
		buf.WriteByte(mt | byte(arg))
	case arg < 256:
		buf.WriteByte(mt | 24)
		buf.WriteByte(byte(arg))
	case arg < 1<<16:
		buf.WriteByte(mt | 25)
		buf.WriteByte(byte(arg >> 8))
		buf.WriteByte(byte(arg))
	case arg < 1<<32:
		buf.WriteByte(mt | 26)
		for shift := 24; shift >= 0; shift -= 8 {
			buf.WriteByte(byte(arg >> shift))
		}
	default:
		buf.WriteByte(mt | 27)
		for shift := 56; shift >= 0; shift -= 8 {
			buf.WriteByte(byte(arg >> shift))
		}
	}
}

var (
	maxUint64 = new(big.Int).SetUint64(math.MaxUint64)
	minInt    = func() *big.Int { // -2^64, the smallest major-type-1 value
		n := new(big.Int).Lsh(big.NewInt(1), 64)
		return n.Neg(n)
	}()
)

func encode(buf *bytes.Buffer, v *Value) error {
	if v == nil {
		return fmt.Errorf("cbor: cannot encode nil Value")
	}
	switch v.Kind {
	case KindInt:
		if v.Int == nil {
			return fmt.Errorf("cbor: KindInt with nil Int")
		}
		if v.Int.Sign() >= 0 {
			if v.Int.Cmp(maxUint64) > 0 {
				return fmt.Errorf("cbor: integer %s exceeds uint64; wrap it in tag 2 (bignum) explicitly", v.Int)
			}
			writeHead(buf, 0, v.Int.Uint64())
			return nil
		}
		if v.Int.Cmp(minInt) < 0 {
			return fmt.Errorf("cbor: integer %s is below -2^64; wrap it in tag 3 (bignum) explicitly", v.Int)
		}
		// arg = -1 - value
		arg := new(big.Int).Neg(v.Int)
		arg.Sub(arg, big.NewInt(1))
		writeHead(buf, 1, arg.Uint64())
		return nil
	case KindBytes:
		writeHead(buf, 2, uint64(len(v.Bytes)))
		buf.Write(v.Bytes)
		return nil
	case KindText:
		if !utf8.ValidString(v.Text) {
			return fmt.Errorf("cbor: text string is not valid UTF-8")
		}
		writeHead(buf, 3, uint64(len(v.Text)))
		buf.WriteString(v.Text)
		return nil
	case KindArray:
		writeHead(buf, 4, uint64(len(v.Array)))
		for _, item := range v.Array {
			if err := encode(buf, item); err != nil {
				return err
			}
		}
		return nil
	case KindMap:
		return encodeMap(buf, v)
	case KindTag:
		writeHead(buf, 6, v.Tag)
		return encode(buf, v.Inner)
	case KindBool:
		if v.Bool {
			buf.WriteByte(0xf5)
		} else {
			buf.WriteByte(0xf4)
		}
		return nil
	case KindNull:
		buf.WriteByte(0xf6)
		return nil
	case KindUndefined:
		buf.WriteByte(0xf7)
		return nil
	case KindSimple:
		switch {
		case v.Simple < 20:
			buf.WriteByte(0xe0 | v.Simple)
		case v.Simple >= 32:
			buf.WriteByte(0xf8)
			buf.WriteByte(v.Simple)
		default:
			return fmt.Errorf("cbor: simple value %d is reserved or has a dedicated kind", v.Simple)
		}
		return nil
	case KindFloat:
		encodeFloat(buf, v.Float)
		return nil
	}
	return fmt.Errorf("cbor: unknown kind %d", int(v.Kind))
}

func encodeMap(buf *bytes.Buffer, v *Value) error {
	type entry struct {
		key, value []byte
	}
	entries := make([]entry, 0, len(v.Map))
	seen := map[string]struct{}{}
	for _, p := range v.Map {
		key, err := Encode(p.Key)
		if err != nil {
			return err
		}
		if _, dup := seen[string(key)]; dup {
			return fmt.Errorf("cbor: duplicate map key %s", Diagnostic(p.Key))
		}
		seen[string(key)] = struct{}{}
		value, err := Encode(p.Value)
		if err != nil {
			return err
		}
		entries = append(entries, entry{key, value})
	}
	// Core deterministic ordering: shorter encodings first, then bytewise.
	// This is why {10: 0, 100: 0, "z": 0, "aa": 0} sorts 10, 100, "z", "aa"
	// rather than in numeric or lexicographic key order.
	sort.Slice(entries, func(i, j int) bool {
		if len(entries[i].key) != len(entries[j].key) {
			return len(entries[i].key) < len(entries[j].key)
		}
		return bytes.Compare(entries[i].key, entries[j].key) < 0
	})
	writeHead(buf, 5, uint64(len(entries)))
	for _, e := range entries {
		buf.Write(e.key)
		buf.Write(e.value)
	}
	return nil
}

// encodeFloat writes the shortest of half/single/double that preserves the
// value exactly, per RFC 8949 section 4.2.2.
func encodeFloat(buf *bytes.Buffer, f float64) {
	if math.IsNaN(f) {
		buf.Write([]byte{0xf9, 0x7e, 0x00})
		return
	}
	if half, ok := encodeHalf(f); ok {
		buf.WriteByte(0xf9)
		buf.WriteByte(byte(half >> 8))
		buf.WriteByte(byte(half))
		return
	}
	if float64(float32(f)) == f {
		bits := math.Float32bits(float32(f))
		buf.WriteByte(0xfa)
		for shift := 24; shift >= 0; shift -= 8 {
			buf.WriteByte(byte(bits >> shift))
		}
		return
	}
	bits := math.Float64bits(f)
	buf.WriteByte(0xfb)
	for shift := 56; shift >= 0; shift -= 8 {
		buf.WriteByte(byte(bits >> shift))
	}
}

// decodeHalf converts an IEEE 754 binary16 bit pattern to float64,
// including subnormals, infinities and NaN.
func decodeHalf(bits uint16) float64 {
	sign := 1.0
	if bits>>15 != 0 {
		sign = -1
	}
	exp := int(bits>>10) & 0x1f
	frac := float64(bits & 0x3ff)
	switch {
	case exp == 0:
		return sign * math.Ldexp(frac/1024, -14)
	case exp == 31:
		if frac == 0 {
			return sign * math.Inf(1)
		}
		return math.NaN()
	default:
		return sign * math.Ldexp(1+frac/1024, exp-15)
	}
}

// encodeHalf reports whether f is exactly representable in binary16 and, if
// so, its bit pattern. The check is done by round-tripping through the
// candidate pattern rather than by bit surgery on the double, which keeps
// subnormal edge cases honest.
func encodeHalf(f float64) (uint16, bool) {
	if math.IsInf(f, 0) {
		if f > 0 {
			return 0x7c00, true
		}
		return 0xfc00, true
	}
	if f == 0 {
		if math.Signbit(f) {
			return 0x8000, true
		}
		return 0x0000, true
	}
	sign := uint16(0)
	abs := f
	if f < 0 {
		sign, abs = 0x8000, -f
	}
	frac, exp := math.Frexp(abs) // abs = frac * 2^exp, frac in [0.5, 1)
	// Normal binary16: value = (1 + m/1024) * 2^(e-15), e in 1..30.
	e := exp - 1 + 15
	mantissa := (frac*2 - 1) * 1024
	if e >= 1 && e <= 30 && mantissa == math.Trunc(mantissa) {
		bits := sign | uint16(e)<<10 | uint16(mantissa)
		if decodeHalf(bits) == f {
			return bits, true
		}
	}
	// Subnormal binary16: value = (m/1024) * 2^-14, m in 1..1023.
	m := abs / math.Ldexp(1, -24)
	if m >= 1 && m <= 1023 && m == math.Trunc(m) {
		bits := sign | uint16(m)
		if decodeHalf(bits) == f {
			return bits, true
		}
	}
	return 0, false
}
