package cbor

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"unicode/utf8"
)

// DecodeOptions bounds what the decoder will accept. The zero value is
// usable: it applies the defaults documented on each field.
type DecodeOptions struct {
	// MaxDepth caps nesting of arrays, maps and tags. Default 128.
	// A deeply nested item from an untrusted peer is a stack-exhaustion
	// vector, so the limit is always enforced.
	MaxDepth int
	// MaxItems caps the total number of data items decoded, which bounds
	// allocation from a header that claims a huge array. Default 1<<20.
	MaxItems int
	// Strict rejects encodings that are well-formed but not in core
	// deterministic form: non-shortest arguments and indefinite lengths.
	Strict bool
	// AllowDuplicateKeys permits a map to repeat a key. By default a
	// repeated key (compared by encoded bytes) is an error, matching
	// RFC 8949 section 5.6 guidance for generic decoders.
	AllowDuplicateKeys bool
}

func (o DecodeOptions) withDefaults() DecodeOptions {
	if o.MaxDepth <= 0 {
		o.MaxDepth = 128
	}
	if o.MaxItems <= 0 {
		o.MaxItems = 1 << 20
	}
	return o
}

// Error is a decode failure carrying the byte offset where it was detected,
// so CLI users can find the offending byte in a hex dump.
type Error struct {
	Offset int
	Msg    string
}

func (e *Error) Error() string { return fmt.Sprintf("cbor: offset %d: %s", e.Offset, e.Msg) }

// Decode parses exactly one CBOR data item. Trailing bytes are an error;
// use DecodeStream-style repeated calls via a Decoder for sequences.
func Decode(data []byte, opts DecodeOptions) (*Value, error) {
	d := &decoder{data: data, opts: opts.withDefaults()}
	v, err := d.item(0)
	if err != nil {
		return nil, err
	}
	if d.pos != len(data) {
		return nil, &Error{d.pos, fmt.Sprintf("%d trailing byte(s) after top-level item", len(data)-d.pos)}
	}
	return v, nil
}

type decoder struct {
	data  []byte
	pos   int
	items int
	opts  DecodeOptions
}

func (d *decoder) fail(offset int, format string, args ...any) error {
	return &Error{offset, fmt.Sprintf(format, args...)}
}

func (d *decoder) byte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, d.fail(d.pos, "unexpected end of input")
	}
	b := d.data[d.pos]
	d.pos++
	return b, nil
}

func (d *decoder) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.data)-d.pos) {
		return nil, d.fail(d.pos, "unexpected end of input: need %d byte(s), have %d", n, len(d.data)-d.pos)
	}
	b := d.data[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return b, nil
}

// argument reads the additional-information value for a head byte. It
// returns the argument and whether it was the indefinite-length marker (31).
// width is the number of argument bytes, used by strict-mode checks.
func (d *decoder) argument(ai byte, headOffset int) (arg uint64, indefinite bool, width int, err error) {
	switch {
	case ai < 24:
		return uint64(ai), false, 0, nil
	case ai == 24:
		b, e := d.byte()
		return uint64(b), false, 1, e
	case ai == 25:
		raw, e := d.take(2)
		if e != nil {
			return 0, false, 0, e
		}
		return uint64(raw[0])<<8 | uint64(raw[1]), false, 2, nil
	case ai == 26:
		raw, e := d.take(4)
		if e != nil {
			return 0, false, 0, e
		}
		v := uint64(0)
		for _, b := range raw {
			v = v<<8 | uint64(b)
		}
		return v, false, 4, nil
	case ai == 27:
		raw, e := d.take(8)
		if e != nil {
			return 0, false, 0, e
		}
		v := uint64(0)
		for _, b := range raw {
			v = v<<8 | uint64(b)
		}
		return v, false, 8, nil
	case ai == 31:
		return 0, true, 0, nil
	default: // 28, 29, 30 are reserved
		return 0, false, 0, d.fail(headOffset, "reserved additional information %d", ai)
	}
}

// checkShortest enforces, in strict mode, that an argument used the
// narrowest width that can hold it.
func (d *decoder) checkShortest(arg uint64, width, headOffset int) error {
	if !d.opts.Strict {
		return nil
	}
	min := 0
	switch {
	case arg >= 1<<32:
		min = 8
	case arg >= 1<<16:
		min = 4
	case arg >= 256:
		min = 2
	case arg >= 24:
		min = 1
	}
	if width != min {
		return d.fail(headOffset, "non-shortest argument encoding: %d in %d byte(s)", arg, width)
	}
	return nil
}

func (d *decoder) item(depth int) (*Value, error) {
	if depth > d.opts.MaxDepth {
		return nil, d.fail(d.pos, "nesting deeper than MaxDepth %d", d.opts.MaxDepth)
	}
	d.items++
	if d.items > d.opts.MaxItems {
		return nil, d.fail(d.pos, "more than MaxItems %d data items", d.opts.MaxItems)
	}
	headOffset := d.pos
	head, err := d.byte()
	if err != nil {
		return nil, err
	}
	major, ai := head>>5, head&0x1f

	// Major type 7 carries floats and simple values in the head itself.
	if major == 7 {
		return d.simpleOrFloat(ai, headOffset)
	}

	arg, indefinite, width, err := d.argument(ai, headOffset)
	if err != nil {
		return nil, err
	}

	switch major {
	case 0: // unsigned integer
		if indefinite {
			return nil, d.fail(headOffset, "indefinite length on major type 0")
		}
		if err := d.checkShortest(arg, width, headOffset); err != nil {
			return nil, err
		}
		return Uint(arg), nil
	case 1: // negative integer: value is -1 - arg
		if indefinite {
			return nil, d.fail(headOffset, "indefinite length on major type 1")
		}
		if err := d.checkShortest(arg, width, headOffset); err != nil {
			return nil, err
		}
		n := new(big.Int).SetUint64(arg)
		n.Add(n, big.NewInt(1)).Neg(n)
		return &Value{Kind: KindInt, Int: n}, nil
	case 2, 3: // byte string / text string
		return d.string(major, arg, indefinite, width, headOffset)
	case 4: // array
		if err := d.checkShortest(arg, width, headOffset); err != nil {
			return nil, err
		}
		return d.array(arg, indefinite, depth, headOffset)
	case 5: // map
		if err := d.checkShortest(arg, width, headOffset); err != nil {
			return nil, err
		}
		return d.mapping(arg, indefinite, depth, headOffset)
	case 6: // tag
		if indefinite {
			return nil, d.fail(headOffset, "indefinite length on major type 6")
		}
		if err := d.checkShortest(arg, width, headOffset); err != nil {
			return nil, err
		}
		inner, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		return Tagged(arg, inner), nil
	}
	return nil, d.fail(headOffset, "unreachable major type %d", major)
}

func (d *decoder) string(major byte, arg uint64, indefinite bool, width, headOffset int) (*Value, error) {
	if !indefinite {
		if err := d.checkShortest(arg, width, headOffset); err != nil {
			return nil, err
		}
		raw, err := d.take(arg)
		if err != nil {
			return nil, err
		}
		if major == 2 {
			return Bytes(raw), nil
		}
		if !utf8.Valid(raw) {
			return nil, d.fail(headOffset, "text string is not valid UTF-8")
		}
		return Text(string(raw)), nil
	}
	// Indefinite length: a run of definite-length chunks of the same major
	// type, ended by the "break" byte 0xff. Chunks must not themselves be
	// indefinite (RFC 8949 section 3.2.3).
	if d.opts.Strict {
		return nil, d.fail(headOffset, "indefinite-length string in strict mode")
	}
	var buf []byte
	for {
		if d.pos >= len(d.data) {
			return nil, d.fail(d.pos, "unterminated indefinite-length string")
		}
		if d.data[d.pos] == 0xff {
			d.pos++
			break
		}
		chunkOffset := d.pos
		chunk, err := d.item(0)
		if err != nil {
			return nil, err
		}
		if major == 2 && chunk.Kind != KindBytes || major == 3 && chunk.Kind != KindText {
			return nil, d.fail(chunkOffset, "chunk of indefinite-length string has wrong major type")
		}
		if chunk.Indefinite {
			return nil, d.fail(chunkOffset, "indefinite-length chunk inside indefinite-length string")
		}
		if major == 2 {
			buf = append(buf, chunk.Bytes...)
		} else {
			buf = append(buf, chunk.Text...)
		}
	}
	if major == 2 {
		v := Bytes(buf)
		v.Indefinite = true
		return v, nil
	}
	v := Text(string(buf))
	v.Indefinite = true
	return v, nil
}

func (d *decoder) array(arg uint64, indefinite bool, depth, headOffset int) (*Value, error) {
	if indefinite && d.opts.Strict {
		return nil, d.fail(headOffset, "indefinite-length array in strict mode")
	}
	var items []*Value
	for {
		if indefinite {
			if d.pos >= len(d.data) {
				return nil, d.fail(d.pos, "unterminated indefinite-length array")
			}
			if d.data[d.pos] == 0xff {
				d.pos++
				break
			}
		} else if uint64(len(items)) >= arg {
			break
		}
		item, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	v := &Value{Kind: KindArray, Array: items, Indefinite: indefinite}
	if v.Array == nil {
		v.Array = []*Value{}
	}
	return v, nil
}

func (d *decoder) mapping(arg uint64, indefinite bool, depth, headOffset int) (*Value, error) {
	if indefinite && d.opts.Strict {
		return nil, d.fail(headOffset, "indefinite-length map in strict mode")
	}
	var pairs []Pair
	seen := map[string]struct{}{}
	for {
		if indefinite {
			if d.pos >= len(d.data) {
				return nil, d.fail(d.pos, "unterminated indefinite-length map")
			}
			if d.data[d.pos] == 0xff {
				d.pos++
				break
			}
		} else if uint64(len(pairs)) >= arg {
			break
		}
		keyOffset := d.pos
		key, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		if !d.opts.AllowDuplicateKeys {
			encoded, err := Encode(key)
			if err != nil {
				return nil, err
			}
			if _, dup := seen[string(encoded)]; dup {
				return nil, d.fail(keyOffset, "duplicate map key %s", Diagnostic(key))
			}
			seen[string(encoded)] = struct{}{}
		}
		value, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, Pair{Key: key, Value: value})
	}
	v := &Value{Kind: KindMap, Map: pairs, Indefinite: indefinite}
	if v.Map == nil {
		v.Map = []Pair{}
	}
	return v, nil
}

func (d *decoder) simpleOrFloat(ai byte, headOffset int) (*Value, error) {
	switch {
	case ai < 20:
		return SimpleValue(ai), nil
	case ai == 20:
		return Bool(false), nil
	case ai == 21:
		return Bool(true), nil
	case ai == 22:
		return Null(), nil
	case ai == 23:
		return Undefined(), nil
	case ai == 24:
		code, err := d.byte()
		if err != nil {
			return nil, err
		}
		if code < 32 {
			// 0-19 must use the one-byte form; 20-23 have dedicated kinds;
			// 24-31 are reserved.
			return nil, d.fail(headOffset, "simple value %d must not use the two-byte form", code)
		}
		return SimpleValue(code), nil
	case ai == 25: // half-precision float
		raw, err := d.take(2)
		if err != nil {
			return nil, err
		}
		return Float(decodeHalf(uint16(raw[0])<<8 | uint16(raw[1]))), nil
	case ai == 26: // single-precision float
		raw, err := d.take(4)
		if err != nil {
			return nil, err
		}
		bits := uint32(0)
		for _, b := range raw {
			bits = bits<<8 | uint32(b)
		}
		return Float(float64(math.Float32frombits(bits))), nil
	case ai == 27: // double-precision float
		raw, err := d.take(8)
		if err != nil {
			return nil, err
		}
		bits := uint64(0)
		for _, b := range raw {
			bits = bits<<8 | uint64(b)
		}
		return Float(math.Float64frombits(bits)), nil
	case ai == 31:
		return nil, d.fail(headOffset, "unexpected \"break\" outside indefinite-length item")
	default:
		return nil, d.fail(headOffset, "reserved additional information %d", ai)
	}
}

var errNotFinite = errors.New("cbor: non-finite float has no JSON representation")
