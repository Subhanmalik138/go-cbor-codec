package cbor

import (
	"encoding/hex"
	"math"
	"math/big"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad test hex %q: %v", s, err)
	}
	return b
}

// TestRFC8949AppendixA checks decoding (via diagnostic notation) and
// deterministic re-encoding against the examples in RFC 8949 Appendix A.
func TestRFC8949AppendixA(t *testing.T) {
	cases := []struct{ wire, diag string }{
		{"00", "0"},
		{"01", "1"},
		{"0a", "10"},
		{"17", "23"},
		{"1818", "24"},
		{"1819", "25"},
		{"1864", "100"},
		{"1903e8", "1000"},
		{"1a000f4240", "1000000"},
		{"1b000000e8d4a51000", "1000000000000"},
		{"1bffffffffffffffff", "18446744073709551615"},
		{"20", "-1"},
		{"29", "-10"},
		{"3863", "-100"},
		{"3903e7", "-1000"},
		{"f90000", "0.0"},
		{"f98000", "-0.0"},
		{"f93c00", "1.0"},
		{"fb3ff199999999999a", "1.1"},
		{"f93e00", "1.5"},
		{"f97bff", "65504.0"},
		{"fa47c35000", "100000.0"},
		{"fa7f7fffff", "3.4028234663852886e+38"},
		{"fb7e37e43c8800759c", "1e+300"},
		{"f90001", "5.960464477539063e-08"},
		{"f90400", "6.103515625e-05"},
		{"f9c400", "-4.0"},
		{"fbc010666666666666", "-4.1"},
		{"f97c00", "Infinity"},
		{"f97e00", "NaN"},
		{"f9fc00", "-Infinity"},
		{"fa7f800000", "Infinity"},
		{"fb7ff0000000000000", "Infinity"},
		{"f4", "false"},
		{"f5", "true"},
		{"f6", "null"},
		{"f7", "undefined"},
		{"f0", "simple(16)"},
		{"f820", "simple(32)"},
		{"f8ff", "simple(255)"},
		{"c074323031332d30332d32315432303a30343a30305a", `0("2013-03-21T20:04:00Z")`},
		{"c11a514b67b0", "1(1363896240)"},
		{"d74401020304", "23(h'01020304')"},
		{"d818456449455446", `24(h'6449455446')`},
		{"40", "h''"},
		{"4401020304", "h'01020304'"},
		{"60", `""`},
		{"6161", `"a"`},
		{"6449455446", `"IETF"`},
		{"62225c", `"\"\\"`},
		{"62c3bc", `"ü"`},
		{"63e6b0b4", `"水"`},
		{"64f0908591", `"𐅑"`},
		{"80", "[]"},
		{"83010203", "[1, 2, 3]"},
		{"8301820203820405", "[1, [2, 3], [4, 5]]"},
		{"98190102030405060708090a0b0c0d0e0f101112131415161718181819", "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]"},
		{"a0", "{}"},
		{"a201020304", "{1: 2, 3: 4}"},
		{"a26161016162820203", `{"a": 1, "b": [2, 3]}`},
		{"826161a161626163", `["a", {"b": "c"}]`},
		{"a56161614161626142616361436164614461656145", `{"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}`},
		// Indefinite-length forms decode to the same values; diagnostic
		// notation keeps the [_ marker, re-encoding is definite.
		{"5f42010243030405ff", "(_ h'0102030405')"},
		{"7f657374726561646d696e67ff", `(_ "streaming")`},
		{"9fff", "[_ ]"},
		{"9f018202039f0405ffff", "[_ 1, [2, 3], [_ 4, 5]]"},
		{"83018202039f0405ff", "[1, [2, 3], [_ 4, 5]]"},
		{"83019f0203ff820405", "[1, [_ 2, 3], [4, 5]]"},
		{"9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff", "[_ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]"},
		{"bf61610161629f0203ffff", `{_ "a": 1, "b": [_ 2, 3]}`},
		{"826161bf61626163ff", `["a", {_ "b": "c"}]`},
		{"bf63e6b0b463e6b0b4ff", `{_ "水": "水"}`},
	}
	for _, tc := range cases {
		v, err := Decode(mustHex(t, tc.wire), DecodeOptions{})
		if err != nil {
			t.Errorf("Decode(%s): %v", tc.wire, err)
			continue
		}
		if got := Diagnostic(v); got != tc.diag {
			t.Errorf("Decode(%s) diagnostic = %s, want %s", tc.wire, got, tc.diag)
		}
		// Deterministic re-encoding must round-trip to an equal value.
		encoded, err := Encode(v)
		if err != nil {
			t.Errorf("Encode(Decode(%s)): %v", tc.wire, err)
			continue
		}
		again, err := Decode(encoded, DecodeOptions{Strict: true})
		if err != nil {
			t.Errorf("strict Decode(Encode(Decode(%s))): %v", tc.wire, err)
			continue
		}
		// Indefinite markers disappear; everything else is identical.
		want := strings.ReplaceAll(tc.diag, "[_ ", "[")
		want = strings.ReplaceAll(want, "{_ ", "{")
		if strings.HasPrefix(want, "(_ ") {
			want = strings.TrimSuffix(strings.TrimPrefix(want, "(_ "), ")")
		}
		if got := Diagnostic(again); got != want {
			t.Errorf("round-trip of %s = %s, want %s", tc.wire, got, want)
		}
	}
}

func TestDeterministicMapOrdering(t *testing.T) {
	// RFC 8949 section 4.2.1 example: keys sort by encoded length first.
	v := Map(
		Pair{Text("aa"), Int(0)},
		Pair{Text("z"), Int(0)},
		Pair{Int(100), Int(0)},
		Pair{Int(10), Int(0)},
	)
	encoded, err := Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	// 10 -> 0a, 100 -> 1864, "z" -> 617a, "aa" -> 626161
	want := "a40a00186400617a0062616100"
	if got := hex.EncodeToString(encoded); got != want {
		t.Errorf("Encode = %s, want %s", got, want)
	}
}

func TestIntegerBoundaries(t *testing.T) {
	v, err := Decode(mustHex(t, "3bffffffffffffffff"), DecodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v.Int.String() != "-18446744073709551616" { // -2^64
		t.Errorf("got %s", v.Int)
	}
	encoded, err := Encode(v)
	if err != nil || hex.EncodeToString(encoded) != "3bffffffffffffffff" {
		t.Errorf("re-encode = %x, %v", encoded, err)
	}
	tooBig := BigInt(new(big.Int).Lsh(big.NewInt(1), 64))
	if _, err := Encode(tooBig); err == nil {
		t.Error("encoding 2^64 without a bignum tag should fail")
	}
}

func TestFloatShortestForm(t *testing.T) {
	cases := []struct {
		f    float64
		wire string
	}{
		{0, "f90000"},
		{math.Copysign(0, -1), "f98000"},
		{1.5, "f93e00"},
		{100000, "fa47c35000"},      // not half-representable, exact in single
		{1.1, "fb3ff199999999999a"}, // needs double
		{math.Inf(1), "f97c00"},
		{math.Inf(-1), "f9fc00"},
		{math.NaN(), "f97e00"},
		{5.960464477539063e-08, "f90001"}, // smallest half subnormal
	}
	for _, tc := range cases {
		encoded, err := Encode(Float(tc.f))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(encoded); got != tc.wire {
			t.Errorf("Encode(%v) = %s, want %s", tc.f, got, tc.wire)
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	cases := []struct{ wire, wantSub string }{
		{"", "unexpected end"},
		{"18", "unexpected end"},
		{"8201", "unexpected end"},   // array of 2, one item
		{"430102", "unexpected end"}, // byte string short
		{"0102", "trailing"},         // two top-level items
		{"ff", "break"},              // stray break
		{"1c", "reserved"},           // additional info 28
		{"5c", "reserved"},
		{"fc", "reserved"},
		{"f818", "two-byte form"},           // simple(24) is reserved
		{"f810", "two-byte form"},           // simple(16) must be one byte
		{"62fffe", "UTF-8"},                 // invalid UTF-8 text
		{"a201020103", "duplicate map key"}, // {1:2, 1:3}
		{"9f01", "unterminated"},            // indefinite array, no break
		{"5f6100ff", "wrong major type"},    // text chunk in byte string
		{"5f5f4100ffff", "indefinite-length chunk"},
		{"bf0102", "unterminated"}, // indefinite map, no break
	}
	for _, tc := range cases {
		_, err := Decode(mustHex(t, tc.wire), DecodeOptions{})
		if err == nil {
			t.Errorf("Decode(%s) succeeded, want error containing %q", tc.wire, tc.wantSub)
		} else if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("Decode(%s) error = %q, want substring %q", tc.wire, err, tc.wantSub)
		}
	}
}

func TestStrictMode(t *testing.T) {
	// 0x1800 is 0 in a non-shortest form; 0x9f...ff is indefinite.
	for _, wire := range []string{"1800", "190017", "9f01ff", "7f6161ff"} {
		if _, err := Decode(mustHex(t, wire), DecodeOptions{}); err != nil {
			t.Errorf("lenient Decode(%s): %v", wire, err)
		}
		if _, err := Decode(mustHex(t, wire), DecodeOptions{Strict: true}); err == nil {
			t.Errorf("strict Decode(%s) succeeded, want error", wire)
		}
	}
}

func TestLimits(t *testing.T) {
	deep := strings.Repeat("81", 200) + "00" // 200 nested arrays
	if _, err := Decode(mustHex(t, deep), DecodeOptions{}); err == nil {
		t.Error("deeply nested input should hit MaxDepth")
	}
	if _, err := Decode(mustHex(t, "83010203"), DecodeOptions{MaxItems: 2}); err == nil {
		t.Error("item count should hit MaxItems")
	}
}

func TestJSONConversion(t *testing.T) {
	v := Map(
		Pair{Text("name"), Text("sensor")},
		Pair{Text("raw"), Bytes([]byte{0xde, 0xad})},
		Pair{Text("when"), Tagged(1, Int(1766000000))},
		Pair{Int(10), Bool(true)},
		Pair{Text("missing"), Undefined()},
	)
	raw, err := ToJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"10":true,"missing":{"$cbor_undefined":true},"name":"sensor","raw":{"$cbor_bytes":"dead"},"when":{"$cbor_tag":1,"value":1766000000}}`
	if string(raw) != want {
		t.Errorf("ToJSON = %s\nwant   %s", raw, want)
	}
	// The wrappers round-trip back to the same CBOR (except the integer
	// key 10, which JSON necessarily stringifies).
	back, err := FromJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := back.Lookup("raw"); got == nil || hex.EncodeToString(got.Bytes) != "dead" {
		t.Errorf("bytes wrapper did not round-trip: %+v", got)
	}
	if got := back.Lookup("when"); got == nil || got.Kind != KindTag || got.Tag != 1 {
		t.Errorf("tag wrapper did not round-trip: %+v", got)
	}
	if _, err := ToJSON(Float(math.NaN())); err == nil {
		t.Error("NaN to JSON should fail")
	}
	if _, err := ToJSON(Map(Pair{Array(Int(1)), Int(2)})); err == nil {
		t.Error("array map key to JSON should fail")
	}
}

func TestFromJSONNumbers(t *testing.T) {
	v, err := FromJSON([]byte(`{"big":18446744073709551615,"f":1.5,"n":-7}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Lookup("big"); got.Kind != KindInt || got.Int.String() != "18446744073709551615" {
		t.Errorf("big = %v", Diagnostic(got))
	}
	if got := v.Lookup("f"); got.Kind != KindFloat || got.Float != 1.5 {
		t.Errorf("f = %v", Diagnostic(got))
	}
	encoded, err := Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(encoded, DecodeOptions{Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	// Map order changes to deterministic order; values must not.
	reencoded, err := Encode(decoded)
	if err != nil || string(reencoded) != string(encoded) {
		t.Errorf("round-trip changed encoding: %x vs %x", reencoded, encoded)
	}
}

func TestEncodeRejectsDuplicatesAndBadSimple(t *testing.T) {
	if _, err := Encode(Map(Pair{Text("a"), Int(1)}, Pair{Text("a"), Int(2)})); err == nil {
		t.Error("duplicate keys should fail to encode")
	}
	if _, err := Encode(SimpleValue(24)); err == nil {
		t.Error("simple(24) is reserved and should fail to encode")
	}
}
