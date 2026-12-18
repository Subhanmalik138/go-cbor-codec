# CBORLab — CBOR Codec & Inspector CLI (Go)

A zero-dependency encoder, decoder and command-line inspector for
[CBOR](https://www.rfc-editor.org/rfc/rfc8949) (RFC 8949), the binary data
format behind COSE signatures, WebAuthn attestation, and a lot of
constrained-device telemetry. CBOR gives you JSON's data model — plus byte
strings, non-string map keys, tags and half-precision floats — in roughly
half the bytes, with a deterministic encoding form you can safely hash and
sign.

```console
$ cborlab demo
diagnostic: {"fw": h'010402', "ts": 1(1766000000), "device": "temp-01", "temp_c": 21.5, "battery": 87, "samples": [21, 22, 21]}
hex:        a662667743010402627473c11a69430580666465766963656774656d702d30316674656d705f63f94d60676261747465727918576773616d706c657383151615
json:       {"battery":87,"device":"temp-01","fw":{"$cbor_bytes":"010402"},"samples":[21,22,21],"temp_c":21.5,"ts":{"$cbor_tag":1,"value":1766000000}}
sizes:      CBOR 64 bytes vs JSON 138 bytes
```

## Commands

```console
cborlab decode    [--hex|--base64] [--strict] [file|-]   # diagnostic notation
cborlab to-json   [--hex|--base64] [--pretty] [file|-]   # convert to JSON
cborlab from-json [--base64|--out file] [file|-]         # JSON -> CBOR (hex)
cborlab check     [--hex|--base64] [--strict] [file|-]   # validate only (CI gate)
cborlab demo
```

Input defaults to stdin. `--hex` / `--base64` say the input is text-encoded
CBOR, which is how CBOR usually shows up in logs and tickets:

```console
$ echo a26161016162820203 | cborlab decode --hex
{"a": 1, "b": [2, 3]}

$ echo '{"device":"temp-01","temp_c":21.5}' | cborlab from-json
a2666465766963656774656d702d30316674656d705f63f94d60

$ echo 1800 | cborlab check --hex --strict; echo "exit: $?"
cborlab: cbor: offset 0: non-shortest argument encoding: 0 in 1 byte(s)
exit: 1
```

Exit codes are CI-friendly: `0` success, `1` the data is invalid, `2` usage
or I/O error.

## Design decisions

**A generic `Value` tree, not reflection into structs.** An inspector has to
show what is actually on the wire — integer map keys, tags, simple values,
indefinite lengths — so decoding preserves all of it, including whether an
array/map/string arrived in indefinite-length form. Integers are
`math/big.Int`, so the full major-type 0/1 range (`-2^64` …
`2^64-1`) round-trips without precision loss.

**Encoding is always core deterministic (RFC 8949 §4.2).** Shortest-form
arguments, definite lengths, map keys sorted length-first then bytewise by
their encoding, and floats at the shortest of half/single/double that
round-trips (NaN is the canonical `f97e00`). The same value therefore always
produces the same bytes — the property signing and hashing need. `check`
tells you when input is valid but *not* in this form, and `--strict` rejects
non-shortest arguments and indefinite lengths outright.

**The decoder is defensive by default.** Nesting depth and total item count
are capped (128 and 2^20), so a hostile header claiming a billion-element
array cannot exhaust memory or stack. Duplicate map keys (compared by
encoded bytes, so `1` and `1.0` are distinct keys) are rejected, text
strings must be valid UTF-8, reserved additional-information values and
stray `break` bytes are errors, and every error carries the byte offset of
the offending item.

**JSON conversion is explicit about what JSON cannot say.** Byte strings,
tags, `undefined` and simple values become wrapper objects
(`{"$cbor_bytes":"dead"}`, `{"$cbor_tag":1,"value":...}`) that `from-json`
recognises and turns back, instead of being silently mangled. Array/map map
keys and non-finite floats are errors rather than lossy conversions.
Integer-syntax JSON numbers keep full precision; `1.5` becomes a float.

**Half-precision floats are done by hand.** Go has no `float16`, so
binary16 decode (subnormals, infinities, NaN) and exact-representability
checks for shortest-form encoding are implemented directly and verified
against the RFC's Appendix A vectors.

## Library use

```go
v := cbor.Map(
    cbor.Pair{Key: cbor.Text("temp_c"), Value: cbor.Float(21.5)},
    cbor.Pair{Key: cbor.Text("ts"), Value: cbor.Tagged(1, cbor.Int(1766000000))},
)
encoded, err := cbor.Encode(v)                       // deterministic bytes
decoded, err := cbor.Decode(encoded, cbor.DecodeOptions{Strict: true})
fmt.Println(cbor.Diagnostic(decoded))                // {"temp_c": 21.5, "ts": 1(1766000000)}
```

## Build and test

```console
go build -o cborlab ./cmd/cborlab
go test ./... -race
```

The test suite checks decoding, diagnostic notation and deterministic
re-encoding against the RFC 8949 Appendix A example vectors, plus
deterministic map ordering, integer/float boundaries, malformed-input
errors with offsets, strict mode, depth/item limits, and JSON round-trips.

## Layout

```
cmd/cborlab/      CLI: decode / to-json / from-json / check / demo
internal/cbor/    Value tree, decoder, deterministic encoder,
                  diagnostic notation, JSON conversion
```

## Tech stack

Go 1.23, standard library only — no third-party dependencies.

## License

MIT
