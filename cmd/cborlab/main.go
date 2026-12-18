// Command cborlab inspects, validates and converts CBOR (RFC 8949) data.
//
//	cborlab decode [--hex|--base64] [--strict] [file|-]
//	cborlab to-json [--hex|--base64] [--pretty] [file|-]
//	cborlab from-json [--base64|--out file] [file|-]
//	cborlab check [--hex|--base64] [--strict] [file|-]
//	cborlab demo
//
// Input defaults to stdin. Exit codes: 0 success, 1 the data is invalid
// (check/decode/to-json), 2 usage or I/O error — so `check` works as a CI
// gate.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Subhanmalik138/go-cbor-codec/internal/cbor"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "decode":
		return cmdDecode(args[1:], stdin, stdout, stderr, false)
	case "to-json":
		return cmdDecode(args[1:], stdin, stdout, stderr, true)
	case "from-json":
		return cmdFromJSON(args[1:], stdin, stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdin, stdout, stderr)
	case "demo":
		return cmdDemo(stdout, stderr)
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "cborlab: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `cborlab — CBOR (RFC 8949) codec and inspector

Usage:
  cborlab decode    [--hex|--base64] [--strict] [file|-]   diagnostic notation
  cborlab to-json   [--hex|--base64] [--pretty] [file|-]   convert to JSON
  cborlab from-json [--base64|--out file] [file|-]         JSON -> CBOR (hex)
  cborlab check     [--hex|--base64] [--strict] [file|-]   validate only (CI gate)
  cborlab demo                                             built-in example

Input defaults to stdin. --hex/--base64 say the input is text-encoded CBOR.
Exit codes: 0 ok, 1 invalid data, 2 usage or I/O error.
`)
}

// readInput loads the positional file (or stdin) and undoes the optional
// text encoding.
func readInput(fs *flag.FlagSet, stdin io.Reader, hexIn, b64In bool) ([]byte, error) {
	var raw []byte
	var err error
	if fs.NArg() == 0 || fs.Arg(0) == "-" {
		raw, err = io.ReadAll(stdin)
	} else if fs.NArg() == 1 {
		raw, err = os.ReadFile(fs.Arg(0))
	} else {
		return nil, fmt.Errorf("expected at most one input file")
	}
	if err != nil {
		return nil, err
	}
	text := strings.Join(strings.Fields(string(raw)), "")
	switch {
	case hexIn:
		text = strings.TrimPrefix(strings.TrimPrefix(text, "0x"), "0X")
		return hex.DecodeString(text)
	case b64In:
		return base64.StdEncoding.DecodeString(text)
	default:
		return raw, nil
	}
}

func inputFlags(name string, stderr io.Writer) (*flag.FlagSet, *bool, *bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	hexIn := fs.Bool("hex", false, "input is hex-encoded CBOR")
	b64In := fs.Bool("base64", false, "input is base64-encoded CBOR")
	return fs, hexIn, b64In
}

func loadValue(args []string, stdin io.Reader, stderr io.Writer, strict *bool) (*cbor.Value, []byte, int) {
	fs, hexIn, b64In := inputFlags("cborlab", stderr)
	var strictFlag *bool
	if strict != nil {
		strictFlag = fs.Bool("strict", false, "require core deterministic encoding")
	}
	pretty := fs.Bool("pretty", false, "indent JSON output")
	_ = pretty
	if err := fs.Parse(args); err != nil {
		return nil, nil, 2
	}
	if strict != nil {
		*strict = *strictFlag
	}
	data, err := readInput(fs, stdin, *hexIn, *b64In)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return nil, nil, 2
	}
	opts := cbor.DecodeOptions{}
	if strict != nil {
		opts.Strict = *strict
	}
	v, err := cbor.Decode(data, opts)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return nil, nil, 1
	}
	// Re-encode canonically so callers can show whether the input already
	// was in deterministic form.
	canonical, err := cbor.Encode(v)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return nil, nil, 1
	}
	_ = canonical
	return v, data, 0
}

func cmdDecode(args []string, stdin io.Reader, stdout, stderr io.Writer, asJSON bool) int {
	// --pretty only makes sense for to-json, but accepting it in the shared
	// loader keeps flag parsing in one place.
	pretty := false
	for _, a := range args {
		if a == "--pretty" || a == "-pretty" {
			pretty = true
		}
	}
	strict := false
	v, _, code := loadValue(args, stdin, stderr, &strict)
	if code != 0 {
		return code
	}
	if !asJSON {
		fmt.Fprintln(stdout, cbor.Diagnostic(v))
		return 0
	}
	raw, err := cbor.ToJSON(v)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 1
	}
	if pretty {
		var indented []byte
		indented, err = json.MarshalIndent(json.RawMessage(raw), "", "  ")
		if err == nil {
			raw = indented
		}
	}
	fmt.Fprintln(stdout, string(raw))
	return 0
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	strict := false
	v, data, code := loadValue(args, stdin, stderr, &strict)
	if code != 0 {
		return code
	}
	canonical, err := cbor.Encode(v)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 1
	}
	note := "deterministic"
	if string(canonical) != string(data) {
		note = "valid, but not in core deterministic form"
	}
	fmt.Fprintf(stdout, "ok: %d byte(s), %s, %s\n", len(data), v.Kind, note)
	return 0
}

func cmdFromJSON(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("from-json", flag.ContinueOnError)
	fs.SetOutput(stderr)
	b64Out := fs.Bool("base64", false, "print base64 instead of hex")
	out := fs.String("out", "", "write raw CBOR bytes to this file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs, stdin, false, false)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 2
	}
	v, err := cbor.FromJSON(raw)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 1
	}
	encoded, err := cbor.Encode(v)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 1
	}
	switch {
	case *out != "":
		if err := os.WriteFile(*out, encoded, 0o644); err != nil {
			fmt.Fprintf(stderr, "cborlab: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "wrote %d byte(s) to %s\n", len(encoded), *out)
	case *b64Out:
		fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(encoded))
	default:
		fmt.Fprintln(stdout, hex.EncodeToString(encoded))
	}
	return 0
}

func cmdDemo(stdout, stderr io.Writer) int {
	// A small sensor reading: the kind of payload CBOR exists for — the
	// same data is roughly half the size of its JSON form.
	v := cbor.Map(
		cbor.Pair{Key: cbor.Text("device"), Value: cbor.Text("temp-01")},
		cbor.Pair{Key: cbor.Text("ts"), Value: cbor.Tagged(1, cbor.Int(1766000000))},
		cbor.Pair{Key: cbor.Text("temp_c"), Value: cbor.Float(21.5)},
		cbor.Pair{Key: cbor.Text("battery"), Value: cbor.Int(87)},
		cbor.Pair{Key: cbor.Text("samples"), Value: cbor.Array(cbor.Int(21), cbor.Int(22), cbor.Int(21))},
		cbor.Pair{Key: cbor.Text("fw"), Value: cbor.Bytes([]byte{0x01, 0x04, 0x02})},
	)
	encoded, err := cbor.Encode(v)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 1
	}
	decoded, err := cbor.Decode(encoded, cbor.DecodeOptions{Strict: true})
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 1
	}
	asJSON, err := cbor.ToJSON(decoded)
	if err != nil {
		fmt.Fprintf(stderr, "cborlab: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "diagnostic: %s\n", cbor.Diagnostic(decoded))
	fmt.Fprintf(stdout, "hex:        %s\n", hex.EncodeToString(encoded))
	fmt.Fprintf(stdout, "json:       %s\n", asJSON)
	fmt.Fprintf(stdout, "sizes:      CBOR %d bytes vs JSON %d bytes\n", len(encoded), len(asJSON))
	return 0
}
