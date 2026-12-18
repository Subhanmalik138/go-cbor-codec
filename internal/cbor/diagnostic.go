package cbor

import (
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Diagnostic renders v in the diagnostic notation of RFC 8949 section 8:
// 1, -25, h'0102', "text", [1, 2], {"a": 1}, 1("2026-01-01"), simple(16),
// true, null, undefined, 1.5, Infinity, NaN. Indefinite-length items use
// the [_ ...] and {_ ...} forms.
func Diagnostic(v *Value) string {
	var sb strings.Builder
	writeDiagnostic(&sb, v)
	return sb.String()
}

func writeDiagnostic(sb *strings.Builder, v *Value) {
	if v == nil {
		sb.WriteString("<nil>")
		return
	}
	switch v.Kind {
	case KindInt:
		sb.WriteString(v.Int.String())
	case KindBytes:
		if v.Indefinite {
			sb.WriteString("(_ ")
		}
		sb.WriteString("h'")
		sb.WriteString(hex.EncodeToString(v.Bytes))
		sb.WriteString("'")
		if v.Indefinite {
			sb.WriteString(")")
		}
	case KindText:
		if v.Indefinite {
			sb.WriteString("(_ ")
		}
		sb.WriteString(strconv.Quote(v.Text))
		if v.Indefinite {
			sb.WriteString(")")
		}
	case KindArray:
		if v.Indefinite {
			sb.WriteString("[_ ")
		} else {
			sb.WriteString("[")
		}
		for i, item := range v.Array {
			if i > 0 {
				sb.WriteString(", ")
			}
			writeDiagnostic(sb, item)
		}
		sb.WriteString("]")
	case KindMap:
		if v.Indefinite {
			sb.WriteString("{_ ")
		} else {
			sb.WriteString("{")
		}
		for i, p := range v.Map {
			if i > 0 {
				sb.WriteString(", ")
			}
			writeDiagnostic(sb, p.Key)
			sb.WriteString(": ")
			writeDiagnostic(sb, p.Value)
		}
		sb.WriteString("}")
	case KindTag:
		fmt.Fprintf(sb, "%d(", v.Tag)
		writeDiagnostic(sb, v.Inner)
		sb.WriteString(")")
	case KindBool:
		sb.WriteString(strconv.FormatBool(v.Bool))
	case KindNull:
		sb.WriteString("null")
	case KindUndefined:
		sb.WriteString("undefined")
	case KindSimple:
		fmt.Fprintf(sb, "simple(%d)", v.Simple)
	case KindFloat:
		sb.WriteString(formatFloat(v.Float))
	}
}

// formatFloat renders a float the way diagnostic notation expects: always
// visibly a float (1.0, not 1), with the RFC spellings for non-finite values.
func formatFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".e") {
		s += ".0"
	}
	return s
}
