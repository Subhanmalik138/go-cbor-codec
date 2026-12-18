package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	cases := []struct {
		name string
		args []string
		in   string
		code int
		out  string
	}{
		{"decode hex", []string{"decode", "--hex"}, "a26161016162820203", 0, `{"a": 1, "b": [2, 3]}`},
		{"decode binary", []string{"decode"}, "\x83\x01\x02\x03", 0, "[1, 2, 3]"},
		{"to-json", []string{"to-json", "--hex"}, "a1616101", 0, `{"a":1}`},
		{"from-json", []string{"from-json"}, `{"a":1}`, 0, "a1616101"},
		{"from-json base64", []string{"from-json", "--base64"}, `[1,2,3]`, 0, "gwECAw=="},
		{"check ok", []string{"check", "--hex"}, "83010203", 0, "ok: 4 byte(s), array, deterministic"},
		{"check non-deterministic", []string{"check", "--hex"}, "1800", 0, "not in core deterministic form"},
		{"check strict fails", []string{"check", "--hex", "--strict"}, "1800", 1, ""},
		{"decode invalid", []string{"decode", "--hex"}, "8201", 1, ""},
		{"unknown command", []string{"frobnicate"}, "", 2, ""},
		{"no command", nil, "", 2, ""},
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		code := run(tc.args, strings.NewReader(tc.in), &stdout, &stderr)
		if code != tc.code {
			t.Errorf("%s: exit %d, want %d (stderr: %s)", tc.name, code, tc.code, stderr.String())
		}
		if tc.out != "" && !strings.Contains(stdout.String(), tc.out) {
			t.Errorf("%s: stdout %q does not contain %q", tc.name, stdout.String(), tc.out)
		}
	}
}

func TestDemo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"demo"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("demo exit %d: %s", code, stderr.String())
	}
	for _, want := range []string{"diagnostic:", "hex:", "json:", "sizes:"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("demo output missing %q:\n%s", want, stdout.String())
		}
	}
}
