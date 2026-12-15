package main

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

func TestReadSecret(t *testing.T) {
	long := strings.Repeat("x", 3000)
	for in, want := range map[string]string{
		"s3cret\n":         "s3cret",
		"s3cret\r":         "s3cret",
		" spaces kept \n":  " spaces kept ",
		"typo\x7f\x7fpe\n": "type",
		"añ\x7fb\n":        "ab",
		"\x7fa\n":          "a",
		"wrong\x15right\n": "right",
		"\n":               "",
		long + "\n":        long,
	} {
		if got, err := readSecret(bufio.NewReader(strings.NewReader(in))); err != nil || got != want {
			t.Errorf("readSecret(%.20q) = %.20q, %v", in, got, err)
		}
	}
	for in, want := range map[string]error{
		"abc\x03":                    errCancelled,
		"abc":                        errCancelled,
		"-----BEGIN KEY-----\nMII\n": errMultiline,
		"a\x1b[Db\n":                 errControl,
	} {
		if got, err := readSecret(bufio.NewReader(strings.NewReader(in))); !errors.Is(err, want) || got != "" {
			t.Errorf("readSecret(%q) = %q, %v; want %v", in, got, err, want)
		}
	}
}
