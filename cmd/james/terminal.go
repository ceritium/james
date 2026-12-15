package main

/*
#include <termios.h>
*/
import "C"

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errCancelled = errors.New("cancelled")

// terminal talks to the user's terminal directly, so redirected input cannot answer for them.
type terminal struct {
	f *os.File
	r *bufio.Reader
}

func openTerminal() (*terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("this asks for secrets and needs a terminal; run it in a terminal window: %w", err)
	}
	return &terminal{f: f, r: bufio.NewReader(f)}, nil
}

func (t *terminal) Close() error { return t.f.Close() }

func (t *terminal) printf(format string, args ...any) { fmt.Fprintf(t.f, format, args...) }

// ask repeats the question until check accepts the answer.
func (t *terminal) ask(prompt string, check func(string) error) (string, error) {
	for {
		t.printf("%s", prompt)
		line, err := t.r.ReadString('\n')
		if err != nil {
			t.printf("\n")
			return "", errCancelled
		}
		line = strings.TrimSpace(line)
		if err := check(line); err != nil {
			t.printf("  %v\n", err)
			continue
		}
		return line, nil
	}
}

// askSecret reads one line without echo.
func (t *terminal) askSecret(prompt string) (string, error) {
	fd := C.int(t.f.Fd())
	var old C.struct_termios
	if r, err := C.tcgetattr(fd, &old); r != 0 {
		return "", fmt.Errorf("read terminal settings: %w", err)
	}
	raw := old
	// Line mode (ICANON) drops whatever passes 1024 bytes, which cuts long tokens short.
	// Without ISIG, Ctrl-C arrives as a byte, so there is always a chance to restore the echo.
	raw.c_lflag &^= C.ECHO | C.ICANON | C.ISIG | C.IEXTEN
	raw.c_cc[C.VMIN], raw.c_cc[C.VTIME] = 1, 0
	if r, err := C.tcsetattr(fd, C.TCSAFLUSH, &raw); r != 0 {
		return "", fmt.Errorf("turn off terminal echo: %w", err)
	}
	// TCSAFLUSH also discards unread input, so the tail of a multi-line paste is never echoed.
	defer func() {
		t.r.Reset(t.f)
		C.tcsetattr(fd, C.TCSAFLUSH, &old)
		t.printf("\n")
	}()
	t.printf("%s", prompt)
	return readSecret(t.r)
}

func readSecret(r *bufio.Reader) (string, error) {
	var buf []byte
	defer func() { clear(buf) }()
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", errCancelled
		}
		switch b {
		case '\n', '\r':
			if r.Buffered() > 0 {
				return "", errMultiline
			}
			s := string(buf)
			if strings.ContainsFunc(s, unicode.IsControl) {
				return "", errControl
			}
			return s, nil
		case 0x03, 0x04: // Ctrl-C, Ctrl-D
			return "", errCancelled
		case 0x7f, '\b':
			_, n := utf8.DecodeLastRune(buf)
			buf = buf[:len(buf)-n]
		case 0x15: // Ctrl-U
			buf = buf[:0]
		default:
			buf = append(buf, b)
		}
	}
}

var (
	errMultiline = errors.New("only single-line values; store this one in 1Password yourself and add its reference to the config")
	errControl   = errors.New("the value has control characters, perhaps from an arrow key; try again")
)
