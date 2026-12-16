package controller

import (
	"strings"
	"testing"
)

func TestStripTerminal(t *testing.T) {
	cases := map[string]string{
		"\x1b[1m\x1b[36mbold cyan\x1b[0m\r\n":                        "bold cyan\n\n",
		"open \x1b]8;;https://example.com/x\x1b\\here\x1b]8;;\x1b\\": "open  https://example.com/x here",
		"\x1b]8;;https://example.com/y\x07here\x1b]8;;\x07":          " https://example.com/y here",
		"\x1b]0;claude\x07title gone":                                "title gone",
		"a\x1bMb":                                                    "ab",
	}
	for in, want := range cases {
		if got := StripTerminal(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// TestStripTerminalKeepsSpaces: TUIs draw spaces as cursor movement. The
// first live run showed "WelcometoClaudeCodev2.1.309" before this fix.
func TestStripTerminalKeepsSpaces(t *testing.T) {
	cases := map[string]string{
		"Welcome\x1b[1Cto\x1b[1CClaude\x1b[1CCode": "Welcome to Claude Code",
		"a\x1b[3Cb":                      "a   b",
		"a\x1b[Cb":                       "a b", // no count: one column
		"\x1b[1mbold\x1b[0m\x1b[1Cplain": "bold plain",
		"x\x1b[2Ky":                      "x y", // erase: a space
		"line\x1b[1;5Hnext":              "line next",
		"a\x1b[99999Cb":                  "a" + strings.Repeat(" ", 256) + "b", // capped
	}
	for in, want := range cases {
		if got := StripTerminal(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
