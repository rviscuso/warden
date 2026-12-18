package controller

import (
	"regexp"
	"strconv"
	"strings"
)

// The controller's log is written by Claude Code, which the agent controls.
// The server prints plain lines with no terminal, but nothing stops the agent
// from printing escape sequences: warden logs controller and the session
// report remove them whole with StripTerminal before termsafe drops whatever
// control characters are left.

var (
	// OSC sequences: ESC ] ... terminated by BEL or ESC \. For OSC 8
	// hyperlinks (ESC ] 8 ; params ; URI ST) the URI is kept, separated by
	// spaces, in case the visible text isn't the URL itself.
	oscSeq = regexp.MustCompile(`\x1b\]([^\x07\x1b]*)(?:\x07|\x1b\\)`)
	// CSI sequences: ESC [ params intermediates final. Colours (final m) are
	// removed; cursor movement and erasing stand for space a TUI skipped, so
	// they become spaces and words, and a URL's end, stay apart.
	csiSeq = regexp.MustCompile(`\x1b\[([0-?]*)[ -/]*([@-~])`)
	// Other two-byte escapes.
	escSeq = regexp.MustCompile(`\x1b[@-Z\\-_]`)
)

// StripTerminal removes terminal escape sequences from a log, keeping
// OSC 8 hyperlink targets, and turns carriage returns into newlines.
func StripTerminal(s string) string {
	s = oscSeq.ReplaceAllStringFunc(s, func(m string) string {
		body := oscSeq.FindStringSubmatch(m)[1]
		if rest, ok := strings.CutPrefix(body, "8;"); ok {
			if _, uri, ok := strings.Cut(rest, ";"); ok && uri != "" {
				return " " + uri + " "
			}
		}
		return ""
	})
	s = csiSeq.ReplaceAllStringFunc(s, func(m string) string {
		sub := csiSeq.FindStringSubmatch(m)
		switch sub[2] {
		case "m": // colours and styles
			return ""
		case "C": // cursor forward n columns: n spaces
			n, err := strconv.Atoi(sub[1])
			if err != nil || n < 1 {
				n = 1
			}
			return strings.Repeat(" ", min(n, 256))
		}
		return " " // any other movement or erase
	})
	s = escSeq.ReplaceAllString(s, "")
	return strings.ReplaceAll(s, "\r", "\n")
}

// TerminalReset turns off the terminal modes a full-screen program such as
// Claude Code switches on. warden login writes it after each time Claude
// Code had the terminal: Ctrl-C can end it before it switches them off, and
// the terminal then prints garbage for each mouse move and focus change.
// Each sequence is ignored by a terminal that doesn't use it.
const TerminalReset = "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l" + // mouse reporting
	"\x1b[?1004l" + // focus reporting
	"\x1b[?2004l" + // bracketed paste
	"\x1b[?25h" // show the cursor
