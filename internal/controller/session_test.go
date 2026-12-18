package controller

import (
	"bytes"
	"testing"
)

func TestSessionLink(t *testing.T) {
	const (
		a = "https://claude.ai/code/session_01A?from=cli"
		b = "https://claude.ai/code/session_01B?from=cli"
	)
	serving := func(ts string) string {
		return "[" + ts + "] Serving /workspace · Spawn mode: worktree · Max concurrent sessions: 2\n"
	}
	connected := func(ts, link string) string { return "[" + ts + "] Connected · " + link + "\n" }
	for name, tc := range map[string]struct {
		streams []string
		want    string
	}{
		"one start": {[]string{serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", a)}, a},
		// The first Connected line after the start is the start session's.
		"two sessions": {[]string{serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", a) + connected("2026-12-17T23:49:00.000Z", b)}, a},
		// A restarted container: its log holds both runs; the last start counts.
		"restart": {[]string{
			serving("2026-12-17T20:00:00.000Z") + connected("2026-12-17T20:00:01.000Z", b) +
				"[2026-12-17T20:30:00.000Z] Shutting down 1 active session…\n" +
				serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", a),
		}, a},
		// The two streams, merged by the server's time stamps.
		"split streams": {[]string{serving("2026-12-17T23:48:33.298Z"), connected("2026-12-17T23:48:36.426Z", a)}, a},
		"connected before the start only": {[]string{
			connected("2026-12-17T23:48:30.000Z", b) + serving("2026-12-17T23:48:33.298Z"),
		}, ""},
		"no start":         {[]string{connected("2026-12-17T23:48:36.426Z", a)}, ""},
		"another folder":   {[]string{"[2026-12-17T23:48:33.298Z] Serving /workspace2 · x\n" + connected("2026-12-17T23:48:36.426Z", a)}, ""},
		"unstamped line":   {[]string{serving("2026-12-17T23:48:33.298Z") + "Connected · " + a + "\n"}, ""},
		"empty":            {nil, ""},
		"other host":       {[]string{serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", "https://claude.ai.evil.example/code/x")}, ""},
		"javascript":       {[]string{serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", "javascript:alert(1)")}, ""},
		"space in link":    {[]string{serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", a+" "+b)}, ""},
		"quote in link":    {[]string{serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", `https://claude.ai/code/x"y`)}, ""},
		"bad, then good":   {[]string{serving("2026-12-17T23:48:33.298Z") + connected("2026-12-17T23:48:36.426Z", "https://x.example/") + connected("2026-12-17T23:48:37.000Z", a)}, ""},
		"bracket in stamp": {[]string{"[a]b] Serving /workspace\n" + connected("2026-12-17T23:48:36.426Z", a)}, ""},
	} {
		if got := SessionLink(tc.streams...); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestPrintSessionLink(t *testing.T) {
	const link = "https://claude.ai/code/session_01A?from=cli"
	var b bytes.Buffer
	printSessionLink(&b, link, false)
	if b.String() != "Session: "+link+"\n" {
		t.Errorf("plain: %q", b.String())
	}
	b.Reset()
	printSessionLink(&b, link, true)
	if b.String() != "Session: \x1b]8;;"+link+"\x1b\\"+link+"\x1b]8;;\x1b\\\n" {
		t.Errorf("terminal: %q", b.String())
	}
	b.Reset()
	printSessionLink(&b, "", true)
	if b.Len() != 0 {
		t.Errorf("no link printed %q", b.String())
	}
}

func TestSessionLine(t *testing.T) {
	var b bytes.Buffer
	sessionLine(&b, "")
	if b.String() != "Claude Code is running. Start or open its sessions in the Claude app or at claude.ai/code.\n" {
		t.Errorf("%q", b.String())
	}
}
