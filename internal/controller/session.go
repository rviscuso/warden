package controller

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/rviscuso/warden/internal/state"
	"github.com/rviscuso/warden/internal/termsafe"
)

// The session report after up (docs/phase-1.md, "Session").
var (
	// SessionWait is how long up waits after verification before it
	// requires Claude Code to be running still: long enough for a server
	// that can't start (no login, an unanswered question) to have exited.
	SessionWait = 10 * time.Second
)

const (
	// SessionLogLines is how much of the controller's log the session link
	// is looked for in.
	SessionLogLines = 200
	// ExitLogLines is how much of the log up shows when Claude Code exited.
	ExitLogLines = 20
)

// sessionLine says that Claude Code runs and where its sessions are. It
// proves the server started and didn't give up, not that it is connected,
// and it doesn't claim that. name is "" when the config couldn't be loaded.
func sessionLine(w io.Writer, name string) {
	running := "Claude Code is running."
	if name != "" {
		running = fmt.Sprintf("Claude Code is running as %q.", name)
	}
	fmt.Fprintf(w, "%s Start or open its sessions in the Claude app or at claude.ai/code.\n", running)
}

// printSessionLink prints the start session's link, if there is one: an
// OSC 8 hyperlink Warden builds from the validated string on a terminal,
// plain text otherwise.
func printSessionLink(w io.Writer, link string, terminal bool) {
	if link == "" {
		return
	}
	shown := link
	if terminal {
		shown = "\x1b]8;;" + link + "\x1b\\" + link + "\x1b]8;;\x1b\\"
	}
	fmt.Fprintf(w, "Session: %s\n", shown)
}

// controllerLog is the last n lines of the controller's log, stdout and
// stderr, each made safe for the terminal: escape sequences removed whole,
// then termsafe. Docker keeps the two streams apart; the server stamps each
// line with the time, so logLines can order them.
func (s *session) controllerLog(n int) (stdout, stderr string, err error) {
	out, errOut, code, err := s.r.Run(s.env.Ctx, []string{"logs", "--tail", fmt.Sprint(n), s.names.Controller}, nil)
	if err != nil {
		return "", "", err
	}
	if code != 0 {
		return "", "", fmt.Errorf("docker logs %s exited %d: %s", s.names.Controller, code, strings.TrimSpace(termsafe.String(string(errOut))))
	}
	clean := func(b []byte) string {
		return termsafe.String(StripTerminal(strings.ReplaceAll(string(b), "\r\n", "\n")))
	}
	return clean(out), clean(errOut), nil
}

// stampedLine is one log line that starts with the server's "[<time>] ".
type stampedLine struct{ stamp, text string }

// stamped returns the lines of both streams that carry the server's time
// stamp, oldest first. The stamps are RFC 3339 times in UTC with a fixed
// number of digits, so they sort as strings; a stable sort keeps each
// stream's own order for equal stamps.
func stamped(streams ...string) []stampedLine {
	var lines []stampedLine
	for _, s := range streams {
		for _, l := range strings.Split(s, "\n") {
			if !strings.HasPrefix(l, "[") {
				continue
			}
			stamp, text, ok := strings.Cut(l[1:], "] ")
			if !ok || stamp == "" || strings.ContainsAny(stamp, " []") {
				continue
			}
			lines = append(lines, stampedLine{stamp, text})
		}
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].stamp < lines[j].stamp })
	return lines
}

// SessionLink finds the start session's link in the controller's log: the
// first "Connected · <link>" line after the last "Serving /workspace" line,
// the server's latest start. The link must match state.RemoteControlURL;
// anything else is no link (""). The log is the agent's to write, so a
// line that looks right proves only that it matches the pattern.
func SessionLink(streams ...string) string {
	lines := stamped(streams...)
	start := -1
	for i, l := range lines {
		if l.text == "Serving "+WorkspaceTarget || strings.HasPrefix(l.text, "Serving "+WorkspaceTarget+" ") {
			start = i
		}
	}
	if start < 0 {
		return ""
	}
	for _, l := range lines[start+1:] {
		link, ok := strings.CutPrefix(l.text, "Connected · ")
		if !ok {
			continue
		}
		if state.RemoteControlURL.MatchString(link) {
			return link
		}
		return ""
	}
	return ""
}

// sessionLink reads the controller's log for the start session's link. A
// log that can't be read is no link: the session line already says where
// the sessions are.
func (s *session) sessionLink() string {
	out, errOut, err := s.controllerLog(SessionLogLines)
	if err != nil {
		return ""
	}
	return SessionLink(out, errOut)
}

// exited handles a controller that stopped between verification and the
// session check: Claude Code gave up, most often for want of a login or an
// answer. It shows the end of the log, stops the project as a failure
// before verification would, and names warden login. It is no incident:
// nothing was found wrong with a container.
func (s *session) exited(file string) error {
	env := s.env
	fmt.Fprintln(env.Stderr, "Claude Code exited. The end of its log:")
	out, errOut, lerr := s.controllerLog(ExitLogLines)
	switch {
	case lerr != nil:
		fmt.Fprintf(env.Stderr, "  (can't read it: %v)\n", lerr)
	default:
		for _, t := range []string{out, errOut} {
			if t = strings.TrimRight(t, "\n"); t != "" {
				fmt.Fprintln(env.Stderr, t)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(env.Ctx), ComposeTimeout)
	defer cancel()
	if _, err := s.docker(ctx, "compose", "-p", s.names.Project, "-f", file, "stop", "-t", "0"); err != nil {
		return fail("stop them yourself: docker compose -p "+s.names.Project+" stop -t 0; then run warden down",
			"Claude Code exited, and stopping the proxy failed: %v", err)
	}
	return fail("if the log asks for a login, for trust in /workspace or to enable Remote Control, run warden login; then warden down and warden up",
		"Claude Code exited after it started; the containers are stopped")
}

// reportSession is up's last step: wait SessionWait, require the recorded
// controller to be running still, then say where the sessions are.
func (s *session) reportSession(file, name string) error {
	s.env.Sleep(SessionWait)
	up, _, err := s.running(s.ctrl.ControllerID)
	if err != nil {
		return fail("run warden status", "can't tell whether Claude Code is still running: %v", err)
	}
	if !up {
		return s.exited(file)
	}
	sessionLine(s.env.Stdout, name)
	printSessionLink(s.env.Stdout, s.sessionLink(), s.env.StdoutTerminal)
	return nil
}
