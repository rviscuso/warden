package controller

import (
	"fmt"
	"io"

	"github.com/rviscuso/warden/internal/docker"
)

// DetachKeys is how the user leaves Claude Code running: docker's default,
// set explicitly so a detachKeys entry in a Docker config can't change it.
const DetachKeys = "ctrl-p,ctrl-q"

// TerminalReset turns off the terminal modes a full-screen program such as
// Claude Code switches on. Detaching leaves them on, because Claude Code
// never gets the chance to switch them off: the terminal then prints
// garbage for each mouse move and focus change. Each sequence is ignored
// by a terminal that doesn't use it.
const TerminalReset = "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l" + // mouse reporting
	"\x1b[?1004l" + // focus reporting
	"\x1b[?2004l" + // bracketed paste
	"\x1b[?25h" // show the cursor

// Attach connects the user's terminal to Claude Code in Warden's running
// controller (docker attach, by the recorded container ID), and resets the
// terminal when docker returns. Env.Stdin and Env.Stdout must be the
// terminal; the CLI checks that.
func Attach(env Env) error {
	s, err := open(env, false)
	if err != nil {
		return err
	}
	c := s.st.Controller
	switch {
	case c != nil && c.Incident != "":
		return fail("inspect the stopped containers and "+c.Incident+", then run warden down",
			"a post-start verification failed; the controller is stopped")
	case !c.Running():
		return fail("run warden up", "Warden's controller isn't running")
	}
	cs, err := s.inspect(ControllerName)
	if err != nil {
		return err
	}
	switch {
	case cs.ID != c.ControllerID:
		// Never attach the user's terminal to a container up didn't start.
		return fail("run warden status, then warden up", "%s is not the container warden up started", ControllerName)
	case cs.State != "running":
		return fail("run warden up", "%s is %s", ControllerName, cs.State)
	}
	attacher, ok := s.r.(docker.Interactive)
	if !ok {
		return fmt.Errorf("attach: this docker runner can't attach a terminal")
	}
	fmt.Fprintln(env.Stderr, "Attaching to Claude Code. Detach with Ctrl-P then Ctrl-Q: it keeps running.")
	fmt.Fprintln(env.Stderr, "Don't press Ctrl-C: it stops Claude Code. If the screen is blank, press Enter.")
	// docker attach exits non-zero on a detach too ("read escape
	// sequence"), so its code says nothing: the container's state does.
	_, aerr := attacher.Interactive(env.Ctx, []string{"attach", "--detach-keys", DetachKeys, c.ControllerID}, env.Stdin, env.Stdout, env.Stderr)
	io.WriteString(env.Stdout, TerminalReset)
	if aerr != nil {
		return aerr
	}
	up, _, err := s.running(c.ControllerID)
	if err != nil {
		return err
	}
	if !up {
		return fail("run warden up to start it again", "%s stopped", ControllerName)
	}
	fmt.Fprintln(env.Stderr, "Detached. Claude Code is still running.")
	return nil
}
