package cli

import (
	"strings"
	"testing"

	"github.com/rviscuso/warden/internal/checks/checkstest"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker/dockertest"
)

// serverArgs is the sign-in container's server: the controller's own flags
// plus --no-create-session-in-dir.
var serverArgs = []string{"remote-control", "--remote-control-session-name-prefix", "warden", "--spawn=worktree", "--capacity", "2", "--no-create-session-in-dir"}

// loginHost is an upHost on a terminal, not signed in; auth login signs it
// in.
func loginHost(t *testing.T) *host {
	h := upHost(t)
	h.tty = true
	h.signedIn(false)
	h.fake.On(h.loginArgs(true, "auth", "login"), dockertest.Response{Stdout: "Opening https://claude.ai/oauth/x\n", Do: func([]byte) { h.signedIn(true) }})
	h.fake.On(h.loginArgs(true, serverArgs...), dockertest.Response{ExitCode: 130})
	h.fake.On([]string{"inspect", "--type", "container", "warden-ws-controller"}, dockertest.Response{ExitCode: 1, Stdout: "[]", Stderr: "Error: No such container: warden-ws-controller"})
	return h
}

func TestLogin(t *testing.T) {
	h := loginHost(t)
	r := h.run("login")
	if r.code != ExitOK {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if !h.called(h.loginArgs(true, "auth", "login")...) || !h.called(h.loginArgs(true, serverArgs...)...) {
		t.Fatalf("calls %v", h.fake.Calls)
	}
	for _, want := range []string{"Open the link Claude Code shows in your own browser", "Signed in.", controller.SignInPrompt} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	// Claude Code had the terminal twice; each time the modes were reset.
	if strings.Count(r.stdout, controller.TerminalReset) != 2 || !strings.Contains(r.stdout, "Opening https://claude.ai/oauth/x\n") {
		t.Errorf("stdout %q", r.stdout)
	}
	if !h.called("compose", "-p", "warden-ws-login", "down") {
		t.Error("the sign-in project was not removed")
	}
	// The checks ran first: the canary among them.
	if countCalls(h, checkstest.ArgsCreate...) == 0 {
		t.Error("the canary didn't run")
	}
	// Nothing of warden's own project was started.
	if h.called("compose", "-p", "warden-ws", "-f", h.composeFile(), "up", "-d") {
		t.Error("login started warden's project")
	}
}

// Still not signed in after auth login: stop before the server, and remove
// the project.
func TestLoginStillNotSignedIn(t *testing.T) {
	h := loginHost(t)
	h.fake.On(h.loginArgs(true, "auth", "login"), dockertest.Response{ExitCode: 1})
	r := h.run("login")
	if r.code != ExitFail || !strings.Contains(r.stderr, "Claude Code is still not signed in") || !strings.Contains(r.stderr, "fix: run warden login again") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if h.called(h.loginArgs(true, serverArgs...)...) {
		t.Error("ran the server without a login")
	}
	if !h.called("compose", "-p", "warden-ws-login", "down") {
		t.Error("the sign-in project was not removed")
	}
}

func TestLoginRefusesWhileControllerRuns(t *testing.T) {
	h := loginHost(t)
	h.fake.On([]string{"inspect", "--type", "container", "warden-ws-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
	r := h.run("login")
	if r.code != ExitFail || !strings.Contains(r.stderr, "fix: run warden down first") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if h.called(h.loginArgs(true, "auth", "login")...) {
		t.Error("signed in while the controller runs")
	}
}

func TestLoginNeedsTerminal(t *testing.T) {
	h := loginHost(t)
	h.tty = false
	before := len(h.fake.Calls)
	r := h.run("login")
	if r.code != ExitFail || !strings.Contains(r.stderr, "warden login: needs a terminal") || len(h.fake.Calls) != before {
		t.Fatalf("exit %d, calls %v\n%s", r.code, h.fake.Calls, r.stderr)
	}
	if r := h.run("login", "now"); r.code != ExitUsage {
		t.Fatalf("extra argument: exit %d", r.code)
	}
}

// up without a login, and without a terminal: stop with the fix, nothing
// shown or applied.
func TestUpNotSignedIn(t *testing.T) {
	h := upHost(t)
	h.signedIn(false)
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stderr, "Claude Code isn't signed in to Claude") || !strings.Contains(r.stderr, "fix: run warden login") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if strings.Contains(r.stdout, "First up: applying") || h.called("compose", "-p", "warden-ws", "-f", h.composeFile(), "up", "-d") {
		t.Error("showed or applied the project")
	}
	if !h.called("compose", "-p", "warden-ws-login", "down") {
		t.Error("the sign-in project was not removed")
	}
}

// up on a terminal offers to sign in; y signs in, then up goes on.
func TestUpOffersSignIn(t *testing.T) {
	h := loginHost(t)
	h.stdin = "y\n" // sign in; a first up asks nothing more
	r := h.run("up")
	if r.code != ExitOK {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if !strings.Contains(r.stderr, "Sign in to Claude now? [y/N] ") || !h.called(h.loginArgs(true, serverArgs...)...) || !strings.Contains(r.stdout, "Claude Code is running as \"warden\"") {
		t.Fatalf("stderr:\n%s\nstdout:\n%s", r.stderr, r.stdout)
	}
	// Signed in, then the first up applied without another question.
	if !strings.Contains(r.stdout, "First up: applying ") || strings.Contains(r.stderr, "Apply?") {
		t.Errorf("first up after sign-in:\n%s\n%s", r.stdout, r.stderr)
	}
}

func TestUpSignInDeclined(t *testing.T) {
	h := loginHost(t)
	h.stdin = "n\n"
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stderr, "nothing applied") || h.called(h.loginArgs(true, "auth", "login")...) {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

// A login check that says anything unexpected is an error, never signed in.
func TestUpLoginCheckUnexpected(t *testing.T) {
	for name, resp := range map[string]dockertest.Response{
		"exit 0, logged out":  {Stdout: `{"loggedIn": false}`},
		"exit 1, logged in":   {ExitCode: 1, Stdout: `{"loggedIn": true, "authMethod": "claude.ai"}`},
		"not JSON":            {Stdout: "yes"},
		"API key":             {Stdout: `{"loggedIn": true, "authMethod": "api_key"}`},
		"no image":            {ExitCode: 125, Stderr: "Error: no such image\x1b[31m\n"},
		"loggedIn not a bool": {Stdout: `{"loggedIn": "true", "authMethod": "claude.ai"}`},
		"loggedIn missing":    {Stdout: `{"authMethod": "claude.ai"}`},
	} {
		h := upHost(t)
		h.fake.On(h.loginArgs(false, "auth", "status"), resp)
		r := h.run("up")
		if r.code != ExitFail || !strings.Contains(r.stderr, "fix: run warden login") || strings.Contains(r.stdout, "First up: applying") {
			t.Errorf("%s: exit %d\n%s", name, r.code, r.stderr)
		}
		if strings.Contains(r.stderr, "\x1b") {
			t.Errorf("%s: an escape sequence reached the terminal", name)
		}
	}
}
