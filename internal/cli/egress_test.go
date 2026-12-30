package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker/dockertest"
)

// setAllowAll turns egress.allow_all on in the test config.
func (h *host) setAllowAll() {
	h.t.Helper()
	file := filepath.Join(h.configDir(), "config.json")
	b, err := os.ReadFile(file)
	if err != nil {
		h.t.Fatal(err)
	}
	s := strings.Replace(string(b), `"egress": {`, `"egress": { "allow_all": true,`, 1)
	if s == string(b) {
		h.t.Fatal("no egress object in the test config")
	}
	if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// TestUpWithEgressOpen: allow_all puts --allow-all in the proxy's command,
// every up warns (right before Apply? when it asks), and status says so
// while that proxy runs.
func TestUpWithEgressOpen(t *testing.T) {
	h := upHost(t)
	h.setAllowAll()
	r := h.run("up")
	if r.code != ExitOK {
		t.Fatalf("%d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	applied, _ := os.ReadFile(h.composeFile())
	if !strings.Contains(string(applied), `"--allow-all"`) {
		t.Errorf("--allow-all not in the applied file:\n%s", applied)
	}
	// The first up asks nothing, but still warns.
	if !strings.Contains(r.stderr, controller.OpenWarning+"\n") || strings.Contains(r.stderr, "Apply?") {
		t.Errorf("first up: the warning is missing, or it asked:\n%s", r.stderr)
	}
	// Unchanged: warned again.
	h.stdin = ""
	if r = h.run("up"); r.code != ExitOK || !strings.Contains(r.stderr, controller.OpenWarning+"\n") {
		t.Errorf("second up: %d\n%s", r.code, r.stderr)
	}
	// Changed: the warning comes right before Apply?.
	h.addDomain("docs.example.com")
	h.stdin = "y\n"
	if r = h.run("up"); r.code != ExitOK || !strings.Contains(r.stderr, controller.OpenWarning+"\n\nApply? [y/N] ") {
		t.Errorf("the warning must come right before Apply?:\n%s", r.stderr)
	}

	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", images.RuntimeImage)})
	h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
	r = h.run("status")
	if !strings.HasPrefix(r.stdout, controller.OpenStatus+"\n\n") {
		t.Errorf("status:\n%s", r.stdout)
	}
	var rep controller.StatusReport
	r = h.run("status", "--json")
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil || !rep.EgressOpen {
		t.Errorf("status --json: %v\n%s", err, r.stdout)
	}
}

// Without allow_all: no flag, no warning, and status doesn't say open.
func TestUpWithEgressClosed(t *testing.T) {
	h := upHost(t)
	r := h.run("up")
	applied, _ := os.ReadFile(h.composeFile())
	if r.code != ExitOK || strings.Contains(string(applied), "--allow-all") || strings.Contains(r.stderr, "EGRESS OPEN") {
		t.Fatalf("%d\n%s\n%s", r.code, applied, r.stderr)
	}
	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", images.RuntimeImage)})
	h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
	if r := h.run("status"); strings.Contains(r.stdout, "EGRESS OPEN") {
		t.Errorf("status:\n%s", r.stdout)
	}
}

// check warns with egress.open while allow_all is set, and passes without.
func TestCheckEgressOpen(t *testing.T) {
	h := upHost(t)
	for _, open := range []bool{false, true} {
		if open {
			h.setAllowAll()
		}
		r := h.run("check", "--json")
		var rep struct {
			Checks []struct{ ID, Status, Detail string }
		}
		if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
			t.Fatalf("%v\n%s", err, r.stdout)
		}
		want := map[bool]string{false: "pass", true: "warn"}[open]
		found := false
		for _, c := range rep.Checks {
			if c.ID == "egress.open" {
				found = true
				if c.Status != want || open != strings.Contains(c.Detail, "EGRESS OPEN") {
					t.Errorf("open %v: %+v", open, c)
				}
			}
		}
		if !found {
			t.Errorf("no egress.open in %s", r.stdout)
		}
	}
}

// egressHost has a config (the Anthropic hosts) and a terminal.
func egressHost(t *testing.T) *host {
	t.Helper()
	h := newHost(t)
	h.writeConfig()
	h.tty = true
	return h
}

func (h *host) egress() struct {
	Allow    []string
	AllowAll bool `json:"allow_all"`
} {
	h.t.Helper()
	c := h.readConfig()
	return struct {
		Allow    []string
		AllowAll bool `json:"allow_all"`
	}{c.Egress.Allow, c.Egress.AllowAll}
}

func (h *host) configBytes() string {
	b, _ := os.ReadFile(filepath.Join(h.configDir(), "config.json"))
	return string(b)
}

func TestEgressList(t *testing.T) {
	h := egressHost(t)
	h.tty = false // list needs no terminal
	r := h.run("egress", "list")
	if r.code != ExitOK || r.stdout != "api.anthropic.com\nplatform.claude.com\nEgress follows this list.\n" {
		t.Fatalf("%d\n%q\n%s", r.code, r.stdout, r.stderr)
	}
	h.setAllowAll()
	r = h.run("egress", "list")
	if r.code != ExitOK || !strings.HasSuffix(r.stdout, "platform.claude.com\nEGRESS OPEN: the agent can reach any public HTTPS host (this list applies again after warden egress reset).\n") {
		t.Fatalf("%d\n%q", r.code, r.stdout)
	}
}

func TestEgressAllow(t *testing.T) {
	h := egressHost(t)
	h.stdin = "y\n"
	r := h.run("egress", "allow", "pypi.org", ".pythonhosted.org", "api.anthropic.com", "pypi.org")
	if r.code != ExitOK {
		t.Fatalf("%d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if got := h.egress(); strings.Join(got.Allow, " ") != "api.anthropic.com platform.claude.com pypi.org .pythonhosted.org" || got.AllowAll {
		t.Errorf("egress %+v", got)
	}
	for _, want := range []string{
		"Already on the list: api.anthropic.com\n", "Already on the list: pypi.org\n",
		`+      "pypi.org",`, `+      ".pythonhosted.org"`,
		"comments and key order you added by hand are not kept",
		"It takes effect at the next warden up",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if r.stderr != "Write it? [y/N] " {
		t.Errorf("stderr %q", r.stderr)
	}
	if strings.Contains(r.stdout, "allow_all") {
		t.Error("allow_all written while off")
	}
	// Everything already there: nothing asked, nothing written.
	before := h.configBytes()
	h.stdin = ""
	r = h.run("egress", "allow", "pypi.org")
	if r.code != ExitOK || !strings.Contains(r.stdout, "Nothing to change") || r.stderr != "" || h.configBytes() != before {
		t.Errorf("%d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

// One bad entry: nothing is written, and nothing is asked.
func TestEgressAllowRejects(t *testing.T) {
	for _, bad := range []string{"*.example.com", "1.2.3.4", "https://example.com", "example.com:443", "localhost", "Example.com"} {
		h := egressHost(t)
		before := h.configBytes()
		h.stdin = "y\n"
		r := h.run("egress", "allow", "pypi.org", bad)
		if r.code != ExitFail || !strings.Contains(r.stderr, "nothing written") || strings.Contains(r.stderr, "Write it?") || h.configBytes() != before {
			t.Errorf("%s: %d\n%s", bad, r.code, r.stderr)
		}
	}
}

func TestEgressRemove(t *testing.T) {
	h := egressHost(t)
	h.stdin = "y\n"
	h.run("egress", "allow", "pypi.org", "files.pythonhosted.org")
	h.stdin = "y\n"
	r := h.run("egress", "remove", "pypi.org")
	if r.code != ExitOK || !strings.Contains(r.stdout, `-      "pypi.org",`) || !strings.Contains(r.stdout, "--- current\n+++ new\n") {
		t.Fatalf("%d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if got := h.egress(); strings.Join(got.Allow, " ") != "api.anthropic.com platform.claude.com files.pythonhosted.org" {
		t.Errorf("egress %+v", got)
	}
	for _, c := range []struct{ host, want string }{
		{"platform.claude.com", "Claude Code can't work without it"},
		{"api.anthropic.com", "Claude Code can't work without it"},
		{"pypi.org", `"pypi.org" is not on the list`},
		{".pythonhosted.org", `".pythonhosted.org" is not on the list`},
	} {
		before := h.configBytes()
		h.stdin = "y\n"
		r := h.run("egress", "remove", "files.pythonhosted.org", c.host)
		if r.code != ExitFail || !strings.Contains(r.stderr, c.want) || !strings.Contains(r.stderr, "nothing written") || h.configBytes() != before {
			t.Errorf("%s: %d\n%s", c.host, r.code, r.stderr)
		}
	}
}

// open sets allow_all after the warning; allow and remove keep it; only
// reset clears it, and reset also sets the list back to the Anthropic hosts.
func TestEgressOpenAndReset(t *testing.T) {
	h := egressHost(t)
	h.stdin = "y\n"
	h.run("egress", "allow", "pypi.org")
	h.stdin = "y\n"
	r := h.run("egress", "open")
	if r.code != ExitOK || !strings.Contains(r.stderr, controller.OpenWarning+"\n\nWrite it? [y/N] ") || !strings.Contains(r.stdout, `"allow_all": true`) {
		t.Fatalf("%d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if !h.egress().AllowAll {
		t.Fatal("open didn't set allow_all")
	}
	r = h.run("egress", "open")
	if r.code != ExitOK || !strings.Contains(r.stdout, "Nothing to change") {
		t.Errorf("open again: %d\n%s", r.code, r.stdout)
	}
	h.stdin = "y\n"
	r = h.run("egress", "allow", "registry.npmjs.org")
	if r.code != ExitOK || !h.egress().AllowAll || !strings.Contains(r.stdout, "Egress is still open") {
		t.Fatalf("allow while open: %d\n%s", r.code, r.stdout)
	}
	h.stdin = "y\n"
	if r := h.run("egress", "remove", "pypi.org"); r.code != ExitOK || !h.egress().AllowAll {
		t.Fatalf("remove while open: %d\n%s", r.code, r.stderr)
	}
	h.stdin = "y\n"
	r = h.run("egress", "reset")
	if r.code != ExitOK {
		t.Fatalf("reset: %d\n%s", r.code, r.stderr)
	}
	if got := h.egress(); strings.Join(got.Allow, " ") != "api.anthropic.com platform.claude.com" || got.AllowAll {
		t.Errorf("after reset %+v", got)
	}
	if strings.Contains(h.configBytes(), "allow_all") || strings.Contains(r.stdout, "still open") {
		t.Errorf("allow_all left in the file:\n%s", h.configBytes())
	}
	r = h.run("egress", "reset")
	if r.code != ExitOK || !strings.Contains(r.stdout, "Nothing to change") {
		t.Errorf("reset again: %d\n%s", r.code, r.stdout)
	}
}

// n, end of input, or no terminal: config.json is unchanged.
func TestEgressChangesNothingWithoutYes(t *testing.T) {
	h := egressHost(t)
	before := h.configBytes()
	for _, in := range []string{"n\n", ""} {
		h.stdin = in
		r := h.run("egress", "open")
		if r.code != ExitFail || !strings.Contains(r.stderr, "nothing written") || h.configBytes() != before {
			t.Errorf("%q: %d\n%s", in, r.code, r.stderr)
		}
	}
	h.tty = false
	h.stdin = "y\n"
	for _, args := range [][]string{{"open"}, {"reset"}, {"allow", "pypi.org"}, {"remove", "pypi.org"}} {
		r := h.run(append([]string{"egress"}, args...)...)
		if r.code != ExitFail || !strings.Contains(r.stderr, "needs a terminal") || h.configBytes() != before {
			t.Errorf("%v: %d\n%s", args, r.code, r.stderr)
		}
	}
}

func TestEgressUsage(t *testing.T) {
	h := egressHost(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "missing subcommand"},
		{[]string{"close"}, `unknown subcommand "close"`},
		{[]string{"allow"}, "allow needs at least one host"},
		{[]string{"remove"}, "remove needs at least one host"},
		{[]string{"open", "x.example.com"}, "unexpected arguments"},
		{[]string{"list", "x"}, "unexpected arguments"},
	} {
		r := h.run(append([]string{"egress"}, c.args...)...)
		if r.code == ExitOK || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: %d\n%s", c.args, r.code, r.stderr)
		}
	}
}

// Without a config there is nothing to list or change.
func TestEgressNeedsAConfig(t *testing.T) {
	h := newHost(t)
	r := h.run("egress", "list")
	if r.code != ExitFail || !strings.Contains(r.stderr, "warden init") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}

// The main help says what the agent reaches and what is exposed, and
// lists warden egress.
func TestHelpNamesEgressAndPorts(t *testing.T) {
	r := newHost(t).run("--help")
	for _, want := range []string{"reaches only the domains you allow", "exposes only the ports\nyou declare, on 127.0.0.1.", "\n  egress "} {
		if !strings.Contains(r.stdout+r.stderr, want) {
			t.Errorf("help lacks %q:\n%s%s", want, r.stdout, r.stderr)
		}
	}
}
