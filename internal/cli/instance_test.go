package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/docker/dockertest"
	"github.com/rviscuso/warden/internal/refimage"
	"github.com/rviscuso/warden/internal/state"
)

// addInstance writes another instance's config, name, with its own
// workspace (a repository root under the host's root), and returns that
// workspace.
func (h *host) addInstance(name string) string {
	h.t.Helper()
	ws := filepath.Join(h.root, name+"-ws")
	os.MkdirAll(filepath.Join(ws, ".git"), 0o700)
	b, err := os.ReadFile(h.configFile())
	if err != nil {
		h.t.Fatal(err)
	}
	cfg := strings.Replace(string(b), `"`+h.ws+`"`, `"`+ws+`"`, 1)
	if err := os.WriteFile(filepath.Join(h.configDir(), "instances", name+".json"), []byte(cfg), 0o600); err != nil {
		h.t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(h.stateDir(), "instances", name), 0o700)
	return ws
}

// recordRunning writes a running controller record for the named instance.
func (h *host) recordRunning(name, proxy, ctrl string) {
	h.t.Helper()
	c := &state.Controller{AppliedCompose: "{}\n", AppliedAt: h.now, ProxyID: proxy, ControllerID: ctrl}
	if err := state.SaveController(filepath.Join(h.stateDir(), "instances", name, "controller.json"), c); err != nil {
		h.t.Fatal(err)
	}
}

// Every command that acts on an instance names it first, on stderr.
func TestInstanceHeader(t *testing.T) {
	h := upHost(t)
	h.run("up")
	h.fake.On([]string{"inspect", "--type", "container", "warden-ws-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", "x")})
	h.fake.On([]string{"inspect", "--type", "container", "warden-ws-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "x")})
	want := "Instance ws (" + h.ws + ")"
	for _, args := range [][]string{{"check"}, {"down"}, {"status"}, {"status", "--json"}, {"egress", "list"}, {"init"}} {
		if r := h.run(args...); r.header != want {
			t.Errorf("%v: header %q, want %q\n%s", args, r.header, want, r.stderr)
		}
	}
}

// The instance is found from a subdirectory of its workspace, through a
// symlink, and by -i from anywhere; elsewhere the command fails with the
// list and the fixes. Nothing in the directory is read.
func TestChooseInstance(t *testing.T) {
	h := upHost(t)
	site := h.addInstance("site")
	sub := filepath.Join(site, "src", "deep")
	os.MkdirAll(sub, 0o700)
	link := filepath.Join(h.root, "link")
	os.Symlink(site, link)
	for _, cwd := range []string{site, sub, link} {
		h.cwd = cwd
		if r := h.run("egress", "list"); r.code != ExitOK || r.header != "Instance site ("+site+")" {
			t.Errorf("from %s: %d %q\n%s", cwd, r.code, r.header, r.stderr)
		}
	}
	h.cwd = h.home
	if r := h.run("egress", "list", "-i", "site"); r.code != ExitOK || r.header != "Instance site ("+site+")" {
		t.Errorf("-i: %d %q\n%s", r.code, r.header, r.stderr)
	}
	r := h.run("egress", "list")
	for _, want := range []string{"no instance for " + h.home, "    site  " + site + "\n", "    ws  " + h.ws + "\n", "pass -i <name>", "run warden init here"} {
		if r.code != ExitFail || !strings.Contains(r.stderr, want) {
			t.Errorf("not found: stderr lacks %q (%d)\n%s", want, r.code, r.stderr)
		}
	}
	for _, bad := range []string{"nope", "Bad"} {
		if r := h.run("egress", "list", "-i", bad); r.code != ExitFail || r.header != "" {
			t.Errorf("-i %s: %d\n%s", bad, r.code, r.stderr)
		}
	}
	// A file in the workspace that looks like a config changes nothing.
	os.WriteFile(filepath.Join(site, "warden.json"), []byte(`{"version": 1}`), 0o600)
	h.cwd = site
	if r := h.run("egress", "list"); r.code != ExitOK || r.header != "Instance site ("+site+")" {
		t.Errorf("%d %q", r.code, r.header)
	}
}

// warden list, and status outside every workspace, show every instance
// and whether its controller runs, by the recorded ID.
func TestList(t *testing.T) {
	h := upHost(t)
	h.run("up")
	h.fake.On([]string{"inspect", "--type", "container", controllerID}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
	site := h.addInstance("site")
	other := strings.Repeat("4", 64)
	h.recordRunning("site", strings.Repeat("3", 64), other)
	h.fake.On([]string{"inspect", "--type", "container", other}, dockertest.Response{ExitCode: 1, Stderr: "Error: No such container: " + other})
	h.addInstance("zed")
	os.WriteFile(filepath.Join(h.configDir(), "instances", "zed.json"), []byte("{"), 0o600)
	h.cwd = h.home
	for _, args := range [][]string{{"list"}, {"status"}} {
		r := h.run(args...)
		if args[0] == "status" {
			// zed's config doesn't load, so its workspace can't be proven not
			// to hold the directory: status fails closed, naming -i.
			if r.code != ExitFail || !strings.Contains(r.stderr, "choose an instance with -i") {
				t.Fatalf("status with a broken config: %d\n%s", r.code, r.stderr)
			}
			os.Remove(filepath.Join(h.configDir(), "instances", "zed.json"))
			r = h.run(args...)
		}
		if r.code != ExitOK {
			t.Fatalf("%v: %d\n%s", args, r.code, r.stderr)
		}
		lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
		want := [][]string{
			{"site", site, "not running (its recorded container is gone)"},
			{"ws", h.ws, "running (warden-ws-controller)"},
			{"zed", "zed.json doesn't load"},
		}
		if args[0] == "status" {
			want = want[:2]
		}
		if len(lines) != len(want)+1 || !strings.HasPrefix(lines[0], "INSTANCE") {
			t.Fatalf("%v:\n%s", args, r.stdout)
		}
		for i, want := range want {
			for _, w := range want {
				if !strings.Contains(lines[i+1], w) {
					t.Errorf("%v: line %q lacks %q", args, lines[i+1], w)
				}
			}
		}
	}
	// status inside a workspace is the instance's status.
	h.cwd = h.ws
	h.fake.On([]string{"inspect", "--type", "container", "warden-ws-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", "x")})
	h.fake.On([]string{"inspect", "--type", "container", "warden-ws-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "x")})
	if r := h.run("status"); r.code != ExitOK || !strings.Contains(r.stdout, "warden-ws-controller: running") {
		t.Fatalf("%d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestListNoInstances(t *testing.T) {
	h := newHost(t)
	if r := h.run("list"); r.code != ExitOK || !strings.Contains(r.stdout, "No instances. Run warden init") || len(h.fake.Calls) != 0 {
		t.Fatalf("%d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// down --all: every instance in name order, each named; one failing
// doesn't stop the others, and makes the exit code 1.
func TestDownAll(t *testing.T) {
	h := upHost(t)
	h.run("up")
	h.addInstance("app")
	h.addInstance("site")
	h.recordRunning("app", strings.Repeat("3", 64), strings.Repeat("4", 64))
	h.recordRunning("site", strings.Repeat("5", 64), strings.Repeat("6", 64))
	h.fake.On([]string{"compose", "-p", "warden-app", "down"}, dockertest.Response{ExitCode: 1, Stderr: "daemon busy"})
	h.fake.On([]string{"compose", "-p", "warden-site", "down"}, dockertest.Response{})
	h.cwd = h.home
	r := h.run("down", "--all")
	if r.code != ExitFail {
		t.Fatalf("code %d\n%s", r.code, r.stderr)
	}
	all := r.header + "\n" + r.stderr
	a, s, w := strings.Index(all, "Instance app ("), strings.Index(all, "Instance site ("), strings.Index(all, "Instance ws (")
	if a < 0 || s < a || w < s || !strings.Contains(all, "daemon busy") {
		t.Fatalf("order or failure:\n%s", all)
	}
	for _, p := range []string{"warden-app", "warden-site", "warden-ws"} {
		if !h.called("compose", "-p", p, "down") {
			t.Errorf("%s not stopped", p)
		}
	}
	for name, running := range map[string]bool{"app": true, "site": false, "ws": false} {
		c, err := state.LoadController(filepath.Join(h.stateDir(), "instances", name, "controller.json"))
		if err != nil || c.Running() != running {
			t.Errorf("%s: record %+v %v", name, c, err)
		}
	}
	if r := h.run("down", "--all", "-i", "ws"); r.code != ExitUsage {
		t.Errorf("--all with -i: %d", r.code)
	}
}

// An old setup (phase 1's config.json, no instances directory) is refused
// by every command, before anything is created or run, with the steps.
func TestOldSetupRefused(t *testing.T) {
	for _, args := range [][]string{
		{"init"}, {"check"}, {"up"}, {"down"}, {"down", "--all"}, {"status"}, {"logs", "proxy"},
		{"login"}, {"egress", "list"}, {"build"}, {"list"},
	} {
		h := newHost(t)
		h.tty = true
		os.MkdirAll(h.configDir(), 0o700)
		os.WriteFile(filepath.Join(h.configDir(), "config.json"), []byte("{}"), 0o600)
		r := h.run(args...)
		for _, want := range []string{
			"phase 1's single config", "1. docker compose -p warden down", "2. mv ", "3. in the workspace: warden init, then warden login",
			filepath.Join(h.shareDir(), "agents", "controller"), "can be deleted; Warden never deletes them",
		} {
			if r.code != ExitFail || !strings.Contains(r.stderr, want) {
				t.Errorf("%v: %d, stderr lacks %q\n%s", args, r.code, want, r.stderr)
			}
		}
		if len(h.fake.Calls) != 0 {
			t.Errorf("%v: docker ran: %v", args, h.fake.Calls)
		}
		for _, d := range []string{filepath.Join(h.configDir(), "instances"), h.stateDir(), h.shareDir()} {
			if _, err := os.Stat(d); !os.IsNotExist(err) {
				t.Errorf("%v: created %s", args, d)
			}
		}
	}
}

// Re-pinning drops every instance's controller record: the containers
// they name belong to the old daemon.
func TestRepinDropsEveryRecord(t *testing.T) {
	h := upHost(t)
	h.run("up")
	h.addInstance("site")
	h.recordRunning("site", strings.Repeat("3", 64), strings.Repeat("4", 64))
	h.script(otherID)
	h.stdin = "y\n"
	if r := h.run("init"); r.code != ExitOK {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	for _, name := range []string{"ws", "site"} {
		if c, err := state.LoadController(filepath.Join(h.stateDir(), "instances", name, "controller.json")); c != nil || err != nil {
			t.Errorf("%s: record kept across a re-pin: %+v %v", name, c, err)
		}
	}
}

// Guided init of a second instance: the name question, its rules, and a
// workspace another instance has refused.
func TestGuidedSecondInstance(t *testing.T) {
	h := upHost(t)
	site := filepath.Join(h.root, "site")
	os.MkdirAll(filepath.Join(site, ".git"), 0o700)
	h.cwd = h.root // contains ws's workspace: no default
	h.guided(
		h.ws, filepath.Join(h.ws, "sub"), // overlapping workspaces
		site,
		"ws", "canary", "", // taken, reserved, then the default
		"", "", "", "", "", "", "",
		"", "", "", "",
	)
	// site's own reference build record, so the image step reuses it.
	sum, _ := images.DockerfileSHA256For([]string{})
	siteState := filepath.Join(h.stateDir(), "instances", "site")
	os.MkdirAll(siteState, 0o700)
	refimage.SaveRecord(siteState, refimage.Record{ImageID: ctrlID, DockerfileSHA256: sum, ClaudeVersion: "2.1.352", ClaudeChannel: "stable", Runtimes: []string{}, BuiltAt: h.now})
	h.fake.On(inspectJSONArgs(ctrlID), dockertest.Response{Stdout: goodImage(ctrlID)})
	r := h.run("init")
	for _, want := range []string{
		"Workspace (the repository folder the agent may change): ",
		"✗ instance ws's workspace is " + h.ws + ": one instance per workspace",
		"Instance name [site]: ",
		"✗ instance ws already exists",
		`✗ instance name "canary" is reserved`,
		"Remote Control name [w-site]: ",
		"✓ config written to " + filepath.Join(h.configDir(), "instances", "site.json"),
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q", want)
		}
	}
	if r.code != ExitOK || !strings.Contains(r.stderr, "\nInstance site ("+site+")\n") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	if n := strings.Count(r.stderr, "✗ instance ws's workspace"); n != 2 {
		t.Errorf("overlaps refused %d times, want 2", n)
	}
}

// Without a terminal, init in a directory with no instance prints the
// example and where it belongs: instances/<name>.json, named after the
// folder or by -i.
func TestInitExamplePath(t *testing.T) {
	h := newHost(t)
	h.cwd = h.ws
	if r := h.run("init"); r.code != ExitFail || !strings.Contains(r.stderr, "belongs at "+filepath.Join(h.configDir(), "instances", "ws.json")) {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	if r := h.run("init", "-i", "app"); r.code != ExitFail || !strings.Contains(r.stderr, "belongs at "+filepath.Join(h.configDir(), "instances", "app.json")) {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}
