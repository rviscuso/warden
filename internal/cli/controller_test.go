package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/checks/checkstest"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/docker/dockertest"
	"github.com/rviscuso/warden/internal/paths"
)

var (
	proxyID      = strings.Repeat("1", 64)
	controllerID = strings.Repeat("2", 64)
	// sessionLink is the start session's link in the scripted controller log.
	sessionLink = "https://claude.ai/code/session_01Abc?from=cli"
	// serverLog is what a server prints with no terminal: plain stamped lines.
	serverLog = "[2026-11-01T12:00:00.000Z] Serving /workspace · Spawn mode: worktree · Max concurrent sessions: 2 · Environment ID: env_01X\n" +
		"[2026-11-01T12:00:00.010Z] Code anywhere with the Claude mobile app or https://claude.ai/code?environment=env_01X\n" +
		"[2026-11-01T12:00:01.000Z] Connected · " + sessionLink + "\n"
	// sessionNote is what up and status print once Warden's controller runs.
	sessionNote = "Claude Code is running as \"warden\". Start or open its sessions in the Claude app or at claude.ai/code.\n" +
		"Session: " + sessionLink + "\n"
)

func (h *host) composeFile() string { return filepath.Join(h.stateDir(), "compose", "warden.json") }

// proc writes a fixture process into the host's /proc.
func (h *host) proc(pid, ppid int, name string, uid, gid int, capEff string) {
	h.t.Helper()
	dir := filepath.Join(h.root, "hostfs", "proc", fmt.Sprint(pid))
	os.MkdirAll(dir, 0o755)
	status := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nCapEff:\t%s\nCapBnd:\t0000000000000000\nCapPrm:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n",
		name, ppid, uid, uid, uid, uid, gid, gid, gid, gid, capEff)
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// upHost is an initialized host with a scripted, passing up.
func upHost(t *testing.T) *host {
	t.Helper()
	h := newHost(t)
	h.writeConfig()
	if r := h.run("init"); r.code != ExitOK {
		t.Fatalf("init: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	os.MkdirAll(filepath.Join(h.stateDir(), "docker-config"), 0o700) // the real runner creates it during init
	h.scriptUp()
	uid, gid := os.Getuid(), os.Getgid()
	h.proc(600, 1, "docker-init", uid, gid, "0000000000000000")
	h.proc(601, 600, "warden", uid, gid, "0000000000000000")
	h.proc(700, 1, "docker-init", uid, gid, "0000000000000000")
	h.proc(701, 700, "claude", uid, gid, "0000000000000000")
	h.stdin = "y\n"
	return h
}

func (h *host) scriptUp() {
	f := h.composeFile()
	h.fake.On([]string{"compose", "-p", "warden", "-f", f, "up", "-d"}, dockertest.Response{})
	h.fake.On([]string{"compose", "-p", "warden", "-f", f, "down"}, dockertest.Response{})
	h.fake.On([]string{"compose", "-p", "warden", "-f", f, "stop", "-t", "0"}, dockertest.Response{})
	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy", "warden-controller"},
		dockertest.Response{Stdout: "[" + inspectJSON(proxyID, "exited", "x")[1:len(inspectJSON(proxyID, "exited", "x"))-1] + "," + inspectJSON(controllerID, "exited", "x")[1:len(inspectJSON(controllerID, "exited", "x"))-1] + "]"})
	h.fake.On([]string{"compose", "-p", "warden", "down"}, dockertest.Response{})
	h.fake.On([]string{"inspect", "--type", "container", "--format", "{{.Id}}", "warden-proxy", "warden-controller"},
		dockertest.Response{Stdout: proxyID + "\n" + controllerID + "\n"})
	h.fake.On([]string{"inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Pid}}", "warden-proxy"}, dockertest.Response{Stdout: "true 600\n"})
	h.fake.On([]string{"inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Pid}}", "warden-controller"}, dockertest.Response{Stdout: "true 700\n"})
	h.fake.On([]string{"inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Pid}}", controllerID}, dockertest.Response{Stdout: "true 700\n"})
	h.fake.On([]string{"logs", "--tail", "200", "warden-controller"}, dockertest.Response{Stdout: serverLog})
	h.signedIn(true)
	h.fake.On([]string{"compose", "-p", "warden-login", "down"}, dockertest.Response{})
}

// loginArgs is compose run of the sign-in service.
func (h *host) loginArgs(terminal bool, args ...string) []string {
	a := []string{"compose", "-p", "warden-login", "-f", filepath.Join(h.stateDir(), "compose", "warden-login.json"), "run", "--rm"}
	if !terminal {
		a = append(a, "-T")
	}
	return append(append(a, "login"), args...)
}

// signedIn scripts the login check: claude auth status.
func (h *host) signedIn(yes bool) {
	if yes {
		h.fake.On(h.loginArgs(false, "auth", "status"), dockertest.Response{Stdout: `{"loggedIn": true, "authMethod": "claude.ai", "apiProvider": "firstParty"}`})
		return
	}
	h.fake.On(h.loginArgs(false, "auth", "status"), dockertest.Response{ExitCode: 1, Stdout: `{"loggedIn": false, "authMethod": "none"}`})
}

func (h *host) called(args ...string) bool { return h.fake.Called(args) }

func TestUpFirstApply(t *testing.T) {
	h := upHost(t)
	r := h.run("up")
	if r.code != ExitOK {
		t.Fatalf("up: %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	applied, err := os.ReadFile(h.composeFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.stdout, string(applied)) {
		t.Error("the file applied is not the file shown")
	}
	// The fixture host has MPTCP: every service turns it off.
	if strings.Count(string(applied), `"net.mptcp.enabled": "0"`) != 2 {
		t.Errorf("MPTCP not turned off in both services:\n%s", applied)
	}
	for _, want := range []string{"First apply: no previous file.", "Verified warden-proxy and warden-controller", "no new privileges.\n" + sessionNote} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	// After the wait, the recorded controller must still run.
	if !h.called("inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Pid}}", controllerID) {
		t.Error("up didn't check that Claude Code still runs")
	}
	if !strings.Contains(r.stderr, "Apply? [y/N] ") {
		t.Errorf("stderr %q", r.stderr)
	}
	if fi, _ := os.Stat(h.composeFile()); fi.Mode().Perm() != 0o600 {
		t.Errorf("compose file mode %v", fi.Mode())
	}
	home := filepath.Join(h.shareDir(), "agents", "controller")
	if fi, err := os.Stat(home); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("agent home: %v %v", fi, err)
	}
	if !strings.Contains(string(applied), `"source": "`+home+`"`) || !strings.Contains(string(applied), `"source": "`+h.ws+`"`) {
		t.Errorf("binds:\n%s", applied)
	}
	c := h.loadState().Controller
	if c == nil || c.AppliedCompose != string(applied) || c.ProxyID != proxyID || c.ControllerID != controllerID || c.RemoteControlURL != "" {
		t.Fatalf("state %+v", c)
	}
}

func TestUpDeclined(t *testing.T) {
	for _, answer := range []string{"", "n\n", "yes\n", "Y\n"} {
		h := upHost(t)
		h.stdin = answer
		r := h.run("up")
		if r.code != ExitFail || !strings.Contains(r.stderr, "nothing applied") {
			t.Fatalf("answer %q: %d\n%s", answer, r.code, r.stderr)
		}
		if h.called("compose", "-p", "warden", "-f", h.composeFile(), "up", "-d") {
			t.Errorf("answer %q: compose up ran", answer)
		}
		if _, err := os.Stat(h.composeFile()); err == nil {
			t.Errorf("answer %q: compose file written", answer)
		}
		if h.loadState().Controller != nil {
			t.Errorf("answer %q: state changed", answer)
		}
	}
}

func TestUpDiffAndSameContainer(t *testing.T) {
	h := upHost(t)
	if r := h.run("up"); r.code != ExitOK {
		t.Fatal(r.stderr)
	}
	// Unchanged: no diff.
	r := h.run("up")
	if r.code != ExitOK || !strings.Contains(r.stdout, "No changes since the last apply.") {
		t.Fatalf("second up: %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// A config change shows exactly what changes.
	cfgFile := filepath.Join(h.configDir(), "config.json")
	cfg, _ := os.ReadFile(cfgFile)
	os.WriteFile(cfgFile, []byte(strings.Replace(string(cfg), `"platform.claude.com"]`, `"platform.claude.com", "docs.example.com"]`, 1)), 0o600)
	r = h.run("up")
	if r.code != ExitOK || !strings.Contains(r.stdout, "Changes since the last apply:\n\n--- applied\n+++ new\n") ||
		!strings.Contains(r.stdout, "+        \"docs.example.com\",\n") {
		t.Fatalf("third up: %d\n%s", r.code, r.stdout)
	}
}

func countCalls(h *host, args ...string) int {
	n := 0
	for _, c := range h.fake.Calls {
		if strings.Join(c, " ") == strings.Join(args, " ") {
			n++
		}
	}
	return n
}

func TestUpVerificationFailureKeepsEvidence(t *testing.T) {
	h := upHost(t)
	h.proc(701, 700, "claude", os.Getuid(), os.Getgid(), "00000000a80425fb")
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stderr, "post-start verification failed for warden-controller") ||
		!strings.Contains(r.stderr, "CapEff 00000000a80425fb") || !strings.Contains(r.stderr, "they are kept for inspection") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	if !h.called("compose", "-p", "warden", "-f", h.composeFile(), "stop", "-t", "0") {
		t.Error("the containers weren't stopped at once")
	}
	for _, c := range h.fake.Calls {
		if strings.Join(c, " ") == strings.Join([]string{"compose", "-p", "warden", "-f", h.composeFile(), "down"}, " ") {
			t.Error("the evidence was removed")
		}
	}
	c := h.loadState().Controller
	if c == nil || !c.Running() || c.Incident == "" {
		t.Fatalf("state after a failed verification: %+v", c)
	}
	if filepath.Dir(c.Incident) != filepath.Join(h.stateDir(), "incidents") || !strings.Contains(r.stderr, "Evidence: "+c.Incident) ||
		!strings.Contains(r.stderr, "fix: inspect the stopped containers") {
		t.Errorf("incident %s\n%s", c.Incident, r.stderr)
	}
	fi, err := os.Stat(c.Incident)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("incident file: %v %v", fi, err)
	}
	if d, _ := os.Stat(filepath.Dir(c.Incident)); d.Mode().Perm() != 0o700 {
		t.Errorf("incidents dir mode %v", d.Mode())
	}
	var ev struct {
		Problem string
		Inspect json.RawMessage
	}
	data, _ := os.ReadFile(c.Incident)
	if err := json.Unmarshal(data, &ev); err != nil || !strings.Contains(ev.Problem, "CapEff 00000000a80425fb") || !strings.Contains(string(ev.Inspect), controllerID) {
		t.Fatalf("evidence %v:\n%s", err, data)
	}
	if strings.Contains(r.stdout, "Remote Control:") {
		t.Error("printed a URL after failing verification")
	}

	// up refuses until down; status shows the incident; down clears it.
	r = h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stderr, "a post-start verification failed") || strings.Contains(r.stderr, "Apply?") {
		t.Fatalf("second up: %d\n%s", r.code, r.stderr)
	}
	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "exited", images.RuntimeImage)})
	h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "exited", "sha256:x")})
	if r := h.run("status"); !strings.Contains(r.stdout, "Incident: a post-start verification failed") {
		t.Errorf("status:\n%s", r.stdout)
	}
	if r := h.run("down"); r.code != ExitOK {
		t.Fatal(r.stderr)
	}
	if c := h.loadState().Controller; c.Incident != "" || c.Running() {
		t.Errorf("after down: %+v", c)
	}
	if _, err := os.Stat(c.Incident); err != nil {
		t.Error("down removed the evidence file")
	}
}

func TestUpVerificationNoMainProcess(t *testing.T) {
	h := upHost(t)
	os.RemoveAll(filepath.Join(h.root, "hostfs", "proc", "601"))
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stderr, "warden-proxy") || !strings.Contains(r.stderr, "no child") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}

func TestUpChecksThePin(t *testing.T) {
	h := upHost(t)
	h.script(otherID)
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout+r.stderr, "daemon changed") || !strings.Contains(r.stdout+r.stderr, "fix: daemon changed; re-run init") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	for _, c := range h.fake.Calls {
		if c[0] == "compose" && len(c) > 1 && c[1] == "-p" {
			t.Fatalf("ran %v against another daemon", c)
		}
	}
}

func TestUpChecksTheControllerImage(t *testing.T) {
	h := upHost(t)
	h.fake.On(inspectJSONArgs(zeroImage), dockertest.Response{ExitCode: 1, Stderr: "Error: No such image: " + zeroImage})
	r := h.run("up")
	out := r.stdout + r.stderr
	if r.code != ExitFail || !strings.Contains(out, "controller.image") || !strings.Contains(out, "is not on this machine") || strings.Contains(out, "Apply?") {
		t.Fatalf("%d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestUpRevalidatesWorkspace(t *testing.T) {
	h := upHost(t)
	cfgFile := filepath.Join(h.configDir(), "config.json")
	cfg, _ := os.ReadFile(cfgFile)
	os.WriteFile(cfgFile, []byte(strings.Replace(string(cfg), `"`+h.ws+`"`, `"`+h.home+`"`, 1)), 0o600)
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout+r.stderr, "workspace") || strings.Contains(r.stdout+r.stderr, "Apply?") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}

// up refuses a workspace that holds the running warden binary, even one
// that passed at init (the binary moved there since).
func TestUpRefusesAWorkspaceHoldingTheBinary(t *testing.T) {
	h := upHost(t)
	data, err := os.ReadFile(h.cn.Executable)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(h.ws, "warden")
	if err := os.WriteFile(exe, data, 0o755); err != nil {
		t.Fatal(err)
	}
	h.envHook = func(e *env) { e.executable = func() (string, error) { return exe, nil } }
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout+r.stderr, "contains the running warden binary "+exe) || strings.Contains(r.stdout+r.stderr, "Apply?") {
		t.Fatalf("%d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if h.called("compose", "-p", "warden", "-f", h.composeFile(), "up", "-d") {
		t.Fatal("started the containers")
	}
}

func TestUpNeedsInitsBinary(t *testing.T) {
	h := upHost(t)
	os.RemoveAll(filepath.Join(h.stateDir(), "bin"))
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout+r.stderr, "run warden init") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}

func TestBeforeInit(t *testing.T) {
	for _, args := range [][]string{{"up"}, {"down"}, {"status"}, {"status", "--json"}, {"logs", "proxy"}} {
		h := newHost(t)
		r := h.run(args...)
		if r.code != ExitFail || !strings.Contains(r.stdout+r.stderr, "warden init") {
			t.Errorf("%v: %d\n%s", args, r.code, r.stderr)
		}
		if len(h.fake.Calls) != 0 {
			t.Errorf("%v: docker called: %v", args, h.fake.Calls)
		}
	}
}

func TestDown(t *testing.T) {
	h := upHost(t)
	h.run("up")
	r := h.run("down")
	if r.code != ExitOK || !strings.Contains(r.stdout, "The agent home and the workspace are kept.") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	if !h.called("compose", "-p", "warden", "down") {
		t.Fatal("compose down not run")
	}
	for _, c := range h.fake.Calls {
		if strings.Contains(strings.Join(c, " "), " -v") || strings.Contains(strings.Join(c, " "), "--volumes") {
			t.Errorf("down removed volumes: %v", c)
		}
	}
	c := h.loadState().Controller
	if c.Running() || c.AppliedCompose == "" {
		t.Errorf("state after down %+v", c)
	}
	if _, err := os.Stat(filepath.Join(h.shareDir(), "agents", "controller")); err != nil {
		t.Error("agent home removed")
	}
}

func inspectJSON(id, status, image string) string {
	return `[{"Id":"` + id + `","Config":{"Image":"` + image + `"},"State":{"Status":"` + status + `","StartedAt":"2026-11-02T09:00:00Z"}}]`
}

func TestStatus(t *testing.T) {
	h := upHost(t)
	h.run("up")
	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", images.RuntimeImage)})
	h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(strings.Repeat("3", 64), "exited", "sha256:x")})
	r := h.run("status")
	for _, want := range []string{
		"Daemon: " + zeroID, "warden-proxy: running", "(started by Warden)",
		"warden-controller: exited", "NOT started by Warden",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status lacks %q:\n%s", want, r.stdout)
		}
	}
	if r.code != ExitOK || strings.Contains(r.stdout, "Claude Code is running") {
		t.Errorf("code %d; the session note for a controller up didn't start:\n%s", r.code, r.stdout)
	}
	r = h.run("status", "--json")
	var rep controller.StatusReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil || r.code != ExitOK {
		t.Fatalf("%v %d\n%s", err, r.code, r.stdout)
	}
	if len(rep.Containers) != 2 || !rep.Containers[0].Recorded || rep.Containers[1].Recorded {
		t.Fatalf("%+v", rep)
	}
}

func TestStatusNotFound(t *testing.T) {
	h := upHost(t)
	for _, n := range []string{"warden-proxy", "warden-controller"} {
		h.fake.On([]string{"inspect", "--type", "container", n}, dockertest.Response{ExitCode: 1, Stdout: "[]", Stderr: "Error: No such container: " + n})
	}
	r := h.run("status")
	if r.code != ExitOK || !strings.Contains(r.stdout, "warden-proxy: not found") || strings.Contains(r.stdout, "Claude Code is running") {
		t.Fatalf("%d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// Any other inspect failure fails status.
	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{ExitCode: 1, Stderr: "permission denied"})
	if r := h.run("status"); r.code != ExitFail {
		t.Fatalf("%d", r.code)
	}
}

func TestLogs(t *testing.T) {
	h := upHost(t)
	h.fake.On([]string{"logs", "--tail", "5", "warden-proxy"}, dockertest.Response{Stdout: "{\"event\":\"open\"}\n", Stderr: "warn\n"})
	r := h.run("logs", "proxy", "-n", "5")
	if r.code != ExitOK || r.stdout != "{\"event\":\"open\"}\n" || r.stderr != "warn\n" {
		t.Fatalf("%+v", r)
	}
	// Untrusted output: no control character reaches the terminal. The
	// controller's TTY log loses its escape sequences whole; whatever a single
	// pass leaves (here a nested sequence that becomes an OSC 52) loses its
	// control characters. The proxy's log keeps its text as it is.
	h.fake.On([]string{"logs", "--tail", "7", "warden-controller"}, dockertest.Response{
		Stdout: "\x1b[31mred\x1b[0m line\r\nclip\x1b\x1b\\]52;c;eA==\x07 bell\x07\n"})
	if r := h.run("logs", "controller", "-n", "7"); r.code != ExitOK || r.stdout != "red line\nclip]52;c;eA== bell\n" {
		t.Fatalf("%q", r.stdout)
	}
	h.fake.On([]string{"logs", "--tail", "8", "warden-proxy"}, dockertest.Response{Stdout: "{\"host\":\"a\"}\n\x1b[2Jx\n", Stderr: "e\x1b]0;t\x07\n"})
	if r := h.run("logs", "proxy", "-n", "8"); r.stdout != "{\"host\":\"a\"}\n[2Jx\n" || r.stderr != "e]0;t\n" {
		t.Fatalf("%q %q", r.stdout, r.stderr)
	}
	h.fake.On([]string{"logs", "--tail", "100", "warden-controller"}, dockertest.Response{ExitCode: 1, Stderr: "Error: No such container: warden-controller\n"})
	if r := h.run("logs", "controller"); r.code != ExitFail {
		t.Fatalf("%+v", r)
	}
}

// TestUpRefusesAnotherSocket: the configured socket must be the pinned one,
// even if the daemon behind it answers with the pinned ID.
func TestUpRefusesAnotherSocket(t *testing.T) {
	h := upHost(t)
	cfgFile := filepath.Join(h.configDir(), "config.json")
	cfg, _ := os.ReadFile(cfgFile)
	os.WriteFile(cfgFile, []byte(strings.Replace(string(cfg), `"`+h.sock+`"`, `"/run/other.sock"`, 1)), 0o600)
	for _, cmd := range [][]string{{"up"}, {"down"}, {"status"}, {"logs", "proxy"}} {
		r := h.run(cmd...)
		want := "is not the pinned socket " + h.sock
		if cmd[0] == "up" {
			want = "/run/other.sock" // up's checks: that socket doesn't exist here, so host.docker-access fails first
		}
		if r.code != ExitFail || !strings.Contains(r.stdout+r.stderr, want) {
			t.Errorf("%v: %d\n%s", cmd, r.code, r.stderr)
		}
	}
	if len(h.fake.Calls) > 0 && h.called("compose", "-p", "warden", "-f", h.composeFile(), "up", "-d") {
		t.Error("compose up ran")
	}
}

// TestUpHostWithoutMPTCP: on a kernel without MPTCP, up's project has no
// sysctls; the canary already proved the kernel has none.
func TestUpHostWithoutMPTCP(t *testing.T) {
	h := upHost(t)
	os.RemoveAll(filepath.Join(h.root, "hostfs/proc/sys/net/mptcp"))
	// up's own canary sees the host as it is now: no MPTCP.
	h.fake.On(checkstest.ArgsLogsC, dockertest.Response{Stdout: h.cn.ProbeOutput(map[string]string{"mptcp": "absent", "mptcp_socket": "eprotonosupport"})})
	if r := h.run("up"); r.code != ExitOK {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	applied, _ := os.ReadFile(h.composeFile())
	if strings.Contains(string(applied), "sysctls") {
		t.Fatalf("sysctls on a host without MPTCP:\n%s", applied)
	}
}

// TestUpMPTCPUnknownFailsClosed: up doesn't guess the host's MPTCP.
func TestUpMPTCPUnknownFailsClosed(t *testing.T) {
	h := upHost(t)
	net := filepath.Join(h.root, "hostfs/proc/sys/net")
	os.RemoveAll(net)
	os.WriteFile(net, nil, 0o644) // ENOTDIR
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout+r.stderr, "cannot tell whether the kernel has MPTCP") || strings.Contains(r.stdout+r.stderr, "Apply?") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}

// TestStatusSessionNote: the session line and link only while the
// controller up started runs; status reads the log only then. The JSON
// carries the link.
func TestStatusSessionNote(t *testing.T) {
	h := upHost(t)
	h.run("up")
	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", images.RuntimeImage)})
	h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
	if r := h.run("status"); r.code != ExitOK || !strings.HasSuffix(r.stdout, "\n\n"+sessionNote) {
		t.Errorf("%d\n%s", r.code, r.stdout)
	}
	if r := h.run("status", "--json"); r.code != ExitOK || !strings.Contains(r.stdout, `"session_link": "`+sessionLink+`"`) {
		t.Errorf("json: %d\n%s", r.code, r.stdout)
	}
	for name, ctl := range map[string]string{
		"other ID": inspectJSON(strings.Repeat("3", 64), "running", "sha256:x"),
		"stopped":  inspectJSON(controllerID, "exited", "sha256:x"),
	} {
		h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: ctl})
		h.fake.Calls = nil
		if r := h.run("status"); r.code != ExitOK || strings.Contains(r.stdout, "Claude Code is running") || strings.Contains(r.stdout, "Session:") {
			t.Errorf("%s: %d\n%s", name, r.code, r.stdout)
		}
		if h.called("logs", "--tail", "200", "warden-controller") {
			t.Errorf("%s: status read the log", name)
		}
	}
}

// up waits, then finds Claude Code gone: it shows the end of the log, stops
// the project and names warden login. No incident is recorded.
func TestUpClaudeCodeExited(t *testing.T) {
	h := upHost(t)
	var slept []time.Duration
	h.envHook = func(e *env) { e.sleep = func(d time.Duration) { slept = append(slept, d) } }
	h.fake.On([]string{"inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Pid}}", controllerID}, dockertest.Response{Stdout: "false 0\n"})
	h.fake.On([]string{"logs", "--tail", "20", "warden-controller"}, dockertest.Response{
		Stderr: "Error: Workspace not trusted. Please run `claude` in /workspace first\x1b]0;x\x07\n",
	})
	r := h.run("up")
	if r.code != ExitFail {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	for _, want := range []string{
		"Claude Code exited. The end of its log:\nError: Workspace not trusted.",
		"Claude Code exited after it started; the containers are stopped",
		"fix: if the log asks for a login, for trust in /workspace or to enable Remote Control, run warden login; then warden down and warden up",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	if strings.ContainsAny(r.stderr, "\x1b\x07") {
		t.Error("the log reached the terminal unfiltered")
	}
	if strings.Contains(r.stdout, "Claude Code is running") {
		t.Error("said it runs")
	}
	if !h.called("compose", "-p", "warden", "-f", h.composeFile(), "stop", "-t", "0") {
		t.Error("didn't stop the project")
	}
	if len(slept) == 0 || slept[len(slept)-1] != controller.SessionWait {
		t.Errorf("slept %v, want %v last", slept, controller.SessionWait)
	}
	if st := h.loadState(); st.Controller == nil || st.Controller.Incident != "" {
		t.Fatalf("state %+v", st.Controller)
	}
}

// TestUpIncidentStopFails: if stopping fails, the incident is still
// recorded and the fix says to stop them by hand.
func TestUpIncidentStopFails(t *testing.T) {
	h := upHost(t)
	h.proc(701, 700, "claude", os.Getuid(), os.Getgid(), "00000000a80425fb")
	h.fake.On([]string{"compose", "-p", "warden", "-f", h.composeFile(), "stop", "-t", "0"}, dockertest.Response{ExitCode: 1, Stderr: "daemon busy"})
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stderr, "stopping failed") || !strings.Contains(r.stderr, "fix: stop them yourself: docker compose -p warden stop -t 0") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
	if c := h.loadState().Controller; c.Incident == "" {
		t.Fatal("incident not recorded")
	}
}

// TestUpRunsTheCanaryEachTime: every up runs the canary, and a failing
// canary stops it before anything is shown or applied.
func TestUpRunsTheCanaryEachTime(t *testing.T) {
	h := upHost(t)
	for i := 1; i <= 2; i++ {
		before := countCalls(h, checkstest.ArgsCreate...)
		if r := h.run("up"); r.code != ExitOK {
			t.Fatalf("up %d: %d\n%s%s", i, r.code, r.stdout, r.stderr)
		}
		if countCalls(h, checkstest.ArgsCreate...) != before+1 {
			t.Fatalf("up %d didn't run the canary", i)
		}
	}
	h.fake.On(checkstest.ArgsLogsC, dockertest.Response{Stdout: h.cn.ProbeOutput(map[string]string{"caps_bnd": "00000000a80425fb"})})
	ups := countCalls(h, "compose", "-p", "warden", "-f", h.composeFile(), "up", "-d")
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout, "fail    canary.caps") || strings.Contains(r.stderr, "Apply?") ||
		!strings.Contains(r.stderr, "a check failed; nothing was shown or applied") {
		t.Fatalf("%d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if countCalls(h, "compose", "-p", "warden", "-f", h.composeFile(), "up", "-d") != ups {
		t.Fatal("compose up ran after a failing canary")
	}
}

// TestUpRunsSharedMounts: a container sharing the workspace stops up.
func TestUpRunsSharedMounts(t *testing.T) {
	h := upHost(t)
	other := strings.Repeat("9", 64)
	h.fake.On([]string{"ps", "-aq", "--no-trunc"}, dockertest.Response{Stdout: other + "\n"})
	h.fake.On([]string{"inspect", "--type", "container", other},
		dockertest.Response{Stdout: `[{"Id":"` + other + `","Name":"/sharer","Mounts":[{"Type":"bind","Source":"` + h.ws + `","Destination":"/w"}]}]`})
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout, "fail    host.shared-mounts") || !strings.Contains(r.stdout, "container sharer") ||
		strings.Contains(r.stderr, "Apply?") {
		t.Fatalf("%d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// TestCheckWritesNothing: check leaves state.json byte for byte as it was.
func TestCheckWritesNothing(t *testing.T) {
	h := upHost(t)
	before, _ := os.ReadFile(h.stateFile())
	h.stdin = ""
	if r := h.run("check"); r.code != ExitOK {
		t.Fatalf("%d\n%s", r.code, r.stdout)
	}
	if after, _ := os.ReadFile(h.stateFile()); string(after) != string(before) {
		t.Fatalf("check changed state.json:\n%s\n%s", before, after)
	}
}

// TestUpStopsWhatItStartedOnFailure: once up -d has been invoked, a failure
// before verification stops the project's containers, so nothing keeps
// running unverified. up -d can fail part-way (the proxy started, the
// controller didn't), and the steps after it can fail too.
func TestUpStopsWhatItStartedOnFailure(t *testing.T) {
	idArgs := []string{"inspect", "--type", "container", "--format", "{{.Id}}", "warden-proxy", "warden-controller"}
	cases := map[string]struct {
		script func(h *host)
		want   string
	}{
		"up -d fails": {func(h *host) {
			h.fake.On([]string{"compose", "-p", "warden", "-f", h.composeFile(), "up", "-d"},
				dockertest.Response{ExitCode: 1, Stderr: "Error response from daemon: no such image"})
		}, "no such image"},
		"up -d does not finish": {func(h *host) {
			h.fake.On([]string{"compose", "-p", "warden", "-f", h.composeFile(), "up", "-d"},
				dockertest.Response{ExitCode: -1, Err: errors.New("docker compose: context deadline exceeded")})
		}, "context deadline exceeded"},
		"container IDs unreadable": {func(h *host) {
			h.fake.On(idArgs, dockertest.Response{ExitCode: 1, Stderr: "Error: No such container: warden-controller"})
		}, "No such container"},
		"container IDs malformed": {func(h *host) {
			h.fake.On(idArgs, dockertest.Response{Stdout: "abc\n"})
		}, "unexpected container IDs"},
	}
	for name, c := range cases {
		h := upHost(t)
		c.script(h)
		r := h.run("up")
		stop := []string{"compose", "-p", "warden", "-f", h.composeFile(), "stop", "-t", "0"}
		switch {
		case r.code != ExitFail:
			t.Errorf("%s: exit %d", name, r.code)
		case !h.called(stop...):
			t.Errorf("%s: nothing was stopped\n%s", name, r.stderr)
		case !strings.Contains(r.stderr, c.want) || !strings.Contains(r.stderr, "what it started was stopped") ||
			!strings.Contains(r.stderr, "fix: run warden down to remove the stopped containers, then warden up again"):
			t.Errorf("%s: stderr\n%s", name, r.stderr)
		case strings.Contains(r.stdout, "Verified"):
			t.Errorf("%s: claims verification\n%s", name, r.stdout)
		}
		// Not an incident: nothing was found wrong with a container.
		if c := h.loadState().Controller; c != nil && c.Incident != "" {
			t.Errorf("%s: an incident was recorded", name)
		}
	}
}

// TestUpFailureStopFails: if the stop fails too, the user is told to stop
// the containers themselves.
func TestUpFailureStopFails(t *testing.T) {
	h := upHost(t)
	h.fake.On([]string{"compose", "-p", "warden", "-f", h.composeFile(), "up", "-d"}, dockertest.Response{ExitCode: 1, Stderr: "boom"})
	h.fake.On([]string{"compose", "-p", "warden", "-f", h.composeFile(), "stop", "-t", "0"}, dockertest.Response{ExitCode: 1, Stderr: "daemon busy"})
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stderr, "boom") || !strings.Contains(r.stderr, "daemon busy") ||
		!strings.Contains(r.stderr, "fix: stop them yourself: docker compose -p warden stop -t 0; then run warden down") {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}

// TestDownStatusLogsWithoutAConfig: down, status and logs work from state
// alone. A config that doesn't load (a typo made while the sandbox is up)
// must not leave the user without a way to stop it; up still refuses.
func TestDownStatusLogsWithoutAConfig(t *testing.T) {
	breakIt := map[string]func(file string){
		"not JSON": func(f string) { os.WriteFile(f, []byte(`{"version": 1,`), 0o600) },
		"a broken rule": func(f string) {
			b, _ := os.ReadFile(f)
			os.WriteFile(f, []byte(strings.Replace(string(b), `"memory_mb": 1536`, `"memory_mb": 1`, 1)), 0o600)
		},
		"unknown field": func(f string) {
			b, _ := os.ReadFile(f)
			os.WriteFile(f, []byte(strings.Replace(string(b), `"version": 1,`, `"version": 1, "privileged": true,`, 1)), 0o600)
		},
		"removed": func(f string) { os.Remove(f) },
	}
	for name, fn := range breakIt {
		h := upHost(t)
		if r := h.run("up"); r.code != ExitOK {
			t.Fatalf("%s: up: %d\n%s", name, r.code, r.stderr)
		}
		fn(filepath.Join(h.configDir(), "config.json"))
		h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", images.RuntimeImage)})
		h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
		h.fake.On([]string{"logs", "--tail", "100", "warden-proxy"}, dockertest.Response{Stdout: "{}\n"})

		note := "config.json could not be loaded"
		if r := h.run("status"); r.code != ExitOK || !strings.Contains(r.stdout, "warden-controller: running") || !strings.Contains(r.stderr, note) {
			t.Errorf("%s: status: %d\n%s%s", name, r.code, r.stdout, r.stderr)
		}
		if r := h.run("status", "--json"); r.code != ExitOK || !json.Valid([]byte(r.stdout)) {
			t.Errorf("%s: status --json: %d, stdout not pure JSON:\n%s", name, r.code, r.stdout)
		}
		if r := h.run("logs", "proxy"); r.code != ExitOK || r.stdout != "{}\n" {
			t.Errorf("%s: logs: %d\n%s%s", name, r.code, r.stdout, r.stderr)
		}
		ups := countCalls(h, "compose", "-p", "warden", "-f", h.composeFile(), "up", "-d")
		if r := h.run("up"); r.code != ExitFail || countCalls(h, "compose", "-p", "warden", "-f", h.composeFile(), "up", "-d") != ups {
			t.Errorf("%s: up ran with a config that doesn't load: %d", name, r.code)
		}
		r := h.run("down")
		if r.code != ExitOK || !h.called("compose", "-p", "warden", "down") || !strings.Contains(r.stderr, note) {
			t.Errorf("%s: down: %d\n%s%s", name, r.code, r.stdout, r.stderr)
		}
		if h.loadState().Controller.Running() {
			t.Errorf("%s: state still records running containers after down", name)
		}
	}
}

// An error that carries its fix prints that fix once, on its own line.
func TestControllerErrorFixShownOnce(t *testing.T) {
	h := upHost(t)
	dc := filepath.Join(h.stateDir(), "docker-config")
	if err := os.WriteFile(filepath.Join(dc, ".token_seed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.envHook = func(e *env) { e.newRunner = func(o docker.Options) (docker.Runner, error) { return docker.New(o) } }
	r := h.run("down")
	if r.code != ExitFail || strings.Count(r.stderr, "fix:") != 1 ||
		!strings.Contains(r.stderr, "must be empty but contains .token_seed") ||
		!strings.Contains(r.stderr, "\n  fix: rm -r "+paths.ShellQuote(dc)+" && warden init\n") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

// attachHost is a host where up ran, with Warden's controller running and
// docker attach scripted to detach the way docker does (exit 1).
func attachHost(t *testing.T) *host {
	t.Helper()
	h := upHost(t)
	if r := h.run("up"); r.code != ExitOK {
		t.Fatalf("up: %d\n%s", r.code, r.stderr)
	}
	h.tty = true
	h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
	h.fake.On(attachArgs, dockertest.Response{Stdout: "claude's screen", Stderr: "read escape sequence\n", ExitCode: 1})
	h.fake.On(runningArgs(controllerID), dockertest.Response{Stdout: "true 700\n"})
	return h
}

var attachArgs = []string{"attach", "--detach-keys", "ctrl-p,ctrl-q", controllerID}

func runningArgs(name string) []string {
	return []string{"inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Pid}}", name}
}

func TestAttach(t *testing.T) {
	h := attachHost(t)
	r := h.run("attach")
	if r.code != ExitOK || r.stdout != "claude's screen"+controller.TerminalReset {
		t.Fatalf("%d %q\n%s", r.code, r.stdout, r.stderr)
	}
	for _, want := range []string{"Detach with Ctrl-P then Ctrl-Q", "Don't press Ctrl-C", "Detached. Claude Code is still running."} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	// Each mode Claude Code turns on is turned off: mouse, focus, paste.
	for _, mode := range []string{"1000", "1002", "1003", "1006", "1004", "2004"} {
		if !strings.Contains(controller.TerminalReset, "\x1b[?"+mode+"l") {
			t.Errorf("mode %s not reset", mode)
		}
	}
}

func TestAttachControllerStopped(t *testing.T) {
	h := attachHost(t)
	h.fake.On(runningArgs(controllerID), dockertest.Response{Stdout: "false 0\n"})
	r := h.run("attach")
	if r.code != ExitFail || !strings.Contains(r.stderr, "warden-controller stopped") || !strings.HasSuffix(r.stdout, controller.TerminalReset) {
		t.Fatalf("%d %q\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestAttachDockerFails(t *testing.T) {
	h := attachHost(t)
	h.fake.On(attachArgs, dockertest.Response{Err: errors.New("docker attach: killed")})
	r := h.run("attach")
	if r.code != ExitFail || !strings.Contains(r.stderr, "killed") || r.stdout != controller.TerminalReset {
		t.Fatalf("%d %q\n%s", r.code, r.stdout, r.stderr)
	}
}

// TestAttachRefuses: no terminal, no controller up started, or one that
// isn't running: the terminal is never attached.
func TestAttachRefuses(t *testing.T) {
	cases := map[string]struct {
		setup func(*host)
		want  string
	}{
		"no terminal": {func(h *host) { h.tty = false }, "needs a terminal"},
		"another container": {func(h *host) {
			h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(strings.Repeat("3", 64), "running", "sha256:x")})
		}, "is not the container warden up started"},
		"stopped": {func(h *host) {
			h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "exited", "sha256:x")})
		}, "warden-controller is exited"},
		"after down": {func(h *host) {
			if r := h.run("down"); r.code != ExitOK {
				h.t.Fatal(r.stderr)
			}
		}, "Warden's controller isn't running"},
	}
	for name, c := range cases {
		h := attachHost(t)
		c.setup(h)
		r := h.run("attach")
		if r.code != ExitFail || !strings.Contains(r.stderr, c.want) || h.called(attachArgs...) {
			t.Errorf("%s: %d\n%s", name, r.code, r.stderr)
		}
	}
	h := attachHost(t)
	if r := h.run("attach", "x"); r.code != ExitUsage {
		t.Errorf("an argument: %d", r.code)
	}
}

func TestAttachRefusesDuringAnIncident(t *testing.T) {
	h := upHost(t)
	h.proc(701, 700, "claude", os.Getuid(), os.Getgid(), "00000000a80425fb") // fails verification
	if r := h.run("up"); r.code != ExitFail {
		t.Fatalf("up: %d", r.code)
	}
	h.tty = true
	r := h.run("attach")
	if r.code != ExitFail || !strings.Contains(r.stderr, "a post-start verification failed") || h.called(attachArgs...) {
		t.Fatalf("%d\n%s", r.code, r.stderr)
	}
}

// withPorts declares two ports in the host's config and gives host.ports a
// listener that answers listen with err (nil: the port is free).
func (h *host) withPorts(listenErr error) {
	h.t.Helper()
	p := filepath.Join(h.configDir(), "config.json")
	b, err := os.ReadFile(p)
	if err != nil {
		h.t.Fatal(err)
	}
	cfg := strings.Replace(string(b), `"remote_control_name": "warden",`,
		`"remote_control_name": "warden", "ports": [{"port": 3000}, {"port": 5173, "host_port": 8080}],`, 1)
	if cfg == string(b) {
		h.t.Fatal("no remote_control_name line to extend")
	}
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.envHook = func(e *env) {
		e.hostListen = func(network, address string) (net.Listener, error) {
			if network != "tcp" || !strings.HasPrefix(address, "127.0.0.1:") {
				return nil, fmt.Errorf("listen %s %s: want tcp on 127.0.0.1", network, address)
			}
			if listenErr != nil {
				return nil, listenErr
			}
			return net.Listen("tcp", "127.0.0.1:0")
		}
	}
}

func TestUpAndStatusPrintPortURLs(t *testing.T) {
	h := upHost(t)
	h.withPorts(nil)
	r := h.run("up")
	if r.code != ExitOK {
		t.Fatalf("up: %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	applied, _ := os.ReadFile(h.composeFile())
	if strings.Count(string(applied), `"host_ip": "127.0.0.1"`) != 2 || !strings.Contains(string(applied), "--forward") {
		t.Errorf("applied:\n%s", applied)
	}
	urls := "Port 3000: http://warden.localhost:3000\nPort 5173: http://warden.localhost:8080\n" + controller.PortsReminder + "\n"
	if !strings.Contains(r.stdout, "no new privileges.\n"+urls) {
		t.Errorf("up's port URLs:\n%s", r.stdout)
	}

	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(proxyID, "running", images.RuntimeImage)})
	h.fake.On([]string{"inspect", "--type", "container", "warden-controller"}, dockertest.Response{Stdout: inspectJSON(controllerID, "running", "sha256:x")})
	if r := h.run("status"); r.code != ExitOK || !strings.Contains(r.stdout, "\n\n"+urls) {
		t.Errorf("status: %d\n%s", r.code, r.stdout)
	}
	r = h.run("status", "--json")
	var rep controller.StatusReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	want := []controller.PortURL{{Port: 3000, HostPort: 3000, URL: "http://warden.localhost:3000"}, {Port: 5173, HostPort: 8080, URL: "http://warden.localhost:8080"}}
	if fmt.Sprint(rep.Ports) != fmt.Sprint(want) {
		t.Errorf("JSON ports %+v", rep.Ports)
	}

	// A proxy that isn't the one up started: its ports aren't Warden's.
	h.fake.On([]string{"inspect", "--type", "container", "warden-proxy"}, dockertest.Response{Stdout: inspectJSON(strings.Repeat("3", 64), "running", images.RuntimeImage)})
	if r := h.run("status"); strings.Contains(r.stdout, "warden.localhost") {
		t.Errorf("ports printed for another proxy:\n%s", r.stdout)
	}
}

func TestUpStopsWhenAHostPortIsBusy(t *testing.T) {
	h := upHost(t)
	h.withPorts(errors.New("bind: address already in use"))
	r := h.run("up")
	if r.code != ExitFail || !strings.Contains(r.stdout, "host.ports") || !strings.Contains(r.stdout, "in use: 127.0.0.1:3000") {
		t.Fatalf("up: %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if h.called("compose", "-p", "warden", "-f", h.composeFile(), "up", "-d") {
		t.Error("up applied with a busy host port")
	}
}
