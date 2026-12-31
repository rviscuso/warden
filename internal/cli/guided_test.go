package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/checks/checkstest"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker/dockertest"
	"github.com/rviscuso/warden/internal/refimage"
)

var ctrlID = "sha256:" + strings.Repeat("c1", 32)

// zeroImage is the example config's placeholder controller image.
var zeroImage = "sha256:" + strings.Repeat("0", 64)

// goodImage is docker image inspect of an image that meets the contract.
func goodImage(id string) string {
	b, _ := json.Marshal(map[string]any{
		"Id": id, "Os": "linux", "Architecture": "amd64",
		"Config": map[string]any{
			"User": "65534:65534", "WorkingDir": "/workspace",
			"Env": []string{"PATH=/usr/bin", "HOME=/home/agent", "DISABLE_AUTOUPDATER=1"},
		},
	})
	return string(b)
}

func inspectJSONArgs(ref string) []string {
	return []string{"image", "inspect", "--format", "{{json .}}", ref}
}

// keep is the answers that keep the recorded build: Enter to each runtime
// question (Python, Node.js, Go, Rust).
var keep = []string{"", "", "", ""}

// guided prepares h for a guided init with these answer lines, with ctrlID
// recorded as a usable reference build with no runtimes: Enter to each
// runtime question reuses it.
func (h *host) guided(lines ...string) {
	h.answers(lines...)
	h.record(ctrlID, []string{}, h.now.Add(-24*time.Hour))
	h.fake.On(inspectJSONArgs(ctrlID), dockertest.Response{Stdout: goodImage(ctrlID)})
}

// answers prepares h for a guided init with these answer lines only.
func (h *host) answers(lines ...string) {
	h.tty = true
	h.stdin = strings.Join(lines, "\n") + "\n"
}

// record writes a reference build record for id with these runtimes, from
// the Dockerfile this binary generates for them.
func (h *host) record(id string, runtimes []string, at time.Time) {
	h.t.Helper()
	sum, err := images.DockerfileSHA256For(runtimes)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.MkdirAll(h.stateDir(), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := refimage.SaveRecord(h.stateDir(), refimage.Record{ImageID: id, DockerfileSHA256: sum, ClaudeVersion: "2.1.352", ClaudeChannel: "stable", Runtimes: runtimes, BuiltAt: at}); err != nil {
		h.t.Fatal(err)
	}
}

// forget removes the reference build record: the next guided init builds.
func (h *host) forget() { os.Remove(refimage.RecordFile(h.stateDir())) }

func (h *host) readConfig() *config.Config {
	h.t.Helper()
	file := filepath.Join(h.configDir(), "config.json")
	fi, err := os.Stat(file)
	if err != nil {
		h.t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		h.t.Errorf("config mode %v", fi.Mode())
	}
	c, err := config.Load(file)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

func (h *host) noConfig() {
	h.t.Helper()
	if _, err := os.Stat(filepath.Join(h.configDir(), "config.json")); !os.IsNotExist(err) {
		h.t.Fatalf("a config was written: %v", err)
	}
}

// The happy path, with a refusal at each prompt that has a rule.
func TestGuidedInit(t *testing.T) {
	h := newHost(t)
	h.guided(
		"code/repo", // relative
		h.home,      // the home directory
		h.ws,
		"https://github.com/rviscuso/warden", // a URL
		"*.githubusercontent.com",            // a wildcard
		"github.com",
		"api.anthropic.com", // a built-in
		".githubusercontent.com",
		"",        // domains done
		"",        // egress stays closed
		"100", "", // memory
		"lots", "", // cpus
		"", // pids
		"bad name!", "--help", "",
		"", "", "", "", // runtimes: as recorded (none)
	)
	r := h.run("init")
	t.Logf("stderr:\n%s\nstdout:\n%s", r.stderr, r.stdout)
	if r.code != 0 {
		t.Fatalf("exit %d", r.code)
	}
	for _, want := range []string{
		"✗ use an absolute path: " + filepath.Join(h.cwd, "code/repo"),
		"is the home directory or an ancestor of it",
		"write it as github.com",
		"write it as .githubusercontent.com",
		"✗ api.anthropic.com is already included",
		`✗ "100": give a whole number of MB between 256 and 65536`,
		`✗ "lots": give a number between 0.25 and 64`,
		`✗ "bad name!": use lowercase letters`,
		`✗ "--help": use lowercase letters, digits and '-', at most 63, starting and ending with a letter or digit`,
		"✓ runtime image " + images.RuntimeImage,
		"✓ controller image " + ctrlID + " (reference build of " + h.now.Add(-24*time.Hour).UTC().Format(time.DateOnly) + ", Claude Code 2.1.352, runtimes: none)\n",
		"Add Python (",
		"✓ config written to " + filepath.Join(h.configDir(), "config.json") + " (mode 0600)\n",
		"Memory in MB (256-65536) [1536]: ",
		"Remote Control name [w-ws]: ",
		"Add domains (Enter to finish): ",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q", want)
		}
	}
	if strings.Contains(r.stderr, "Controller image ID") || strings.Contains(r.stderr, "Build it now?") {
		t.Error("asked for an image, or to build, with a usable record")
	}
	c := h.readConfig()
	if c.Controller.Workspace != h.ws || c.Controller.Image != ctrlID || c.Docker.Socket != h.sock ||
		c.Controller.RemoteControlName != "w-ws" || c.Controller.Resources != (config.Resources{MemoryMB: 1536, CPUs: 1.5, PIDs: 512}) ||
		strings.Join(c.Egress.Allow, ",") != "api.anthropic.com,platform.claude.com,github.com,.githubusercontent.com" {
		t.Errorf("config %+v", c)
	}
	// The config is written, not shown, and nothing asks to write it.
	if strings.Contains(r.stdout+r.stderr, `"workspace":`) || strings.Contains(r.stderr, "Write it") {
		t.Error("config shown, or its write asked")
	}
	if !strings.Contains(r.stdout, "All checks passed. Pinned daemon "+zeroID) || !strings.Contains(r.stdout, "Next: warden up") {
		t.Error("no summary")
	}
	if len(h.gits) != 0 {
		t.Errorf("git ran: %v", h.gits)
	}
	if h.fake.Called([]string{"pull", images.RuntimeImage}) {
		t.Error("pulled a local image")
	}
}

func TestGuidedDefaultWorkspaceIsCwd(t *testing.T) {
	h := newHost(t)
	h.cwd = h.ws
	h.guided("", "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code != 0 || !strings.Contains(r.stderr, "["+h.ws+"]") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	// A cwd that fails mount validation is no default.
	h2 := newHost(t)
	h2.cwd = h2.home
	h2.guided("", h2.ws, "", "", "", "", "", "", "", "", "", "", "y")
	r = h2.run("init")
	if r.code != 0 || strings.Contains(r.stderr, "["+h2.home+"]") || !strings.Contains(r.stderr, "a workspace is required") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

// Run from the folder that holds the warden binary, init doesn't offer that
// folder as the workspace and refuses it when typed: the agent could replace
// the binary.
func TestGuidedRefusesTheBinaryFolder(t *testing.T) {
	h := newHost(t)
	dist := filepath.Join(h.root, "warden-dist")
	if err := os.Mkdir(dist, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(h.cn.Executable)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dist, "warden")
	if err := os.WriteFile(exe, data, 0o755); err != nil {
		t.Fatal(err)
	}
	h.envHook = func(e *env) { e.executable = func() (string, error) { return exe, nil } }
	h.cwd = dist
	h.guided("", dist, h.ws, "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if strings.Contains(r.stderr, "["+dist+"]") {
		t.Errorf("offered the binary's folder as the default:\n%s", r.stderr)
	}
	for _, want := range []string{"a workspace is required", "contains the running warden binary " + exe} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	if h.readConfig().Controller.Workspace != h.ws {
		t.Fatal("config lacks the workspace")
	}
}

func TestGuidedCreatesWorkspace(t *testing.T) {
	h := newHost(t)
	nw := filepath.Join(h.root, "new-repo")
	h.guided(nw, "n", nw, "y", "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	t.Log(r.stderr)
	if r.code != 0 {
		t.Fatalf("exit %d", r.code)
	}
	if strings.Count(r.stderr, nw+" does not exist. Create it and run git init? [y/N] ") != 2 {
		t.Error("didn't ask twice")
	}
	if len(h.gits) != 1 || h.gits[0] != nw {
		t.Fatalf("git init calls %v", h.gits)
	}
	if fi, err := os.Stat(nw); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v %v", fi, err)
	}
	if h.readConfig().Controller.Workspace != nw {
		t.Error("workspace not the created folder")
	}
}

// A would-be workspace in a forbidden place is refused before anything is
// created, and git never runs.
func TestGuidedNewWorkspaceRefused(t *testing.T) {
	h := newHost(t)
	os.MkdirAll(filepath.Join(h.home, ".ssh"), 0o700)
	h.guided(filepath.Join(h.home, ".ssh", "repo"), filepath.Join(h.root, "nope", "repo"), h.ws, "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if !strings.Contains(r.stderr, "use a folder outside it") || !strings.Contains(r.stderr, "create the parent folder first") {
		t.Fatalf("\n%s", r.stderr)
	}
	if len(h.gits) != 0 {
		t.Fatal("git ran")
	}
	if _, err := os.Stat(filepath.Join(h.home, ".ssh", "repo")); !os.IsNotExist(err) {
		t.Fatal("created a folder in .ssh")
	}
}

func TestGuidedNoGit(t *testing.T) {
	h := newHost(t)
	os.Remove(filepath.Join(h.root, "bin/git"))
	nw := filepath.Join(h.root, "new-repo")
	h.guided(nw, h.ws, "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code != 0 || !strings.Contains(r.stderr, "install git, or create the folder yourself") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if _, err := os.Stat(nw); !os.IsNotExist(err) {
		t.Fatal("created the folder without git")
	}
}

// EOF at any prompt stops init with nothing written.
func TestGuidedEOFAnywhere(t *testing.T) {
	answers := []string{"<workspace>", "", "", "", "", "", "", "", "", "", ""}
	for n := range len(answers) {
		h := newHost(t)
		a := append([]string(nil), answers...)
		a[0] = h.ws
		h.guided()
		h.stdin = strings.Join(a[:n], "\n")
		if n > 0 {
			h.stdin += "\n"
		}
		r := h.run("init")
		if r.code != 1 || !strings.Contains(r.stderr, "no input; nothing written") {
			t.Fatalf("EOF after %d answers: exit %d\n%s", n, r.code, r.stderr)
		}
		h.noConfig()
		if _, err := os.Stat(h.stateFile()); !os.IsNotExist(err) {
			t.Fatalf("EOF after %d answers: state written", n)
		}
	}
}

// Without a terminal, or with --json, init is exactly as before: no
// prompts, no docker calls, no git.
func TestGuidedNotWithoutTerminal(t *testing.T) {
	for _, tc := range []struct {
		tty  bool
		args []string
	}{{false, []string{"init"}}, {true, []string{"init", "--json"}}} {
		h := newHost(t)
		h.tty = tc.tty
		h.stdin = h.ws + "\n"
		r := h.run(tc.args...)
		if r.code != 1 || r.stdout != exampleConfig || strings.Contains(r.stderr, "Workspace") {
			t.Fatalf("%v: exit %d\n%s", tc.args, r.code, r.stderr)
		}
		if len(h.fake.Calls) != 0 || len(h.gits) != 0 {
			t.Fatalf("%v: docker %v git %v", tc.args, h.fake.Calls, h.gits)
		}
	}
}

// An existing config is never replaced by the guided setup.
func TestGuidedNotWithConfig(t *testing.T) {
	h := newHost(t)
	h.writeConfig()
	h.tty = true
	r := h.run("init")
	if r.code != 0 || strings.Contains(r.stderr, "Workspace") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

func TestGuidedPullsRuntimeImage(t *testing.T) {
	h := newHost(t)
	h.guided(h.ws, "", "", "", "", "", "", "y", "", "", "", "")
	h.fake.On(checkstest.ArgsImage(images.RuntimeImage), dockertest.Response{ExitCode: 1, Stderr: "Error: No such image: " + images.RuntimeImage})
	h.fake.On([]string{"pull", images.RuntimeImage}, dockertest.Response{Do: func([]byte) {
		h.fake.On(checkstest.ArgsImage(images.RuntimeImage), dockertest.Response{Stdout: "sha256:" + strings.Repeat("a", 64) + "\n"})
	}})
	r := h.run("init")
	t.Log(r.stderr)
	if r.code != 0 {
		t.Fatalf("exit %d", r.code)
	}
	for _, want := range []string{"✗ runtime image not on this machine.\n", "    docker pull " + images.RuntimeImage + "\n", "Pull it now? [y/N] ", "✓ runtime image "} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q", want)
		}
	}
}

// Declining the pull isn't fatal; the checks then fail canary.image.
func TestGuidedDeclinesPull(t *testing.T) {
	h := newHost(t)
	h.guided(h.ws, "", "", "", "", "", "", "n", "", "", "", "")
	h.fake.On(checkstest.ArgsImage(images.RuntimeImage), dockertest.Response{ExitCode: 1, Stderr: "Error: No such image: " + images.RuntimeImage})
	r := h.run("init")
	if r.code != 1 || !strings.Contains(r.stdout, "✗ canary.image") || !strings.Contains(r.stdout, "fix: docker pull "+images.RuntimeImage) {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if h.fake.Called([]string{"pull", images.RuntimeImage}) {
		t.Fatal("pulled without y")
	}
	h.readConfig()
}

// Docker unreachable during the image steps: init stops, nothing written.
func TestGuidedDockerUnreachable(t *testing.T) {
	h := newHost(t)
	h.guided(h.ws, "", "", "", "", "", "")
	h.fake.On(checkstest.ArgsImage(images.RuntimeImage), dockertest.Response{ExitCode: 1, Stderr: "Cannot connect to the Docker daemon"})
	r := h.run("init")
	if r.code != 1 || !strings.Contains(r.stderr, "cannot reach Docker: Cannot connect to the Docker daemon; nothing written") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	h.noConfig()
}

// buildPrep scripts a successful reference build.
func (h *host) scriptBuild(id string) []string {
	dir := filepath.Join(h.stateDir(), "build", strings.Repeat("00", 16))
	args := []string{"buildx", "build", "--progress=plain", "--build-arg", "CLAUDE_VERSION=" + h.claude, "--iidfile", filepath.Join(dir, "iid"), filepath.Join(dir, "context")}
	dc := filepath.Join(dir, "docker-config")
	h.fake.On([]string{"buildx", "version"}, dockertest.Response{Stdout: "buildx v0.20.0\n"})
	h.fake.On(args, dockertest.Response{Do: func([]byte) {
		// What the real buildx does to DOCKER_CONFIG.
		os.WriteFile(filepath.Join(dc, ".token_seed"), []byte("x"), 0o600)
		os.Mkdir(filepath.Join(dc, "buildx"), 0o700)
		got, _ := os.ReadFile(filepath.Join(dir, "context", "Dockerfile"))
		want := images.ControllerDockerfile
		if h.wantDockerfile != nil {
			want = h.wantDockerfile
		}
		if string(got) != string(want) {
			h.t.Error("context isn't the Dockerfile for the chosen runtimes")
		}
		os.WriteFile(filepath.Join(dir, "iid"), []byte(id), 0o600)
	}})
	df := images.ControllerDockerfile
	if h.wantDockerfile != nil {
		df = h.wantDockerfile
	}
	sum := sha256.Sum256(df)
	h.fake.On([]string{"tag", id, "warden-controller:" + h.claude + "-" + hex.EncodeToString(sum[:])[:12]}, dockertest.Response{})
	h.fake.On(inspectJSONArgs(id), dockertest.Response{Stdout: goodImage(id)})
	return args
}

// The open-egress question follows the warning, and only y writes allow_all;
// the list is written either way.
func TestGuidedOpenEgress(t *testing.T) {
	for ans, want := range map[string]bool{"y": true, "": false, "yes": false, "n": false} {
		h := newHost(t)
		h.guided(h.ws, "github.com", "", ans, "", "", "", "", "", "", "", "")
		r := h.run("init")
		if r.code != 0 {
			t.Fatalf("%q: exit %d\n%s", ans, r.code, r.stderr)
		}
		if !strings.Contains(r.stderr, controller.OpenWarning+"\n\nOpen egress to any public HTTPS host? [y/N] ") {
			t.Errorf("%q: no warning before the question:\n%s", ans, r.stderr)
		}
		c := h.readConfig()
		if c.Egress.AllowAll != want || !slices.Equal(c.Egress.Allow, []string{"api.anthropic.com", "platform.claude.com", "github.com"}) {
			t.Errorf("%q: egress %+v", ans, c.Egress)
		}
	}
}

// A line may hold several domains; one bad entry and the line adds nothing.
func TestGuidedDomainsPerLine(t *testing.T) {
	var out bytes.Buffer
	g := &guide{e: &env{stderr: &out}, in: bufio.NewReader(strings.NewReader(
		"github.com https://pypi.org/simple .npmjs.org\n" + // one bad entry
			"  github.com\t.npmjs.org  api.anthropic.com github.com\n" +
			"\n"))}
	allow, err := g.domains()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"api.anthropic.com", "platform.claude.com", "github.com", ".npmjs.org"}; !slices.Equal(allow, want) {
		t.Fatalf("allow %v, want %v\n%s", allow, want, out.String())
	}
	for _, want := range []string{
		`"https://pypi.org/simple"`, "write it as pypi.org; nothing on this line was added",
		"✗ api.anthropic.com is already included", "✗ github.com is already included",
		"Add domains (Enter to finish): ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, out.String())
		}
	}
}

func TestDomainHint(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/x/y":   "github.com",
		"GitHub.com":               "github.com",
		"*.example.com":            ".example.com",
		"example.com:443":          "example.com",
		"user@example.com":         "example.com",
		"http://a.example.com/?q":  "a.example.com",
		"example.com.":             "example.com",
		"https://*.example.com:8/": ".example.com",
	} {
		if got := domainHint(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestGuidedGitFails(t *testing.T) {
	h := newHost(t)
	nw := filepath.Join(h.root, "new-repo")
	h.guided(nw, "y")
	h.envHook = func(e *env) {
		e.gitInit = func(context.Context, string, string, string) error { return errors.New("git init: boom") }
	}
	r := h.run("init")
	if r.code != 1 || !strings.Contains(r.stderr, "created "+nw+", but git init: boom") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	h.noConfig()
	if _, err := os.Stat(nw); err != nil {
		t.Fatal("the created folder was removed; Warden never removes a folder")
	}
}

// A config that appears while the questions are asked is never replaced.
func TestGuidedNeverOverwrites(t *testing.T) {
	h := newHost(t)
	h.guided(h.ws, "", "", "", "", "", "", "", "", "", "")
	file := filepath.Join(h.configDir(), "config.json")
	h.fake.On(inspectJSONArgs(ctrlID), dockertest.Response{Stdout: goodImage(ctrlID), Do: func([]byte) {
		os.WriteFile(file, []byte("theirs"), 0o600)
	}})
	r := h.run("init")
	if r.code != 1 || !strings.Contains(r.stderr, "write config:") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if got, _ := os.ReadFile(file); string(got) != "theirs" {
		t.Fatalf("config replaced: %q", got)
	}
}

// Without the running binary's path, no workspace can be checked against
// it, so the guided init stops before asking anything.
func TestGuidedNeedsTheBinaryPath(t *testing.T) {
	h := newHost(t)
	h.envHook = func(e *env) { e.executable = func() (string, error) { return "", errors.New("no /proc") } }
	h.guided(h.ws, "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code == 0 || !strings.Contains(r.stderr, "warden init: cannot find the running warden binary: no /proc") || strings.Contains(r.stderr, "Workspace") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	h.noConfig()
}

// A registry shared by two runtimes (the fake catalog's A and B) is asked
// about once, even when the answer is n.
func TestRegistryAskedOncePerHosts(t *testing.T) {
	saved := images.Catalog
	t.Cleanup(func() { images.Catalog = saved })
	images.Catalog = []images.Runtime{
		{Name: "a", Title: "A", Registry: "the A registry", Hosts: []string{"reg.example"}},
		{Name: "b", Title: "B", Requires: "a", Registry: "the A registry", Hosts: []string{"reg.example"}},
		{Name: "c", Title: "C", Registry: "the C registry", Hosts: []string{"c.example", "api.anthropic.com"}},
	}
	var out bytes.Buffer
	g := &guide{e: &env{stderr: &out}, in: bufio.NewReader(strings.NewReader("n\ny\n"))}
	allow, err := g.registries([]string{"a", "b", "c"}, []string{"api.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "Allow the A registry"); n != 1 {
		t.Fatalf("asked %d times about the shared registry:\n%s", n, out.String())
	}
	if !slices.Equal(allow, []string{"api.anthropic.com", "c.example"}) {
		t.Fatalf("allow %v", allow)
	}
	// Every host already allowed: not asked.
	out.Reset()
	g.in = bufio.NewReader(strings.NewReader(""))
	if _, err := g.registries([]string{"c"}, []string{"c.example", "api.anthropic.com"}); err != nil || out.Len() != 0 {
		t.Fatalf("asked anyway: %v %q", err, out.String())
	}
}

// pre is the answers up to the runtime questions: the workspace, no more
// domains, egress closed, the default limits and name.
func (h *host) pre() []string { return []string{h.ws, "", "", "", "", "", ""} }

// With no record init builds, and a second init reuses the build: no image
// question, no build.
func TestGuidedBuildsAndReuses(t *testing.T) {
	h := newHost(t)
	built := "sha256:" + strings.Repeat("b1", 32)
	args := h.scriptBuild(built)
	h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
	r := h.run("init")
	t.Log(r.stderr)
	if r.code != 0 {
		t.Fatalf("exit %d", r.code)
	}
	ref, _ := images.Describe(images.ControllerDockerfile)
	ref.ClaudeVersion, ref.ClaudeChannel = "2.1.352", "stable"
	for _, want := range []string{"Add Python (", "Reference image: " + ref.String() + ".", "    docker " + strings.Join(args, " "), "Build it now? [y/N] ", "✓ built " + built} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q", want)
		}
	}
	if strings.Contains(r.stderr, "Controller image ID") {
		t.Error("asked for an image ID")
	}
	if h.readConfig().Controller.Image != built {
		t.Fatal("config lacks the built image")
	}
	rec, err := refimage.LoadRecord(h.stateDir())
	if err != nil || rec == nil || rec.ImageID != built || rec.DockerfileSHA256 != images.DockerfileSHA256() || !rec.BuiltAt.Equal(h.now) || rec.Runtimes == nil || len(rec.Runtimes) != 0 {
		t.Fatalf("record %+v %v", rec, err)
	}
	// buildx ran with the build's own Docker config, never the shared one.
	dc := filepath.Join(h.stateDir(), "build", strings.Repeat("00", 16), "docker-config")
	for _, a := range [][]string{{"buildx", "version"}, args} {
		if got, ok := h.fake.ConfigOf(a); !ok || got != dc {
			t.Errorf("docker %s ran with DOCKER_CONFIG %q, want %q", strings.Join(a, " "), got, dc)
		}
	}
	if got, _ := h.fake.ConfigOf(inspectJSONArgs(built)); got != "" {
		t.Errorf("the contract check ran with DOCKER_CONFIG %q", got)
	}
	if entries, _ := os.ReadDir(filepath.Join(h.stateDir(), "build")); len(entries) != 0 {
		t.Fatalf("build dirs left: %v", entries)
	}

	// A second guided init reuses the build.
	os.Remove(filepath.Join(h.configDir(), "config.json"))
	h.fake.Calls = nil
	h.answers(slices.Concat(h.pre(), keep)...)
	r = h.run("init")
	want := "✓ controller image " + built + " (reference build of " + h.now.UTC().Format(time.DateOnly) + ", Claude Code 2.1.352, runtimes: none)\n"
	if r.code != 0 || !strings.Contains(r.stderr, want) {
		t.Fatalf("exit %d, stderr lacks %q:\n%s", r.code, want, r.stderr)
	}
	if h.fake.Called(args) || h.fake.Called([]string{"buildx", "version"}) || strings.Contains(r.stderr, "Build it now?") {
		t.Fatal("rebuilt")
	}
	if h.readConfig().Controller.Image != built {
		t.Fatal("config lacks the reused image")
	}
}

// A record that can't be reused (its image is gone) is said so, and init
// builds.
func TestGuidedUnusableRecordBuilds(t *testing.T) {
	h := newHost(t)
	h.record(ctrlID, []string{"python"}, h.now)
	h.fake.On(inspectJSONArgs(ctrlID), dockertest.Response{ExitCode: 1, Stderr: "Error: No such image: " + ctrlID})
	built := "sha256:" + strings.Repeat("b4", 32)
	h.scriptBuild(built)
	h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
	r := h.run("init")
	if r.code != 0 || !strings.Contains(r.stderr, "(the last reference build can't be reused: ") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	// Its runtimes are no defaults: Python is [y/N], and Enter left it out.
	if !strings.Contains(r.stderr, "Add Python (") || strings.Contains(r.stderr, "[Y/n]") {
		t.Errorf("defaults from an unusable record:\n%s", r.stderr)
	}
	if h.readConfig().Controller.Image != built {
		t.Fatal("config lacks the built image")
	}
}

// Without buildx, init asks the runtime questions, then stops with the
// hint and writes nothing.
func TestGuidedNoBuildx(t *testing.T) {
	h := newHost(t)
	h.fake.On([]string{"buildx", "version"}, dockertest.Response{ExitCode: 1, Stderr: "docker: 'buildx' is not a docker command."})
	h.answers(slices.Concat(h.pre(), keep)...)
	r := h.run("init")
	if r.code != 1 || !strings.Contains(r.stderr, refimage.BuildxHint+"; nothing written") || !strings.Contains(r.stderr, "Add Rust (") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	h.noConfig()
}

// Declining the build ends init: nothing written, nothing built.
func TestGuidedBuildDeclined(t *testing.T) {
	h := newHost(t)
	args := h.scriptBuild("sha256:" + strings.Repeat("b5", 32))
	h.answers(slices.Concat(h.pre(), keep, []string{"", "y"})...)
	r := h.run("init")
	if r.code != 1 || !strings.Contains(r.stderr, "warden init: the controller image wasn't built; nothing written. Run warden init again") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	h.noConfig()
	if h.fake.Called(args) {
		t.Fatal("built without y")
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec != nil {
		t.Fatalf("recorded %+v", rec)
	}
	if entries, _ := os.ReadDir(filepath.Join(h.stateDir(), "build")); len(entries) != 0 {
		t.Fatalf("build dirs left: %v", entries)
	}
}

// The build output reaches the terminal as it runs, without escape
// sequences; a failed build ends init with nothing written.
func TestGuidedBuildStreamsAndFails(t *testing.T) {
	h := newHost(t)
	args := h.scriptBuild("unused")
	h.fake.On(args, dockertest.Response{ExitCode: 1, Stdout: "#5 [base 2/2] RUN apt-get update\n", Stderr: "\x1b]0;pwned\x07E: Unable to fetch\n"})
	h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
	r := h.run("init")
	if r.code != 1 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	for _, want := range []string{"output follows)\n#5 [base 2/2] RUN apt-get update\n]0;pwnedE: Unable to fetch\n", "warden init: docker buildx build: exit 1; nothing written. Run warden init again"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	if strings.Contains(r.stderr, "\x1b") || strings.Contains(r.stderr, "\x07") {
		t.Error("an escape sequence reached the terminal")
	}
	h.noConfig()
}

// A build with Python records it; the next init offers Python as [Y/n] and
// reuses the build; leaving Python out builds again.
func TestGuidedBuildsWithPython(t *testing.T) {
	h := newHost(t)
	built := "sha256:" + strings.Repeat("b2", 32)
	df, err := images.Dockerfile([]string{"python"})
	if err != nil {
		t.Fatal(err)
	}
	h.wantDockerfile = df
	h.scriptBuild(built)
	h.answers(slices.Concat(h.pre(), []string{"y", "n", "n", "n", "y", "y"})...)
	r := h.run("init")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	py, _ := images.Lookup("python")
	for _, want := range []string{
		"Add Python (" + py.Versions + ")? [y/N] ",
		"Allow the Python package index (pypi.org, files.pythonhosted.org)? [y/N] ",
		"Runtimes: Python (" + py.Versions + ").",
		"✓ built " + built,
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q", want)
		}
	}
	cfg := h.readConfig()
	if cfg.Controller.Image != built || !slices.Contains(cfg.Egress.Allow, "pypi.org") || !slices.Contains(cfg.Egress.Allow, "files.pythonhosted.org") {
		t.Fatalf("config %+v", cfg)
	}
	sum, _ := images.DockerfileSHA256For([]string{"python"})
	rec, err := refimage.LoadRecord(h.stateDir())
	if err != nil || rec.ImageID != built || rec.DockerfileSHA256 != sum || !slices.Equal(rec.Runtimes, []string{"python"}) {
		t.Fatalf("record %+v %v", rec, err)
	}

	// Enter keeps Python; its registry is asked again, and n leaves it out.
	os.Remove(filepath.Join(h.configDir(), "config.json"))
	h.fake.Calls = nil
	h.answers(slices.Concat(h.pre(), keep, []string{"n"})...)
	r = h.run("init")
	if r.code != 0 || !strings.Contains(r.stderr, "Add Python ("+py.Versions+")? [Y/n] ") || !strings.Contains(r.stderr, "Add Go (") ||
		!strings.Contains(r.stderr, "Allow the Python package index") || !strings.Contains(r.stderr, "runtimes: Python)") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if n := strings.Count(r.stderr, "[Y/n]"); n != 1 {
		t.Errorf("%d runtimes offered as recorded, want only Python", n)
	}
	if cfg := h.readConfig(); cfg.Controller.Image != built || slices.Contains(cfg.Egress.Allow, "pypi.org") || h.fake.Called([]string{"buildx", "version"}) {
		t.Fatalf("config %+v, or rebuilt", cfg)
	}

	// n to Python: the record no longer matches, so init builds without it.
	os.Remove(filepath.Join(h.configDir(), "config.json"))
	plain := "sha256:" + strings.Repeat("b6", 32)
	h.wantDockerfile = nil
	h.scriptBuild(plain)
	h.answers(slices.Concat(h.pre(), []string{"n", "", "", ""}, []string{"y"})...)
	r = h.run("init")
	if r.code != 0 || h.readConfig().Controller.Image != plain {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec == nil || rec.ImageID != plain || len(rec.Runtimes) != 0 {
		t.Fatalf("record %+v", rec)
	}
}

// Registry hosts are added only on y.
func TestGuidedRegistriesOnlyOnYes(t *testing.T) {
	h := newHost(t)
	df, _ := images.Dockerfile([]string{"python"})
	h.wantDockerfile = df
	h.scriptBuild("sha256:" + strings.Repeat("b3", 32))
	h.answers(slices.Concat(h.pre(), []string{"y", "n", "n", "n", "n", "y"})...)
	r := h.run("init")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	for _, host := range []string{"pypi.org", "files.pythonhosted.org"} {
		if slices.Contains(h.readConfig().Egress.Allow, host) {
			t.Fatalf("%s allowed", host)
		}
	}
}

func TestYesDefault(t *testing.T) {
	for in, want := range map[string]bool{"\n": true, "y\n": true, "n\n": false, "yes\n": false, "Y\n": false} {
		var out bytes.Buffer
		g := &guide{e: &env{stderr: &out}, in: bufio.NewReader(strings.NewReader(in))}
		got, err := g.yesDefault("Add it?", true)
		if err != nil || got != want || out.String() != "Add it? [Y/n] " {
			t.Errorf("%q: %v %v %q", in, got, err, out.String())
		}
	}
	g := &guide{e: &env{stderr: io.Discard}, in: bufio.NewReader(strings.NewReader(""))}
	if _, err := g.yesDefault("Add it?", true); !errors.Is(err, errNoInput) {
		t.Errorf("EOF: %v", err)
	}
}

// A build is tagged for people; a failed tag only warns, and reuse never
// tags.
func TestGuidedTagsTheBuild(t *testing.T) {
	built := "sha256:" + strings.Repeat("b7", 32)
	tag := []string{"tag", built, "warden-controller:2.1.352-" + images.DockerfileSHA256()[:12]}

	h := newHost(t)
	h.scriptBuild(built)
	h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
	r := h.run("init")
	if r.code != 0 || !h.fake.Called(tag) || !strings.Contains(r.stderr, "✓ tagged "+tag[2]) {
		t.Fatalf("exit %d, tagged %v\n%s", r.code, h.fake.Called(tag), r.stderr)
	}
	if got, _ := h.fake.ConfigOf(tag); got != "" {
		t.Errorf("docker tag ran with the build's DOCKER_CONFIG %q", got)
	}
	// Reuse doesn't tag again.
	os.Remove(filepath.Join(h.configDir(), "config.json"))
	h.fake.Calls = nil
	h.answers(slices.Concat(h.pre(), keep)...)
	if r := h.run("init"); r.code != 0 || h.fake.Called(tag) {
		t.Fatalf("exit %d, or tagged on reuse\n%s", r.code, r.stderr)
	}

	h = newHost(t)
	h.scriptBuild(built)
	h.fake.On(tag, dockertest.Response{ExitCode: 1, Stderr: "Error: refusing\n"})
	h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
	r = h.run("init")
	if r.code != 0 || !strings.Contains(r.stderr, "  ! could not tag it "+tag[2]+" (exit 1: Error: refusing); nothing else changes\n") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if h.readConfig().Controller.Image != built {
		t.Fatal("a failed tag changed the outcome")
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec == nil || rec.ImageID != built {
		t.Fatalf("record %+v", rec)
	}
}

// An existing folder with no .git: Enter runs git init in it, and init
// goes on with it as the workspace.
func TestGuidedGitInitsExistingFolder(t *testing.T) {
	h := newHost(t)
	old := filepath.Join(h.root, "old-repo")
	os.Mkdir(old, 0o700)
	os.WriteFile(filepath.Join(old, "notes.md"), []byte("x\n"), 0o600)
	h.guided(old, "", "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	for _, want := range []string{old + " is not a git repository. Run git init in it? [Y/n] ", "✓ git init in " + old + " (branch main)"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q", want)
		}
	}
	if len(h.gits) != 1 || h.gits[0] != old || h.readConfig().Controller.Workspace != old {
		t.Fatalf("git %v, workspace %s", h.gits, h.readConfig().Controller.Workspace)
	}
}

// n to git init asks for the workspace again; nothing runs in that folder.
func TestGuidedGitInitDeclined(t *testing.T) {
	h := newHost(t)
	old := filepath.Join(h.root, "old-repo")
	os.Mkdir(old, 0o700)
	h.guided(old, "n", h.ws, "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code != 0 || len(h.gits) != 0 || h.readConfig().Controller.Workspace != h.ws {
		t.Fatalf("exit %d, git %v\n%s", r.code, h.gits, r.stderr)
	}
}

// A .git that is a file or a symlink is refused, and git never runs.
func TestGuidedRefusesOddGit(t *testing.T) {
	for name, mk := range map[string]func(p string){
		"file":    func(p string) { os.WriteFile(p, []byte("gitdir: /elsewhere\n"), 0o600) },
		"symlink": func(p string) { os.Symlink("/elsewhere", p) },
	} {
		h := newHost(t)
		old := filepath.Join(h.root, "old-repo")
		os.Mkdir(old, 0o700)
		mk(filepath.Join(old, ".git"))
		h.guided(old, h.ws, "", "", "", "", "", "", "", "", "", "")
		r := h.run("init")
		if r.code != 0 || len(h.gits) != 0 || !strings.Contains(r.stderr, filepath.Join(old, ".git")+" is not a directory") {
			t.Fatalf("%s: exit %d, git %v\n%s", name, r.code, h.gits, r.stderr)
		}
	}
}

// Without git, an existing folder with no .git is refused, not changed.
func TestGuidedExistingFolderNoGit(t *testing.T) {
	h := newHost(t)
	os.Remove(filepath.Join(h.root, "bin/git"))
	old := filepath.Join(h.root, "old-repo")
	os.Mkdir(old, 0o700)
	h.guided(old, h.ws, "", "", "", "", "", "", "", "", "", "")
	r := h.run("init")
	if r.code != 0 || !strings.Contains(r.stderr, old+" is not a git repository, and git not found") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if _, err := os.Lstat(filepath.Join(old, ".git")); !os.IsNotExist(err) {
		t.Fatal(".git made without git")
	}
}

// A failed git init in an existing folder stops init with nothing written.
func TestGuidedGitInitExistingFails(t *testing.T) {
	h := newHost(t)
	old := filepath.Join(h.root, "old-repo")
	os.Mkdir(old, 0o700)
	h.guided(old, "y")
	h.envHook = func(e *env) {
		e.gitInit = func(context.Context, string, string, string) error { return errors.New("git init: boom") }
	}
	r := h.run("init")
	if r.code != 1 || !strings.Contains(r.stderr, "git init: boom ("+old+" is unchanged)") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	h.noConfig()
}

// The Remote Control name offered is "w-" and the workspace folder's name,
// made valid: lowercased, other characters become '-', cut to 63, no
// trailing '-'.
func TestGuidedName(t *testing.T) {
	long := strings.Repeat("a", 70)
	for ws, want := range map[string]string{
		"/home/u/code/discogs-chat": "w-discogs-chat",
		"/home/u/code/My Repo":      "w-my-repo",
		"/home/u/code/v1.2_x":       "w-v1-2-x",
		"/home/u/code/café":         "w-caf",
		"/home/u/code/repo-":        "w-repo",
		"/home/u/code/" + long:      "w-" + long[:61],
	} {
		if got := guidedName(ws); got != want {
			t.Errorf("guidedName(%q) = %q, want %q", ws, got, want)
		}
		if config.ValidateRemoteControlName(guidedName(ws)) != nil {
			t.Errorf("guidedName(%q) is not a valid name", ws)
		}
	}
}

// The build installs the channel's current Claude Code and records it; a
// newer release makes the next init build again instead of reusing.
func TestGuidedClaudeVersion(t *testing.T) {
	h := newHost(t)
	built := "sha256:" + strings.Repeat("d1", 32)
	args := h.scriptBuild(built)
	h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
	r := h.run("init")
	if r.code != 0 || !h.fake.Called(args) || !slices.Equal(h.lookups, []string{"stable"}) {
		t.Fatalf("exit %d, lookups %v\n%s", r.code, h.lookups, r.stderr)
	}
	if !strings.Contains(r.stderr, "Reference image: Claude Code 2.1.352 (stable) on debian:") || !strings.Contains(r.stderr, " --build-arg CLAUDE_VERSION=2.1.352 ") {
		t.Fatalf("stderr:\n%s", r.stderr)
	}
	rec, _ := refimage.LoadRecord(h.stateDir())
	if rec == nil || rec.ClaudeVersion != "2.1.352" || rec.ClaudeChannel != "stable" {
		t.Fatalf("record %+v", rec)
	}

	// 2.1.358 is out: the next init builds it.
	os.Remove(filepath.Join(h.configDir(), "config.json"))
	h.claude = "2.1.358"
	newer := "sha256:" + strings.Repeat("d2", 32)
	args = h.scriptBuild(newer)
	h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
	r = h.run("init")
	if r.code != 0 || !h.fake.Called(args) || !strings.Contains(r.stderr, "  The last build has Claude Code 2.1.352; stable is now 2.1.358.\n") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec == nil || rec.ImageID != newer || rec.ClaudeVersion != "2.1.358" {
		t.Fatalf("record %+v", rec)
	}
	if h.readConfig().Controller.Image != newer {
		t.Fatal("config lacks the new build")
	}
}

// A failed lookup reuses a build that matches otherwise, with a warning;
// with nothing to reuse it ends init: no build, nothing written.
func TestGuidedLookupFails(t *testing.T) {
	h := newHost(t)
	h.guided(slices.Concat(h.pre(), keep)...)
	h.claudeErr = errors.New("dial tcp: no route to host")
	r := h.run("init")
	if r.code != 0 || !strings.Contains(r.stderr, "  ! couldn't check for a newer Claude Code: dial tcp: no route to host\n") ||
		!strings.Contains(r.stderr, "✓ controller image "+ctrlID) {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}

	for name, claude := range map[string]struct {
		v   string
		err error
	}{"error": {"", errors.New("HTTP 503")}, "not a version": {"2.1.352 --build-arg X=1", nil}} {
		h := newHost(t)
		args := h.scriptBuild("sha256:" + strings.Repeat("d3", 32))
		h.claude, h.claudeErr = claude.v, claude.err
		h.answers(slices.Concat(h.pre(), keep, []string{"y"})...)
		r := h.run("init")
		if r.code != 1 || !strings.Contains(r.stderr, "warden init: couldn't look up the newest Claude Code (stable): ") ||
			!strings.Contains(r.stderr, "; nothing written. Run warden init again") {
			t.Fatalf("%s: exit %d\n%s", name, r.code, r.stderr)
		}
		if h.fake.Called(args) || h.fake.Called([]string{"buildx", "version"}) || strings.Contains(r.stderr, "Build it now?") {
			t.Fatalf("%s: built without a version", name)
		}
		h.noConfig()
	}
}

// A build from another channel isn't reused, but its runtimes are the
// defaults.
func TestGuidedOtherChannelBuilds(t *testing.T) {
	h := newHost(t)
	sum, _ := images.DockerfileSHA256For([]string{"python"})
	os.MkdirAll(h.stateDir(), 0o700)
	refimage.SaveRecord(h.stateDir(), refimage.Record{ImageID: ctrlID, DockerfileSHA256: sum, ClaudeVersion: "2.1.352", ClaudeChannel: "latest", Runtimes: []string{"python"}, BuiltAt: h.now})
	h.fake.On(inspectJSONArgs(ctrlID), dockertest.Response{Stdout: goodImage(ctrlID)})
	df, _ := images.Dockerfile([]string{"python"})
	h.wantDockerfile = df
	built := "sha256:" + strings.Repeat("d4", 32)
	args := h.scriptBuild(built)
	h.answers(slices.Concat(h.pre(), keep, []string{"", "y"})...)
	r := h.run("init")
	if r.code != 0 || !h.fake.Called(args) || !strings.Contains(r.stderr, "[Y/n]") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec == nil || rec.ClaudeChannel != "stable" || rec.ImageID != built {
		t.Fatalf("record %+v", rec)
	}
}
