package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/refimage"
)

// buildHost is an initialised host whose config uses zeroImage, recorded
// as a reference build of Claude Code version from channel.
func buildHost(t *testing.T, version, channel string) *host {
	t.Helper()
	h := newHost(t)
	h.writeConfig()
	if r := h.run("init"); r.code != ExitOK {
		t.Fatalf("init: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	refimage.SaveRecord(h.stateDir(), refimage.Record{ImageID: zeroImage, DockerfileSHA256: images.DockerfileSHA256(), ClaudeVersion: version, ClaudeChannel: channel, Runtimes: []string{}, BuiltAt: h.now})
	h.lookups, h.fake.Calls = nil, nil
	return h
}

func TestBuildUpToDate(t *testing.T) {
	h := buildHost(t, "2.1.352", "stable")
	before := h.configBytes()
	h.answers(keep...)
	r := h.run("build")
	if r.code != ExitOK || !strings.Contains(r.stderr, "  ✓ already up to date: controller image "+zeroImage+" (reference build of ") ||
		!strings.Contains(r.stdout, "config.json already uses it; nothing to write.\n") {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if strings.Contains(r.stderr, "Build it now?") || h.fake.Called([]string{"buildx", "version"}) || h.configBytes() != before {
		t.Fatal("built, or changed the config")
	}
	if !slices.Equal(h.lookups, []string{"stable"}) {
		t.Fatalf("lookups %v", h.lookups)
	}
}

// A newer Claude Code: build, then the config with a diff, written on y.
func TestBuildNewerWritesOnYes(t *testing.T) {
	h := buildHost(t, "2.1.300", "stable")
	built := "sha256:" + strings.Repeat("e1", 32)
	args := h.scriptBuild(built)
	h.answers(slices.Concat(keep, []string{"y", "y"})...)
	r := h.run("build")
	if r.code != ExitOK || !h.fake.Called(args) {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	for _, want := range []string{"The last build has Claude Code 2.1.300; stable is now 2.1.352.", "Build it now? [y/N] ", "✓ built " + built, "Write it? [y/N] "} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q", want)
		}
	}
	for _, want := range []string{"-    \"image\": \"" + zeroImage + "\",", "+    \"image\": \"" + built + "\",", "Written. warden up starts the new image"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if h.readConfig().Controller.Image != built {
		t.Fatal("config not written")
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec == nil || rec.ImageID != built || rec.ClaudeVersion != "2.1.352" {
		t.Fatalf("record %+v", rec)
	}
	// Nothing else in Docker: no compose, no container.
	for _, c := range h.fake.Calls {
		if c[0] == "compose" || c[0] == "run" || c[0] == "rm" {
			t.Fatalf("docker %v", c)
		}
	}
}

// n writes nothing; the build and its record stay, and the next build is
// up to date and offers the config again.
func TestBuildDeclinedWritesNothing(t *testing.T) {
	h := buildHost(t, "2.1.300", "stable")
	before := h.configBytes()
	built := "sha256:" + strings.Repeat("e2", 32)
	h.scriptBuild(built)
	h.answers(slices.Concat(keep, []string{"y", "n"})...)
	r := h.run("build")
	if r.code != ExitFail || !strings.Contains(r.stderr, "warden build: nothing written; config.json is unchanged") || h.configBytes() != before {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec == nil || rec.ImageID != built {
		t.Fatalf("record %+v", rec)
	}
	h.answers(slices.Concat(keep, []string{"y"})...)
	r = h.run("build")
	if r.code != ExitOK || !strings.Contains(r.stderr, "✓ already up to date: controller image "+built) || h.readConfig().Controller.Image != built {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

// Declining the build: nothing built, nothing written, and the fix names
// warden build.
func TestBuildDeclinedBuild(t *testing.T) {
	h := buildHost(t, "2.1.300", "stable")
	before := h.configBytes()
	args := h.scriptBuild("sha256:" + strings.Repeat("e3", 32))
	h.answers(slices.Concat(keep, []string{"n"})...)
	r := h.run("build")
	if r.code != ExitFail || h.fake.Called(args) || !strings.Contains(r.stderr, "warden build: the controller image wasn't built; nothing written. Run warden build again") || h.configBytes() != before {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

// A runtime added: its registry, accepted, is added to egress.allow too.
func TestBuildAddsRuntimeAndRegistry(t *testing.T) {
	h := buildHost(t, "2.1.352", "stable")
	df, _ := images.Dockerfile([]string{"python"})
	h.wantDockerfile = df
	built := "sha256:" + strings.Repeat("e4", 32)
	h.scriptBuild(built)
	h.answers("y", "n", "n", "n", "y", "y", "y")
	r := h.run("build")
	if r.code != ExitOK {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	py, _ := images.Lookup("python")
	c := h.readConfig()
	if c.Controller.Image != built || !slices.Contains(c.Egress.Allow, py.Hosts[0]) {
		t.Fatalf("config %+v", c)
	}
}

// The configured channel is the one looked up and recorded.
func TestBuildUsesTheConfiguredChannel(t *testing.T) {
	h := buildHost(t, "2.1.352", "stable")
	file := filepath.Join(h.configDir(), "config.json")
	cfg := strings.Replace(h.configBytes(), `"claude_channel": "stable"`, `"claude_channel": "latest"`, 1)
	os.WriteFile(file, []byte(cfg), 0o600)
	h.claude = "2.1.358"
	built := "sha256:" + strings.Repeat("e5", 32)
	h.scriptBuild(built)
	h.answers(slices.Concat(keep, []string{"y", "y"})...)
	r := h.run("build")
	if r.code != ExitOK || !slices.Equal(h.lookups, []string{"latest"}) || !strings.Contains(r.stderr, "Claude Code 2.1.358 (latest) on ") {
		t.Fatalf("exit %d, lookups %v\n%s", r.code, h.lookups, r.stderr)
	}
	if rec, _ := refimage.LoadRecord(h.stateDir()); rec == nil || rec.ClaudeChannel != "latest" || rec.ClaudeVersion != "2.1.358" {
		t.Fatalf("record %+v", rec)
	}
	if c := h.readConfig(); c.Controller.Channel() != "latest" || c.Controller.Image != built {
		t.Fatalf("config %+v", c.Controller)
	}
}

func TestBuildRefuses(t *testing.T) {
	h := newHost(t)
	h.tty = true
	if r := h.run("build"); r.code != ExitFail || !strings.Contains(r.stderr, "warden init") {
		t.Fatalf("before init: exit %d\n%s", r.code, r.stderr)
	}
	h = buildHost(t, "2.1.300", "stable")
	h.tty = false
	h.fake.Calls = nil
	if r := h.run("build"); r.code != ExitFail || !strings.Contains(r.stderr, "warden build: needs a terminal") || len(h.fake.Calls) != 0 {
		t.Fatalf("no terminal: exit %d\n%s", r.code, r.stderr)
	}
	if r := h.run("build", "now"); r.code != ExitUsage {
		t.Fatalf("argument: exit %d", r.code)
	}
	// A failed lookup reuses the build, with a warning; with nothing to
	// reuse, nothing is built.
	h.tty = true
	h.claudeErr = errors.New("HTTP 503")
	h.answers(keep...)
	r := h.run("build")
	if r.code != ExitOK || !strings.Contains(r.stderr, "! couldn't check for a newer Claude Code: HTTP 503") || !strings.Contains(r.stderr, "already up to date") {
		t.Fatalf("lookup failed, reuse: exit %d\n%s", r.code, r.stderr)
	}
	h.forget()
	h.answers(keep...)
	r = h.run("build")
	if r.code != ExitFail || !strings.Contains(r.stderr, "couldn't look up the newest Claude Code (stable)") || h.fake.Called([]string{"buildx", "version"}) {
		t.Fatalf("lookup failed: exit %d\n%s", r.code, r.stderr)
	}
}
