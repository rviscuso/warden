//go:build e2e

package e2e

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/refimage"
)

// Phase 1b live test: the guided init builds the controller image with the
// chosen runtimes, and each tool runs under Warden's hardening with no
// network (docs/phase-1b.md, "Tests").

// probe is one command run in the built image.
type probe struct {
	args []string // argv; args[0] is the entrypoint
	want string   // in the output
	fail bool     // must exit non-zero
	// never must not be in the output: evidence of a download attempt.
	never []string
}

// downloadAttempt is what a failed download says; with --network none an
// attempt would show it.
var downloadAttempt = []string{"error sending request", "dns error", "failed to lookup address", "Could not connect"}

// probes are each runtime's checks, keyed by catalog name. A catalog entry
// without probes fails the test: every runtime is tested.
var probes = map[string][]probe{
	"python": {
		{args: []string{"python3", "-V"}, want: "Python 3.15.3"},
		{args: []string{"python", "-V"}, want: "Python 3.15.3"},
		{args: []string{"uv", "--version"}, want: "uv 0.13.15"},
		{args: []string{"uv", "python", "find"}, want: "/opt/uv/python/"},
		// UV_PYTHON_DOWNLOADS=never: another version fails without a download.
		{args: []string{"uv", "python", "install", "3.12"}, fail: true, never: downloadAttempt},
	},
}

func chosenRuntimes(t *testing.T) []string {
	t.Helper()
	v := os.Getenv("WARDEN_E2E_RUNTIMES")
	if v == "" {
		t.Skip("SKIP: no WARDEN_E2E_RUNTIMES given to scripts/e2e.sh")
	}
	var names []string
	if v == "all" {
		for _, r := range images.Catalog {
			names = append(names, r.Name)
		}
		return names
	}
	for _, n := range strings.Split(v, ",") {
		if _, ok := images.Lookup(n); !ok {
			t.Fatalf("WARDEN_E2E_RUNTIMES: unknown runtime %q", n)
		}
	}
	// In catalog order, with each one's requirement.
	for _, r := range images.Catalog {
		if slices.Contains(strings.Split(v, ","), r.Name) {
			names = append(names, r.Name)
		}
	}
	if err := images.CheckSelection(names); err != nil {
		t.Fatalf("WARDEN_E2E_RUNTIMES: %v", err)
	}
	return names
}

func TestRuntimesBuild(t *testing.T) {
	names := chosenRuntimes(t)
	if socket != "/var/run/docker.sock" {
		t.Skipf("SKIP: the guided init uses the default socket; this host uses %s", socket)
	}
	for _, r := range images.Catalog {
		if len(probes[r.Name]) == 0 {
			t.Errorf("runtime %s has no live probes", r.Name)
		}
	}
	requireLocal(t, images.RuntimeImage)
	s := newSandbox(t)
	before := imageIDs(t)

	// The workspace, defaults, then build: y for each chosen runtime, n for
	// each registry (nothing here needs one), y to build, y at the review.
	answers := []string{s.ws, "", "", "", "", "", "build"}
	var chosen []string
	for _, r := range images.Catalog {
		if r.Requires != "" && !slices.Contains(chosen, r.Requires) {
			continue
		}
		if slices.Contains(names, r.Name) {
			chosen = append(chosen, r.Name)
			answers = append(answers, "y")
		} else {
			answers = append(answers, "n")
		}
	}
	asked := map[string]bool{}
	for _, n := range chosen {
		r, _ := images.Lookup(n)
		if key := strings.Join(r.Hosts, " "); !asked[key] {
			asked[key] = true
			answers = append(answers, "n")
		}
	}
	answers = append(answers, "y", "y")

	out, code := s.wardenTTY(t, 45*time.Minute, answers, "init")
	t.Logf("terminal:\n%s", out)
	if code != 0 {
		t.Fatalf("guided init: exit %d", code)
	}
	c := s.loadConfig(t)
	built := c.Controller.Image
	if !before[built] {
		t.Cleanup(func() { removeImage(t, built) })
	}
	rec, err := refimage.LoadRecord(s.state + "/warden")
	if err != nil || rec == nil || rec.ImageID != built || !slices.Equal(rec.Runtimes, names) {
		t.Fatalf("record %+v %v, want runtimes %v", rec, err, names)
	}

	r := dockerRunner(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	user := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	for _, n := range names {
		for _, p := range probes[n] {
			name := "warden-e2e-" + randomSuffix(t)
			recordContainer(t, name)
			argv := []string{"run", "--rm", "--name", name, "--label", "warden.e2e=1",
				"--network", "none", "--user", user, "--read-only", "--cap-drop", "ALL",
				"--security-opt", "no-new-privileges:true", "--pids-limit", "512", "--memory", "2g",
				"--tmpfs", "/tmp:rw,exec,nosuid,nodev,mode=1777", "--tmpfs", "/home/agent:rw,exec,nosuid,nodev,mode=1777",
				"--pull", "never", "--entrypoint", p.args[0], built}
			argv = append(argv, p.args[1:]...)
			o, e, code, err := r.Run(ctx, argv, nil)
			r.Run(context.Background(), []string{"rm", "-f", name}, nil)
			if err != nil {
				t.Fatalf("%s: %v", strings.Join(p.args, " "), err)
			}
			got := string(o) + string(e)
			t.Logf("%s: exit %d: %s", strings.Join(p.args, " "), code, strings.TrimSpace(got))
			switch {
			case p.fail && code == 0:
				t.Errorf("%s: exit 0, want a failure", strings.Join(p.args, " "))
			case !p.fail && code != 0:
				t.Errorf("%s: exit %d", strings.Join(p.args, " "), code)
			case !strings.Contains(got, p.want):
				t.Errorf("%s: output lacks %q", strings.Join(p.args, " "), p.want)
			}
			for _, bad := range p.never {
				if strings.Contains(got, bad) {
					t.Errorf("%s: %q: it tried to download", strings.Join(p.args, " "), bad)
				}
			}
		}
	}
}
