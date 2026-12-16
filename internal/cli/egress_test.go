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
// up warns right before Apply?, and status says so while that proxy runs.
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
	if !strings.Contains(r.stderr, controller.OpenWarning+"\n\nApply? [y/N] ") {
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
