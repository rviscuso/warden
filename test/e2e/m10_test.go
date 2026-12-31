//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Phase 1c live test (docs/phase-1c.md): two instances in one Warden, side
// by side on the real daemon. Each passes init and check, canary included;
// a third whose workspace is inside the first's fails workspace.unique;
// warden list shows both; with CONTROLLER_IMAGE, up of each stops at the
// login check, as TestUpDown's does, without touching the other. Starting
// both and verifying them needs signed-in agent homes, which the live tests
// never have (option A on PR #32): that part is run by hand.

// another returns a second instance in s's Warden: its own random name and
// workspace, the same XDG directories, a copy of s's config pointed at its
// workspace.
func (s sandbox) another(t *testing.T) sandbox {
	t.Helper()
	o := s
	o.inst = "e2e-" + randomSuffix(t)
	o.ws = filepath.Join(s.root, o.inst)
	if err := os.MkdirAll(filepath.Join(o.ws, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(s.configFile())
	if err != nil {
		t.Fatal(err)
	}
	out := strings.Replace(string(cfg), `"`+s.ws+`"`, `"`+o.ws+`"`, 1)
	if out == string(cfg) {
		t.Fatal("no workspace in the config")
	}
	if err := os.WriteFile(o.configFile(), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestTwoInstances(t *testing.T) {
	a := newSandbox(t)
	a.initialized(t)
	b := a.another(t)
	out, errOut, code := b.warden(t, "", "init")
	t.Logf("warden init -i %s:\n%s%s", b.inst, out, errOut)
	if code != 0 || !strings.Contains(errOut, "Instance "+b.inst+" ("+b.ws+")") {
		t.Fatalf("second instance's init: exit %d", code)
	}
	for _, s := range []sandbox{a, b} {
		out, errOut, code := s.warden(t, "", "check")
		if code != 0 || !strings.Contains(out, "workspace.unique") || !strings.Contains(errOut, "Instance "+s.inst+" ") {
			t.Fatalf("check -i %s: exit %d\n%s%s", s.inst, code, out, errOut)
		}
	}
	if _, err := os.Stat(filepath.Join(a.share, "warden", "agents")); err != nil {
		t.Fatal(err)
	}

	// One instance per workspace.
	c := a.another(t)
	sub := filepath.Join(a.ws, "sub")
	os.MkdirAll(filepath.Join(sub, ".git"), 0o700)
	cfg, _ := os.ReadFile(c.configFile())
	os.WriteFile(c.configFile(), []byte(strings.Replace(string(cfg), `"`+c.ws+`"`, `"`+sub+`"`, 1)), 0o600)
	out, _, code = c.warden(t, "", "check")
	if code != 1 || !strings.Contains(out, "instance "+a.inst+"'s workspace is "+a.ws) {
		t.Fatalf("overlapping workspace: exit %d\n%s", code, out)
	}
	// And now a's own check fails too: the overlap is both instances'.
	if out, _, code := a.warden(t, "", "check"); code != 1 || !strings.Contains(out, "instance "+c.inst+"'s workspace is "+sub) {
		t.Fatalf("a's check with an overlapping instance: exit %d\n%s", code, out)
	}
	os.Remove(c.configFile())

	out, errOut, code = a.warden(t, "", "list")
	for _, s := range []sandbox{a, b} {
		if code != 0 || !strings.Contains(out, s.inst) || !strings.Contains(out, s.ws) {
			t.Fatalf("list: exit %d\n%s%s", code, out, errOut)
		}
	}
	if strings.Count(out, "not running") != 2 {
		t.Errorf("list:\n%s", out)
	}

	if image := os.Getenv("WARDEN_E2E_CONTROLLER_IMAGE"); image != "" {
		for _, s := range []sandbox{a, b} {
			s.useImage(t, image)
		}
		upNotSignedIn(t, a)
		upNotSignedIn(t, b)
	} else {
		t.Log("no CONTROLLER_IMAGE: up not tried")
	}

	out, errOut, code = a.warden(t, "", "down", "--all")
	if code != 0 || !strings.Contains(errOut, "Instance "+a.inst) || !strings.Contains(errOut, "Instance "+b.inst) {
		t.Fatalf("down --all: exit %d\n%s%s", code, out, errOut)
	}
}

// An old setup, phase 1's config.json, is refused before anything runs.
func TestOldSetupLive(t *testing.T) {
	s := newSandbox(t)
	os.MkdirAll(filepath.Join(s.config, "warden"), 0o700)
	if err := os.WriteFile(filepath.Join(s.config, "warden", "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init"}, {"check"}, {"up"}, {"down", "--all"}, {"list"}} {
		_, errOut, code := s.warden(t, "", args...)
		if code != 1 || !strings.Contains(errOut, "1. docker compose -p warden down") {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
	if _, err := os.Stat(filepath.Join(s.state, "warden")); !os.IsNotExist(err) {
		t.Errorf("the state directory was created: %v", err)
	}
}
