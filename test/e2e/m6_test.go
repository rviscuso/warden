//go:build e2e

package e2e

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/rviscuso/warden/internal/controller"
)

// Milestone 6 live test, as changed by milestone 8: warden up against the
// real daemon, with the controller image the operator built. The test's
// agent home is never signed in to Claude, so up must stop at the login
// check, naming warden login, and leave nothing behind. Post-start
// verification, check while up and status are not tested live here (option
// A on PR #32): they need a signed-in agent home.

// wardenPresent lists any of the sandbox instance's up or warden login
// containers or networks that exist now.
func wardenPresent(t *testing.T, s sandbox) []string {
	t.Helper()
	n := names(t, s)
	r := dockerRunner(t)
	ctx := context.Background()
	var found []string
	for _, args := range [][]string{
		{"inspect", "--type", "container", "--format", "{{.Name}}", n.Proxy, n.Controller, n.LoginProxy, n.Login},
		{"network", "inspect", "--format", "{{.Name}}", n.SandboxNet, n.EgressNet, n.LoginSandboxNet, n.LoginEgressNet},
	} {
		out, _, _, err := r.Run(ctx, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, strings.Fields(string(out))...)
	}
	return found
}

// upNotSignedIn runs warden up, with y on stdin and no terminal, in a
// sandbox whose agent home isn't signed in: up must exit 1 with the fix
// warden login, before it applies anything, and leave no
// container or network of either project.
func upNotSignedIn(t *testing.T, s sandbox) {
	t.Helper()
	n := names(t, s)
	recordContainer(t, n.Proxy)
	recordContainer(t, n.Controller)
	recordContainer(t, n.LoginProxy)
	defer func() {
		s.warden(t, "", "down")
		if left := wardenPresent(t, s); len(left) > 0 {
			t.Errorf("left behind after down: %v", left)
		}
	}()

	out, errOut, code := s.warden(t, "y\n", "up")
	t.Logf("warden up: exit %d\n%s\n%s", code, out, errOut)
	if code != 1 || !strings.Contains(errOut, "Claude Code isn't signed in to Claude") || !strings.Contains(errOut, "fix: run warden login") {
		t.Fatalf("up didn't stop at the login check (exit %d)", code)
	}
	if strings.Contains(out, "First up: applying") || strings.Contains(errOut, "Apply?") || strings.Contains(out, "Verified") {
		t.Error("up went past the login check")
	}
	// The login check's project is removed, and up's was never created.
	if left := wardenPresent(t, s); len(left) > 0 {
		t.Errorf("left behind by up: %v", left)
	}
}

// names are the sandbox instance's Docker names.
func names(t *testing.T, s sandbox) controller.Names {
	t.Helper()
	n, err := controller.NamesFor(s.inst)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUpDown(t *testing.T) {
	image := os.Getenv("WARDEN_E2E_CONTROLLER_IMAGE")
	if image == "" {
		t.Skip("SKIP: no CONTROLLER_IMAGE given to scripts/e2e.sh")
	}
	s := newSandbox(t)
	// The instance's name is random, so its Docker names are new: nothing
	// of another Warden is touched.
	if found := wardenPresent(t, s); len(found) > 0 {
		t.Fatalf("instance %s's containers or networks already exist: %v", s.inst, found)
	}
	s.initialized(t)
	s.useImage(t, image)
	upNotSignedIn(t, s)

	out, errOut, code := s.warden(t, "", "down")
	if code != 0 {
		t.Fatalf("down: exit %d\n%s%s", code, out, errOut)
	}
}
