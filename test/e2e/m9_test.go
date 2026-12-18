//go:build e2e

package e2e

import (
	"encoding/json"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

// Phase 1b live test, as changed by milestone 8: with a declared port, up
// still stops at the login check (the test's agent home is never signed
// in), and nothing is published. The port's path through the proxy into the
// controller is not tested live here (option A on PR #32): it needs a
// signed-in agent home.

// freePort is a host port nothing listens on right now.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// usePorts sets controller.ports in the sandbox's config.
func (s sandbox) usePorts(t *testing.T, ports []map[string]int) {
	t.Helper()
	b, err := os.ReadFile(s.configFile())
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	ctl, ok := cfg["controller"].(map[string]any)
	if !ok {
		t.Fatalf("no controller object in the config:\n%s", b)
	}
	ctl["ports"] = ports
	if b, err = json.MarshalIndent(cfg, "", "  "); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.configFile(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPortsLive(t *testing.T) {
	image := os.Getenv("WARDEN_E2E_CONTROLLER_IMAGE")
	if image == "" {
		t.Skip("SKIP: no CONTROLLER_IMAGE given to scripts/e2e.sh")
	}
	if found := wardenPresent(t); len(found) > 0 {
		t.Skipf("SKIP: Warden's containers or networks already exist on this host (%v); run warden down first", found)
	}
	s := newSandbox(t)
	s.initialized(t)
	s.useImage(t, image)
	hp := freePort(t)
	s.usePorts(t, []map[string]int{{"port": 3000, "host_port": hp}})
	upNotSignedIn(t, s)

	// Nothing was published: the host port is still free.
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(hp)), 3*time.Second); err == nil {
		c.Close()
		t.Errorf("127.0.0.1:%d answers after up stopped at the login check", hp)
	}
}
