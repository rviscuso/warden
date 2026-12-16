//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rviscuso/warden/internal/controller"
)

// Phase 1b live test: a declared port is published by the proxy on
// 127.0.0.1 only and reaches a server in the controller; up, status and
// check report it (docs/phase-1b.md, "Declared ports"). The server is the
// tested warden binary's own proxy, run in the controller with docker exec
// from the workspace: it needs no tool in the controller image, and a 403
// to a CONNECT proves the reply came from inside the controller.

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
	const port = 3000
	hp := freePort(t)
	s.usePorts(t, []map[string]int{{"port": port, "host_port": hp}})
	url := "http://" + controller.PortHost + ":" + strconv.Itoa(hp)

	recordContainer(t, controller.ProxyName)
	recordContainer(t, controller.ControllerName)
	defer func() {
		s.warden(t, "", "down")
		if left := wardenPresent(t); len(left) > 0 {
			t.Errorf("left behind after down: %v", left)
		}
	}()

	out, errOut, code := s.warden(t, "y\n", "up")
	t.Logf("warden up: exit %d\n%s\n%s", code, out, errOut)
	if !strings.Contains(out, "Verified warden-proxy and warden-controller") {
		t.Fatalf("post-start verification didn't pass (exit %d)", code)
	}
	if !strings.Contains(out, "Port 3000: "+url+"\n"+controller.PortsReminder) {
		t.Errorf("up didn't print the port URL and the reminder")
	}

	// Published on 127.0.0.1 only, and only this port.
	r := dockerRunner(t)
	pub, _, _, err := r.Run(context.Background(), []string{"inspect", "--type", "container", "--format",
		"{{json .NetworkSettings.Ports}}", controller.ProxyName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var ports map[string][]struct{ HostIp, HostPort string }
	if err := json.Unmarshal(pub, &ports); err != nil {
		t.Fatalf("%v: %s", err, pub)
	}
	for k, bs := range ports {
		for _, b := range bs {
			if k != "3000/tcp" || b.HostIp != "127.0.0.1" || b.HostPort != strconv.Itoa(hp) {
				t.Errorf("published %s on %s:%s; want only 3000/tcp on 127.0.0.1:%d", k, b.HostIp, b.HostPort, hp)
			}
		}
	}
	if len(ports["3000/tcp"]) != 1 {
		t.Errorf("published ports %s", pub)
	}

	// The server in the controller. The binary is copied only now: up
	// refuses a workspace that holds the binary it runs.
	server := filepath.Join(s.ws, ".warden-e2e-server")
	bin, err := os.ReadFile(mustEnv(t, "WARDEN_E2E_BIN"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(server, bin, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(server)
	ids := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	if out, errOut, code, err := r.Run(context.Background(), []string{"exec", "-d", "-u", ids, "-e", "WARDEN_ROLE=proxy",
		controller.ControllerName, controller.WorkspaceTarget + "/.warden-e2e-server",
		"proxy", "--listen", ":3000", "--allow", "example.com"}, nil); err != nil || code != 0 {
		t.Fatalf("start the server in the controller: exit %d %v\n%s%s", code, err, out, errOut)
	}

	// Reached from the host on 127.0.0.1: CONNECT to a host the server
	// doesn't allow gets its 403.
	var status string
	for range 40 {
		if status = connectStatus(net.JoinHostPort("127.0.0.1", strconv.Itoa(hp))); strings.HasPrefix(status, "HTTP/1.1 403") {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !strings.HasPrefix(status, "HTTP/1.1 403") {
		t.Errorf("CONNECT through the published port: %q, want the controller server's 403", status)
	}
	// Not on the host's other addresses.
	if a, ok := otherHostAddr(t); ok {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(a, strconv.Itoa(hp)), 3*time.Second)
		if err == nil {
			c.Close()
			t.Errorf("the port answers on %s, not only on 127.0.0.1", a)
		}
	} else {
		t.Log("the host has no non-loopback address: that part is not tested")
	}
	logged := false
	for range 20 {
		out, _, _ = s.warden(t, "", "logs", "proxy", "-n", "1000")
		for _, l := range strings.Split(out, "\n") {
			var ev struct {
				Event, Host, Reason string
				Port                int
			}
			if json.Unmarshal([]byte(l), &ev) == nil && ev.Event == "open" && ev.Host == controller.ControllerName && ev.Port == port &&
				ev.Reason == "forward from port 3000" {
				logged = true
			}
		}
		if logged {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !logged {
		t.Errorf("no forward line in the proxy log:\n%s", out)
	}

	rep := s.checkJSON(t, "check")
	for _, c := range rep.Checks {
		if c.ID == "host.ports" && (c.Status != "pass" || !strings.Contains(c.Detail, "held by Warden's running proxy")) {
			t.Errorf("host.ports while up: %s %s", c.Status, c.Detail)
		}
		if c.ID == "canary.forward" && c.Status != "pass" {
			t.Errorf("canary.forward: %s %s", c.Status, c.Detail)
		}
	}

	out, errOut, code = s.warden(t, "", "status")
	if code != 0 || !strings.Contains(out, "Port 3000: "+url) {
		t.Errorf("status: exit %d\n%s%s", code, out, errOut)
	}
}

// connectStatus sends one CONNECT to addr and returns the status line.
func connectStatus(addr string) string {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return "error: " + err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "CONNECT warden-e2e.invalid:443 HTTP/1.1\r\nHost: warden-e2e.invalid:443\r\n\r\n"); err != nil {
		return "error: " + err.Error()
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "error: " + err.Error()
	}
	return strings.TrimSpace(line)
}

// otherHostAddr is one of the host's IPv4 addresses that isn't loopback.
func otherHostAddr(t *testing.T) (string, bool) {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			return n.IP.String(), true
		}
	}
	return "", false
}
