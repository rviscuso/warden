package controller

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rviscuso/warden/internal/compose"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/hardening"
)

var update = flag.Bool("update", false, "rewrite testdata/warden.golden.json")

const (
	testRuntime = "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testImage   = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

var testPolicy = compose.Policy{UID: 1000, GID: 1000, Socket: "/var/run/docker.sock", MPTCP: hardening.MPTCPPresent}

func testNames(t testing.TB, inst string) Names {
	t.Helper()
	n, err := NamesFor(inst)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func testParams() Params {
	names, err := NamesFor("app")
	if err != nil {
		panic(err)
	}
	return Params{
		Names: names, UID: 1000, GID: 1000,
		RuntimeImage:      testRuntime,
		Binary:            "/srv/state/warden/bin/warden-0123",
		Allow:             []string{"api.anthropic.com", "platform.claude.com"},
		Image:             testImage,
		Workspace:         "/srv/repo",
		AgentHome:         "/srv/share/warden/agents/app",
		RemoteControlName: "warden",
		MaxSessions:       2,
		Resources:         hardening.Resources{MemoryMB: 1536, CPUs: 1.5, Pids: 512},
		Host:              hardening.Host{MPTCP: hardening.MPTCPPresent},
	}
}

// TestGolden: the generated compose file, byte for byte. Regenerate with
// go test ./internal/controller -update, and review the diff.
func TestGolden(t *testing.T) {
	f, err := Project(testParams())
	if err != nil {
		t.Fatal(err)
	}
	got, err := compose.Render(f, testPolicy)
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "warden.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("generated compose differs from %s (run with -update and review):\n%s", golden, Diff(want, got))
	}
}

func TestProject(t *testing.T) {
	f, err := Project(testParams())
	if err != nil {
		t.Fatal(err)
	}
	c, px := f.Services["controller"], f.Services["proxy"]
	if c.ContainerName != "warden-app-controller" || px.ContainerName != "warden-app-proxy" || f.Name != "warden-app" {
		t.Errorf("names: %s %s %s", f.Name, c.ContainerName, px.ContainerName)
	}
	if strings.Join(c.Networks, ",") != "sandbox" || strings.Join(px.Networks, ",") != "sandbox,egress" {
		t.Errorf("networks: controller %v proxy %v", c.Networks, px.Networks)
	}
	if !f.Networks["sandbox"].Internal || f.Networks["sandbox"].Name != "warden-app-sandbox" || f.Networks["egress"].Name != "warden-app-egress" || f.Networks["egress"].Internal {
		t.Errorf("networks %+v", f.Networks)
	}
	if strings.Join(c.Entrypoint, " ") != "claude" || strings.Join(c.Command, " ") != "remote-control --remote-control-session-name-prefix warden --spawn=worktree --capacity 2" || c.Hostname != "warden" || px.Hostname != "" {
		t.Errorf("controller command %v %v, hostname %q, proxy hostname %q", c.Entrypoint, c.Command, c.Hostname, px.Hostname)
	}
	// No terminal: an unanswered question ends the server (fail closed).
	if c.TTY || c.StdinOpen || strings.Join(c.DependsOn, ",") != "proxy" {
		t.Errorf("controller tty %v stdin %v depends %v", c.TTY, c.StdinOpen, c.DependsOn)
	}
	want := []compose.Bind{
		compose.BindMount("/srv/repo", "/workspace", false),
		compose.BindMount("/srv/share/warden/agents/app", "/home/agent", false),
	}
	if !reflect.DeepEqual(c.Volumes, want) {
		t.Errorf("controller volumes %+v", c.Volumes)
	}
	for _, v := range c.Volumes {
		if strings.Contains(v.Source, "/bin/warden-") {
			t.Error("the warden binary is mounted into the controller")
		}
	}
	if !reflect.DeepEqual(c.Environment, Environment("warden-app-proxy")) || c.Environment["HTTPS_PROXY"] != "http://warden-app-proxy:3128" ||
		c.Environment["https_proxy"] != c.Environment["HTTPS_PROXY"] {
		t.Errorf("controller env %v", c.Environment)
	}
	if c.MemLimit != 1536<<20 || c.PidsLimit != 512 || c.User != "1000:1000" {
		t.Errorf("controller hardening %+v", c.Fields)
	}
	if px.MemLimit != 256<<20 || px.Image != testRuntime || px.Environment["WARDEN_ROLE"] != "proxy" {
		t.Errorf("proxy %+v", px)
	}
}

func TestEnvironmentFixed(t *testing.T) {
	want := map[string]string{
		"HTTPS_PROXY": "http://warden-proxy:3128", "https_proxy": "http://warden-proxy:3128",
		"CLAUDE_CONFIG_DIR": "/home/agent/.claude", "DISABLE_AUTOUPDATER": "1",
		"ENABLE_CLAUDEAI_MCP_SERVERS": "false", "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
		"NODE_USE_ENV_PROXY": "1",
	}
	if !reflect.DeepEqual(Environment("warden-proxy"), want) {
		t.Fatalf("Environment(warden-proxy) = %v", Environment("warden-proxy"))
	}
}

func TestProjectRefuses(t *testing.T) {
	cases := map[string]func(p *Params){
		"relative workspace": func(p *Params) { p.Workspace = "srv/repo" },
		"unclean workspace":  func(p *Params) { p.Workspace = "/srv/repo/../etc" },
		"relative home":      func(p *Params) { p.AgentHome = "agents/controller" },
		"no binary":          func(p *Params) { p.Binary = "" },
		"no name":            func(p *Params) { p.RemoteControlName = "" },
		"flag name":          func(p *Params) { p.RemoteControlName = "--help" },
		"no sessions":        func(p *Params) { p.MaxSessions = 0 },
		"too many sessions":  func(p *Params) { p.MaxSessions = 9 },
		"root":               func(p *Params) { p.UID = 0 },
		"no allowlist":       func(p *Params) { p.Allow = nil },
		"no resources":       func(p *Params) { p.Resources = hardening.Resources{} },
		"unknown MPTCP":      func(p *Params) { p.Host = hardening.Host{} },
	}
	for name, fn := range cases {
		p := testParams()
		fn(&p)
		if _, err := Project(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A tag for the controller image is refused when rendered.
	p := testParams()
	p.Image = "warden-controller:latest"
	f, err := Project(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compose.Render(f, testPolicy); err == nil {
		t.Error("an image tag rendered")
	}
}

// TestProxyIsTheCanarysProxy: ProxyService depends only on its inputs, so
// up's proxy and the canary's differ only in the container name.
func TestProxyServiceDeterministic(t *testing.T) {
	pp := ProxyParams{UID: 1000, GID: 1000, ContainerName: "a", RuntimeImage: testRuntime, Binary: "/srv/b", Allow: []string{"x.example.com"}, Host: hardening.Host{MPTCP: hardening.MPTCPPresent}}
	a, err := ProxyService(pp)
	if err != nil {
		t.Fatal(err)
	}
	pp.ContainerName = "b"
	b, _ := ProxyService(pp)
	b.ContainerName = "a"
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("%+v\n%+v", a, b)
	}
}

// TestGoldenWithPorts: declared ports, forwarded by the proxy and published
// on 127.0.0.1 only. Regenerate with -update, and review the diff.
func TestGoldenWithPorts(t *testing.T) {
	p := testParams()
	p.Ports = []config.Port{{Port: 3000, HostPort: 3000}, {Port: 5173, HostPort: 8080}}
	f, err := Project(p)
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy
	pol.Ports, pol.PortService = p.Ports, "proxy"
	got, err := compose.Render(f, pol)
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "warden-ports.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("generated compose differs from %s (run with -update and review):\n%s", golden, Diff(want, got))
	}
	cmd := strings.Join(f.Services["proxy"].Command, " ")
	if !strings.HasSuffix(cmd, "--forward 3000=warden-app-controller:3000 --forward 5173=warden-app-controller:5173") {
		t.Fatalf("proxy command %q", cmd)
	}
	if len(f.Services["controller"].Ports) != 0 {
		t.Fatal("the controller publishes a port")
	}
	// Rendering against a policy without the ports refuses them.
	if _, err := compose.Render(f, testPolicy); err == nil {
		t.Fatal("published ports accepted without declared ports")
	}
}

// TestAllowAllFlag: egress.allow_all adds --allow-all to the proxy's
// command and changes nothing else; without it the command has none.
func TestAllowAllFlag(t *testing.T) {
	p := testParams()
	plain, err := Project(p)
	if err != nil {
		t.Fatal(err)
	}
	p.AllowAll = true
	open, err := Project(p)
	if err != nil {
		t.Fatal(err)
	}
	pc, oc := plain.Services["proxy"].Command, open.Services["proxy"].Command
	if slices.Contains(pc, "--allow-all") || !slices.Equal(append(slices.Clone(pc), "--allow-all"), oc) {
		t.Fatalf("proxy commands:\n%v\n%v", pc, oc)
	}
	a, _ := compose.Render(plain, testPolicy)
	b, _ := compose.Render(open, testPolicy)
	// JSON adds a comma after "443": that line changes too.
	if d := Diff(a, b); strings.Count(d, "\n+ ") != 2 || strings.Count(d, "\n- ") != 1 || !strings.Contains(d, `+        "--allow-all"`) {
		t.Errorf("diff:\n%s", d)
	}
	for applied, want := range map[string]bool{string(a): false, string(b): true} {
		if got, err := appliedAllowAll(applied); err != nil || got != want {
			t.Errorf("appliedAllowAll: %v %v, want %v", got, err, want)
		}
	}
	if _, err := appliedAllowAll("not json"); err == nil {
		t.Error("appliedAllowAll accepted a broken file")
	}
}

func TestNamesFor(t *testing.T) {
	n := testNames(t, "app")
	want := Names{
		Project: "warden-app", Proxy: "warden-app-proxy", Controller: "warden-app-controller",
		SandboxNet: "warden-app-sandbox", EgressNet: "warden-app-egress",
		LoginProject: "warden-app-login", LoginProxy: "warden-app-login-proxy", Login: "warden-app-login",
		LoginSandboxNet: "warden-app-login-sandbox", LoginEgressNet: "warden-app-login-egress",
	}
	if n != want {
		t.Fatalf("got %+v", n)
	}
	for _, bad := range []string{"", "App", "canary", "app-login", "-app", strings.Repeat("a", 25), "a/b"} {
		if _, err := NamesFor(bad); err == nil {
			t.Errorf("NamesFor(%q): expected an error", bad)
		}
	}
}

// TestInstancesShareNoName: two instances' compose files, up's and the
// sign-in's, share no project, container or network name.
func TestInstancesShareNoName(t *testing.T) {
	names := func(inst string) []string {
		p := testParams()
		p.Names = testNames(t, inst)
		var out []string
		for _, build := range []func(Params) (compose.File, error){Project, LoginProject} {
			f, err := build(p)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, f.Name)
			for _, s := range f.Services {
				out = append(out, s.ContainerName)
			}
			for _, n := range f.Networks {
				out = append(out, n.Name)
			}
		}
		return out
	}
	// "app" and "app-x" are the closest pair the rules allow: one name is a
	// prefix of the other.
	a, b := names("app"), names("app-x")
	for _, n := range a {
		if slices.Contains(b, n) {
			t.Errorf("both instances use %s", n)
		}
	}
	for _, n := range append(a, b...) {
		if strings.HasPrefix(n, "warden-canary") {
			t.Errorf("%s is the canary's", n)
		}
	}
}
