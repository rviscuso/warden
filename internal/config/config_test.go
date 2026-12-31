package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	hex64   = strings.Repeat("0123456789abcdef", 4)
	digest  = "sha256:" + hex64
	validJS = `{
  "version": 1,
  "docker": { "socket": "/var/run/docker.sock" },
  "egress": { "allow": ["api.anthropic.com", "platform.claude.com"] },
  "controller": {
    "image": "` + digest + `",
    "workspace": "/srv/work/repo",
    "remote_control_name": "warden",
    "resources": { "memory_mb": 1536, "cpus": 1.5, "pids": 512 }
  }
}`
)

// mutate decodes the valid config into generic JSON, applies f, and
// re-encodes it, so each test changes exactly one thing.
func mutate(t *testing.T, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(validJS), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sub(m map[string]any, key string) map[string]any { return m[key].(map[string]any) }

func expectError(t *testing.T, data []byte, want string) {
	t.Helper()
	_, err := Parse(data)
	if err == nil {
		t.Fatalf("expected an error containing %q, got none", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err, want)
	}
}

func TestParseValid(t *testing.T) {
	c, err := Parse([]byte(validJS))
	if err != nil {
		t.Fatal(err)
	}
	if c.Docker.Socket != "/var/run/docker.sock" || c.Controller.Resources.CPUs != 1.5 ||
		c.Egress.Allow[1] != "platform.claude.com" || c.Controller.RemoteControlName != "warden" {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(validJS), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("expected a read error, got %v", err)
	}
}

func TestSocketDefaults(t *testing.T) {
	for name, f := range map[string]func(map[string]any){
		"no docker object": func(m map[string]any) { delete(m, "docker") },
		"no socket":        func(m map[string]any) { m["docker"] = map[string]any{} },
		"docker null":      func(m map[string]any) { m["docker"] = nil },
	} {
		c, err := Parse(mutate(t, f))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Docker.Socket != DefaultSocket {
			t.Errorf("%s: socket %q", name, c.Docker.Socket)
		}
	}
}

func TestUnknownFields(t *testing.T) {
	expectError(t, mutate(t, func(m map[string]any) { m["privileged"] = true }), `unknown field "privileged"`)
	expectError(t, mutate(t, func(m map[string]any) { sub(m, "docker")["host"] = "tcp://x" }), `unknown field "host"`)
	expectError(t, mutate(t, func(m map[string]any) { sub(m, "egress")["deny"] = []string{} }), `unknown field "deny"`)
	expectError(t, mutate(t, func(m map[string]any) { sub(m, "controller")["cap_add"] = []string{"ALL"} }), `unknown field "cap_add"`)
	expectError(t, mutate(t, func(m map[string]any) { sub(m, "controller")["uid"] = 0 }), `unknown field "uid"`)
	expectError(t, mutate(t, func(m map[string]any) { sub(sub(m, "controller"), "resources")["swap_mb"] = 1 }), `unknown field "swap_mb"`)
}

func TestMalformed(t *testing.T) {
	expectError(t, []byte(`{`), "config:")
	expectError(t, []byte(`[]`), "config:")
	expectError(t, []byte(validJS+`{}`), "unexpected data after the JSON object")
	expectError(t, []byte(validJS+` x`), "unexpected data after the JSON object")
	expectError(t, mutate(t, func(m map[string]any) { m["version"] = "1" }), "config:")
	expectError(t, mutate(t, func(m map[string]any) { sub(sub(m, "controller"), "resources")["pids"] = 512.5 }), "config:")
}

func TestVersion(t *testing.T) {
	for _, v := range []any{0, 2, -1} {
		expectError(t, mutate(t, func(m map[string]any) { m["version"] = v }), "version: must be 1")
	}
	expectError(t, mutate(t, func(m map[string]any) { delete(m, "version") }), "version: must be 1")
}

func TestSocketMustBeAbsolute(t *testing.T) {
	for _, s := range []string{"docker.sock", "./docker.sock", "unix:///var/run/docker.sock", "tcp://127.0.0.1:2375"} {
		expectError(t, mutate(t, func(m map[string]any) { sub(m, "docker")["socket"] = s }), "docker.socket: must be an absolute path")
	}
}

func TestImages(t *testing.T) {
	good := []string{
		digest,
		"busybox@" + digest,
		"library/busybox@" + digest,
		"docker.io/library/busybox@" + digest,
		"registry.example.com:5000/team/img@" + digest,
		"localhost:5000/a_b/c.d/e-f@" + digest,
	}
	for _, ref := range good {
		if err := ValidateImage(ref); err != nil {
			t.Errorf("%q: %v", ref, err)
		}
	}
	bad := map[string]string{
		"":                             "not pinned",
		"busybox":                      "not pinned",
		"busybox:latest":               "has a tag",
		"busybox:1.36@" + digest:       "has a tag",
		"registry:5000/busybox:1.36":   "has a tag",
		"busybox@sha256:" + hex64[:63]: "not a valid image reference",
		"busybox@sha256:" + strings.ToUpper(hex64): "not a valid image reference",
		"busybox@sha512:" + hex64 + hex64:          "not a valid image reference",
		"BusyBox@" + digest:                        "not a valid image reference",
		"sha256:" + hex64 + "0":                    "not a valid image ID",
		hex64:                                      "not pinned",
		"busybox@" + digest + " ":                  "not a valid image reference",
	}
	for ref, want := range bad {
		err := ValidateImage(ref)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want error containing %q", ref, err, want)
		}
	}
	// The image field is validated.
	expectError(t, mutate(t, func(m map[string]any) { sub(m, "controller")["image"] = "warden-controller" }), "controller.image:")
}

func TestAllowEntries(t *testing.T) {
	good := []string{
		"api.anthropic.com",
		".anthropic.com",
		"a.b",
		"x1.example.org",
		"my-host.example.com",
		"xn--bcher-kva.example",
		"example.xn--p1ai",
		strings.Repeat("a", 63) + ".com",
		strings.Repeat(strings.Repeat("a", 62)+".", 4)[:249] + ".com", // 253 chars
	}
	for _, e := range good {
		if err := ValidateAllowEntry(e); err != nil {
			t.Errorf("%q (%d chars): %v", e, len(e), err)
		}
	}
	bad := map[string]string{
		"":                                     "empty entry",
		"localhost":                            "at least two labels",
		"com":                                  "at least two labels",
		".com":                                 "at least two labels after the dot",
		".":                                    "empty label",
		"..com":                                "empty label",
		"api.anthropic.com.":                   "trailing dot",
		".anthropic.com.":                      "trailing dot",
		"API.anthropic.com":                    "must be lowercase",
		"https://api.anthropic.com":            "invalid character",
		"api.anthropic.com/v1":                 "invalid character",
		"api.anthropic.com:443":                "invalid character",
		"*.anthropic.com":                      "invalid character",
		"api_x.anthropic.com":                  "invalid character",
		"api anthropic.com":                    "invalid character",
		"bücher.example":                       "invalid character",
		"-api.anthropic.com":                   "starts or ends with a hyphen",
		"api-.anthropic.com":                   "starts or ends with a hyphen",
		"a..b":                                 "empty label",
		"1.2.3.4":                              "IP addresses are not allowed",
		"::1":                                  "IP addresses are not allowed",
		"[::1]":                                "invalid character",
		"127.1":                                "last label is numeric",
		"10.0.0.1.2":                           "last label is numeric",
		strings.Repeat("a", 64) + ".com":       "longer than 63",
		strings.Repeat("a.", 127) + "com":      "longer than 253", // 257 chars
		"." + strings.Repeat("a.", 127) + "co": "longer than 253",
	}
	for e, want := range bad {
		err := ValidateAllowEntry(e)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want error containing %q", e, err, want)
		}
	}
}

func TestAllowList(t *testing.T) {
	expectError(t, mutate(t, func(m map[string]any) { sub(m, "egress")["allow"] = []string{} }), "egress.allow: must not be empty")
	expectError(t, mutate(t, func(m map[string]any) { delete(m, "egress") }), "egress.allow: must not be empty")
	expectError(t, mutate(t, func(m map[string]any) {
		sub(m, "egress")["allow"] = []string{"a.example.com", "b.example.com", "a.example.com"}
	}), `egress.allow[2]: duplicate entry "a.example.com"`)
	expectError(t, mutate(t, func(m map[string]any) {
		sub(m, "egress")["allow"] = []string{"ok.example.com", "localhost"}
	}), "egress.allow[1]:")
	// A domain and its leading-dot form are different entries, not duplicates.
	if _, err := Parse(mutate(t, func(m map[string]any) {
		sub(m, "egress")["allow"] = []string{"example.com", ".example.com"}
	})); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceMustBeAbsolute(t *testing.T) {
	for _, w := range []string{"", "repo", "./repo", "~/repo"} {
		expectError(t, mutate(t, func(m map[string]any) { sub(m, "controller")["workspace"] = w }), "controller.workspace: must be an absolute path")
	}
}

func TestRemoteControlName(t *testing.T) {
	for _, n := range []string{"a", "7", "w-discogs-chat", "warden-1-x", "a1", strings.Repeat("z", 63)} {
		if _, err := Parse(mutate(t, func(m map[string]any) { sub(m, "controller")["remote_control_name"] = n })); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", "a b", "a/b", "x;y", "$(id)", strings.Repeat("z", 64), "é",
		// It is the controller's hostname: one lowercase RFC 1123 label.
		"Warden", "w.discogs", "w_x", "a-", "-a",
		// It follows "claude remote-control --remote-control-session-name-prefix": never a flag.
		"-", "-h", "--help", "--dangerously-skip-permissions", ".hidden", "_x"} {
		expectError(t, mutate(t, func(m map[string]any) { sub(m, "controller")["remote_control_name"] = n }), "controller.remote_control_name: must match")
	}
}

func TestMaxSessions(t *testing.T) {
	c, err := Parse(mutate(t, func(m map[string]any) { delete(sub(m, "controller"), "max_sessions") }))
	if err != nil || c.Controller.MaxSessions != nil || c.Controller.Sessions() != DefaultSessions {
		t.Fatalf("absent: %v %v", c, err)
	}
	for _, n := range []int{1, 2, 8} {
		c, err := Parse(mutate(t, func(m map[string]any) { sub(m, "controller")["max_sessions"] = n }))
		if err != nil || c.Controller.Sessions() != n {
			t.Errorf("%d: %v %v", n, c, err)
		}
	}
	for _, n := range []any{0, -1, 9, 100} {
		expectError(t, mutate(t, func(m map[string]any) { sub(m, "controller")["max_sessions"] = n }), "controller.max_sessions: must be between 1 and 8")
	}
	for _, v := range []any{"2", 2.5, true} {
		if _, err := Parse(mutate(t, func(m map[string]any) { sub(m, "controller")["max_sessions"] = v })); err == nil {
			t.Errorf("%v: accepted", v)
		}
	}
}

func TestResources(t *testing.T) {
	set := func(k string, v any) []byte {
		return mutate(t, func(m map[string]any) { sub(sub(m, "controller"), "resources")[k] = v })
	}
	for k, vals := range map[string][]any{
		"memory_mb": {256, 65536},
		"cpus":      {0.25, 0.5, 64, 3.75},
		"pids":      {64, 32768},
	} {
		for _, v := range vals {
			if _, err := Parse(set(k, v)); err != nil {
				t.Errorf("%s=%v: %v", k, v, err)
			}
		}
	}
	for k, vals := range map[string][]any{
		"memory_mb": {0, -1, 255, 65537},
		"cpus":      {0, -1, 0.24, 64.01},
		"pids":      {0, -1, 63, 32769},
	} {
		for _, v := range vals {
			expectError(t, set(k, v), "controller.resources."+k+": must be between")
		}
	}
	expectError(t, mutate(t, func(m map[string]any) { delete(sub(m, "controller"), "resources") }), "controller.resources.memory_mb")
}

func TestReportsAllErrors(t *testing.T) {
	_, err := Parse(mutate(t, func(m map[string]any) {
		m["version"] = 2
		sub(m, "controller")["remote_control_name"] = ""
	}))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"version:", "remote_control_name:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
}

// runtime_image was removed in M7: Warden pins the image in code. An old
// config gets the fix, not a generic unknown-field error.
func TestRuntimeImageRemoved(t *testing.T) {
	data := mutate(t, func(m map[string]any) { m["runtime_image"] = "busybox@" + digest })
	expectError(t, data, "runtime_image was removed: Warden pins it; delete the line")
	// A case variant is still refused, by the strict decoder.
	expectError(t, mutate(t, func(m map[string]any) { m["Runtime_image"] = "x" }), "Runtime_image")
}

func withPorts(t *testing.T, ports ...map[string]any) []byte {
	t.Helper()
	return mutate(t, func(m map[string]any) {
		list := []any{}
		for _, p := range ports {
			list = append(list, p)
		}
		sub(m, "controller")["ports"] = list
	})
}

func TestPortsValid(t *testing.T) {
	c, err := Parse(withPorts(t, map[string]any{"port": 3000}, map[string]any{"port": 5173, "host_port": 8080}, map[string]any{"port": 80, "host_port": 8081}))
	if err != nil {
		t.Fatal(err)
	}
	want := []Port{{3000, 3000}, {5173, 8080}, {80, 8081}}
	if len(c.Controller.Ports) != len(want) {
		t.Fatalf("ports %+v", c.Controller.Ports)
	}
	for i := range want {
		if c.Controller.Ports[i] != want[i] {
			t.Fatalf("ports %+v, want %+v", c.Controller.Ports, want)
		}
	}
	// None declared: none, and none written back.
	c, err = Parse([]byte(validJS))
	if err != nil || len(c.Controller.Ports) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	if b, _ := json.Marshal(c); strings.Contains(string(b), "ports") {
		t.Fatalf("ports written: %s", b)
	}
}

// Each ports rule has a failing case.
func TestPortsRefused(t *testing.T) {
	p := func(port, host int) map[string]any {
		m := map[string]any{"port": port}
		if host != 0 {
			m["host_port"] = host
		}
		return m
	}
	nine := make([]map[string]any, 9)
	for i := range nine {
		nine[i] = p(3000+i, 0)
	}
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"too many":           {withPorts(t, nine...), "at most 8 ports, got 9"},
		"port 0":             {withPorts(t, p(0, 3000)), "controller.ports[0].port: must be between 1 and 65535, got 0"},
		"port too high":      {withPorts(t, p(65536, 3000)), "must be between 1 and 65535, got 65536"},
		"the proxy's port":   {withPorts(t, p(3128, 4000)), "3128 is the egress proxy's port"},
		"port twice":         {withPorts(t, p(3000, 4000), p(3000, 4001)), "controller.ports[1].port: 3000 is declared twice"},
		"privileged host":    {withPorts(t, p(3000, 80)), "controller.ports[0].host_port: must be between 1024 and 65535"},
		"privileged default": {withPorts(t, p(80, 0)), "host_port: must be between 1024 and 65535 (it defaults to port), got 80"},
		"host port too high": {withPorts(t, p(3000, 70000)), "got 70000"},
		"host port twice":    {withPorts(t, p(3000, 0), p(3001, 3000)), "controller.ports[1].host_port: 3000 is declared twice"},
		"an address":         {withPorts(t, map[string]any{"port": 3000, "host_ip": "0.0.0.0"}), "unknown field"},
		"a port as a string": {withPorts(t, map[string]any{"port": "3000"}), "cannot unmarshal"},
		"a key's other case": {withPorts(t, map[string]any{"Port": 3000}), "Port"},
	} {
		t.Run(name, func(t *testing.T) { expectError(t, c.data, c.want) })
	}
}

// egress.allow_all: off by default, parsed when set, written only when on,
// and a boolean only.
func TestAllowAll(t *testing.T) {
	c, err := Parse([]byte(validJS))
	if err != nil || c.Egress.AllowAll {
		t.Fatalf("default: %+v %v", c, err)
	}
	if b, _ := json.Marshal(c.Egress); strings.Contains(string(b), "allow_all") {
		t.Errorf("written while off: %s", b)
	}
	c, err = Parse(mutate(t, func(m map[string]any) { sub(m, "egress")["allow_all"] = true }))
	if err != nil || !c.Egress.AllowAll {
		t.Fatalf("set: %+v %v", c, err)
	}
	if b, _ := json.Marshal(c.Egress); !strings.Contains(string(b), `"allow_all":true`) {
		t.Errorf("not written while on: %s", b)
	}
	if _, err := Parse(mutate(t, func(m map[string]any) { sub(m, "egress")["allow_all"] = "yes" })); err == nil {
		t.Error(`"yes" accepted`)
	}
}

func TestClaudeChannel(t *testing.T) {
	c, err := Parse(mutate(t, func(m map[string]any) { delete(sub(m, "controller"), "claude_channel") }))
	if err != nil || c.Controller.ClaudeChannel != nil || c.Controller.Channel() != "stable" {
		t.Fatalf("absent: %v %v", c, err)
	}
	for _, ch := range []string{"stable", "latest"} {
		c, err := Parse(mutate(t, func(m map[string]any) { sub(m, "controller")["claude_channel"] = ch }))
		if err != nil || c.Controller.Channel() != ch {
			t.Errorf("%s: %v %v", ch, c, err)
		}
	}
	for _, ch := range []string{"", "Stable", "beta", "2.1.352", " stable", "latest\n", "../latest"} {
		expectError(t, mutate(t, func(m map[string]any) { sub(m, "controller")["claude_channel"] = ch }), "controller.claude_channel: must be")
	}
	for _, v := range []any{1, true, []any{"stable"}} {
		if _, err := Parse(mutate(t, func(m map[string]any) { sub(m, "controller")["claude_channel"] = v })); err == nil {
			t.Errorf("%v: accepted", v)
		}
	}
}
