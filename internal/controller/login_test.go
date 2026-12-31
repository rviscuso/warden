package controller

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rviscuso/warden/internal/compose"
	"github.com/rviscuso/warden/internal/config"
)

func loginPolicy() compose.Policy {
	p := testPolicy
	p.TerminalService = LoginService
	return p
}

// TestLoginGolden: warden login's compose file, byte for byte. Regenerate
// with go test ./internal/controller -update, and review the diff.
func TestLoginGolden(t *testing.T) {
	f, err := LoginProject(testParams())
	if err != nil {
		t.Fatal(err)
	}
	got, err := compose.Render(f, loginPolicy())
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "warden-login.golden.json")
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

func TestLoginProject(t *testing.T) {
	f, err := LoginProject(testParams())
	if err != nil {
		t.Fatal(err)
	}
	w, err := Project(testParams())
	if err != nil {
		t.Fatal(err)
	}
	l, c := f.Services[LoginService], w.Services["controller"]
	// Its own names: nothing collides with up's project.
	if f.Name != "warden-app-login" || l.ContainerName != "warden-app-login" || f.Services["proxy"].ContainerName != "warden-app-login-proxy" ||
		f.Networks["sandbox"].Name != "warden-app-login-sandbox" || !f.Networks["sandbox"].Internal || f.Networks["egress"].Name != "warden-app-login-egress" {
		t.Errorf("names: %+v", f)
	}
	// The controller's image, mounts and hardening; the environment points at
	// this project's proxy.
	if l.Image != c.Image || !reflect.DeepEqual(l.Volumes, c.Volumes) || !reflect.DeepEqual(l.Fields, c.Fields) ||
		!reflect.DeepEqual(l.Networks, []string{"sandbox"}) || !reflect.DeepEqual(l.Entrypoint, []string{"claude"}) {
		t.Errorf("login service differs from the controller:\n%+v\n%+v", l, c)
	}
	for k, v := range l.Environment {
		if want := strings.ReplaceAll(c.Environment[k], "warden-app-proxy", "warden-app-login-proxy"); v != want {
			t.Errorf("env %s=%q, want %q", k, v, want)
		}
	}
	if len(l.Environment) != len(c.Environment) || !strings.Contains(l.Environment["HTTPS_PROXY"], "warden-app-login-proxy") {
		t.Errorf("env %v", l.Environment)
	}
	// The default command only checks; the terminal is on the login service
	// alone.
	if !reflect.DeepEqual(l.Command, []string{"auth", "status"}) || !l.TTY || !l.StdinOpen {
		t.Errorf("command %v, tty %v, stdin_open %v", l.Command, l.TTY, l.StdinOpen)
	}
	if p := f.Services["proxy"]; p.TTY || p.StdinOpen || len(p.Ports) != 0 {
		t.Errorf("proxy: %+v", p)
	}
	// Without TerminalService the policy refuses the file.
	if _, err := compose.Render(f, testPolicy); err == nil || !strings.Contains(err.Error(), "only the sign-in service may have a terminal") {
		t.Errorf("rendered without TerminalService: %v", err)
	}
	// Ports declared for up are neither forwarded nor published here.
	p := testParams()
	p.Ports = []config.Port{{Port: 3000, HostPort: 3000}}
	if f, err := LoginProject(p); err != nil || len(f.Services["proxy"].Ports) != 0 || !reflect.DeepEqual(f.Services["proxy"].Command, w.Services["proxy"].Command) {
		t.Errorf("with ports: %v %+v", err, f.Services["proxy"])
	}
	bad := testParams()
	bad.AgentHome = "relative"
	if _, err := LoginProject(bad); err == nil {
		t.Error("a relative agent home was accepted")
	}
}

func TestParseAuthStatus(t *testing.T) {
	for _, c := range []struct {
		name string
		code int
		out  string
		ok   bool
		err  string
	}{
		{"signed in", 0, `{"loggedIn": true, "authMethod": "claude.ai", "apiProvider": "firstParty"}`, true, ""},
		{"signed out", 1, `{"loggedIn": false, "authMethod": "none"}`, false, ""},
		{"API key", 0, `{"loggedIn": true, "authMethod": "api_key"}`, false, `signed in with "api_key"`},
		{"exit 0, signed out", 0, `{"loggedIn": false}`, false, "exited 0 with loggedIn false"},
		{"exit 1, signed in", 1, `{"loggedIn": true, "authMethod": "claude.ai"}`, false, "exited 1 with loggedIn true"},
		{"exit 2", 2, `{"loggedIn": false}`, false, "exited 2"},
		{"no loggedIn", 0, `{"authMethod": "claude.ai"}`, false, "without the expected JSON"},
		{"loggedIn a string", 0, `{"loggedIn": "true", "authMethod": "claude.ai"}`, false, "without the expected JSON"},
		{"not JSON", 0, "Logged in", false, "without the expected JSON"},
		{"empty", 1, "", false, "without the expected JSON"},
	} {
		ok, err := ParseAuthStatus(c.code, []byte(c.out))
		if ok != c.ok || (c.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: got %v, %v", c.name, ok, err)
		}
	}
}
