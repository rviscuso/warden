package instance

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rviscuso/warden/internal/paths"
)

func TestValidateName(t *testing.T) {
	for _, n := range []string{"a", "app", "discogs-chat", "0", "9lives", strings.Repeat("a", 24), "login", "canary2", "my-canary", "a-logins"} {
		if err := ValidateName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", "-a", "App", "a_b", "a.b", "a b", strings.Repeat("a", 25), "café", "../x"} {
		if err := ValidateName(n); err == nil || !strings.Contains(err.Error(), "use 1 to 24") {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"canary", "app-login", "a-login"} {
		if err := ValidateName(n); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%q: %v", n, err)
		}
	}
}

func TestDefaultName(t *testing.T) {
	for ws, want := range map[string]string{
		"/home/u/code/app":                     "app",
		"/home/u/code/Discogs Chat":            "discogs-chat",
		"/x/my_repo.v2":                        "my-repo-v2",
		"/x/" + strings.Repeat("a", 30):        strings.Repeat("a", 24),
		"/x/" + strings.Repeat("a", 23) + "-b": strings.Repeat("a", 23),
		"/x/_private":                          "private",
		"/x/canary":                            "",
		"/x/app-login":                         "",
		"/x/___":                               "",
		"/x/Ünïcode":                           "n-code",
	} {
		if got := DefaultName(ws); got != want {
			t.Errorf("DefaultName(%q) = %q, want %q", ws, got, want)
		}
	}
}

func TestWithinAndOverlap(t *testing.T) {
	for _, c := range []struct {
		p, dir string
		want   bool
	}{
		{"/a/b", "/a/b", true}, {"/a/b/c", "/a/b", true}, {"/a/bc", "/a/b", false}, {"/a", "/a/b", false},
		{"/a/..b", "/a", true}, {"/x", "/a", false},
	} {
		if got := Within(c.p, c.dir); got != c.want {
			t.Errorf("Within(%s, %s) = %v", c.p, c.dir, got)
		}
	}
	if !Overlap("/a", "/a/b") || !Overlap("/a/b", "/a") || !Overlap("/a", "/a") || Overlap("/a/b", "/a/c") {
		t.Fatal("Overlap")
	}
}

type fixture struct {
	t    *testing.T
	root string
	d    paths.Dirs
}

func newFixture(t *testing.T) *fixture {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, root: root, d: paths.Dirs{Config: filepath.Join(root, "config"), State: filepath.Join(root, "state"), Share: filepath.Join(root, "share")}}
}

func (f *fixture) add(name, ws string) {
	f.t.Helper()
	os.MkdirAll(f.d.InstancesConfigDir(), 0o700)
	cfg := `{"version": 1, "egress": {"allow": ["api.anthropic.com"]}, "controller": {"image": "sha256:` + strings.Repeat("0", 64) +
		`", "workspace": "` + ws + `", "remote_control_name": "w-` + name + `", "resources": {"memory_mb": 1536, "cpus": 1.5, "pids": 512}}}`
	if err := os.WriteFile(filepath.Join(f.d.InstancesConfigDir(), name+".json"), []byte(cfg), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) list() []Instance {
	f.t.Helper()
	l, err := List(f.d, os.Getuid())
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

func TestListAndFind(t *testing.T) {
	f := newFixture(t)
	if l, err := List(f.d, os.Getuid()); l != nil || err != nil {
		t.Fatalf("no directory: %v %v", l, err)
	}
	app, site := filepath.Join(f.root, "code", "app"), filepath.Join(f.root, "code", "site")
	os.MkdirAll(filepath.Join(app, "sub", "deep"), 0o700)
	os.MkdirAll(site, 0o700)
	os.Symlink(app, filepath.Join(f.root, "link"))
	f.add("site", site)
	f.add("app", filepath.Join(f.root, "link")) // configured through a symlink
	os.WriteFile(filepath.Join(f.d.InstancesConfigDir(), ".app.json.123"), []byte("partial"), 0o600)
	l := f.list()
	if len(l) != 2 || l[0].Name != "app" || l[1].Name != "site" || l[0].Workspace != app {
		t.Fatalf("list %+v", l)
	}
	for cwd, want := range map[string]string{
		app: "app", filepath.Join(app, "sub", "deep"): "app", filepath.Join(f.root, "link", "sub"): "app", site: "site",
	} {
		in, err := Find(l, "", cwd)
		if err != nil || in.Name != want {
			t.Errorf("Find from %s: %q %v", cwd, in.Name, err)
		}
	}
	if _, err := Find(l, "", f.root); !errors.Is(err, ErrNotFound) {
		t.Errorf("outside: %v", err)
	}
	if in, err := Find(l, "site", app); err != nil || in.Name != "site" {
		t.Errorf("-i site: %v %v", in.Name, err)
	}
	if _, err := Find(l, "nope", app); !errors.Is(err, ErrNotFound) {
		t.Errorf("-i nope: %v", err)
	}
	if _, err := Find(l, "Bad Name", app); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("-i bad: %v", err)
	}

	// Overlap: a workspace inside another's, and the same one.
	inner := filepath.Join(app, "sub")
	if c := Conflicts(l, "new", inner); len(c) != 1 || c[0].Name != "app" {
		t.Errorf("inner: %+v", c)
	}
	if c := Conflicts(l, "new", f.root); len(c) != 2 {
		t.Errorf("outer: %+v", c)
	}
	if c := Conflicts(l, "app", app); len(c) != 0 {
		t.Errorf("itself: %+v", c)
	}
	if c := Conflicts(l, "new", filepath.Join(f.root, "code", "other")); len(c) != 0 {
		t.Errorf("apart: %+v", c)
	}

	// Two configs claiming one workspace (edited by hand): refused.
	f.add("twin", site)
	if _, err := Find(f.list(), "", site); err == nil || !strings.Contains(err.Error(), "both have this directory") {
		t.Errorf("twins: %v", err)
	}
	os.Remove(filepath.Join(f.d.InstancesConfigDir(), "twin.json"))

	// A config that doesn't load: listed with its error; finding by the
	// current directory fails closed, -i still works for the others.
	os.WriteFile(filepath.Join(f.d.InstancesConfigDir(), "broken.json"), []byte("{"), 0o600)
	l = f.list()
	if len(l) != 3 || l[0].Name != "app" || l[1].Name != "broken" || l[1].Err == nil {
		t.Fatalf("list %+v", l)
	}
	if _, err := Find(l, "", site); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Errorf("broken: %v", err)
	}
	if in, err := Find(l, "site", f.root); err != nil || in.Name != "site" {
		t.Errorf("-i with a broken other: %v", err)
	}
	if c := Conflicts(l, "new", filepath.Join(f.root, "elsewhere")); len(c) != 1 || c[0].Name != "broken" {
		t.Errorf("a broken config conflicts: %+v", c)
	}
	os.Remove(filepath.Join(f.d.InstancesConfigDir(), "broken.json"))

	// Anything else in the directory: refused.
	for _, name := range []string{"notes.txt", "App.json", "canary.json"} {
		p := filepath.Join(f.d.InstancesConfigDir(), name)
		os.WriteFile(p, nil, 0o600)
		if _, err := List(f.d, os.Getuid()); err == nil || !strings.Contains(err.Error(), "not an instance config") {
			t.Errorf("%s: %v", name, err)
		}
		os.Remove(p)
	}
	os.Mkdir(filepath.Join(f.d.InstancesConfigDir(), "dir.json"), 0o700)
	if _, err := List(f.d, os.Getuid()); err == nil {
		t.Error("a directory accepted")
	}
	os.Remove(filepath.Join(f.d.InstancesConfigDir(), "dir.json"))
	os.Chmod(f.d.InstancesConfigDir(), 0o755)
	if _, err := List(f.d, os.Getuid()); err == nil {
		t.Error("a 0755 instances directory accepted")
	}
}

func TestLegacy(t *testing.T) {
	f := newFixture(t)
	os.MkdirAll(f.d.Config, 0o700)
	if old, err := Legacy(f.d); old || err != nil {
		t.Fatalf("nothing: %v %v", old, err)
	}
	os.WriteFile(f.d.LegacyConfigFile(), []byte("{}"), 0o600)
	if old, err := Legacy(f.d); !old || err != nil {
		t.Fatalf("old config: %v %v", old, err)
	}
	os.Mkdir(f.d.InstancesConfigDir(), 0o700)
	if old, err := Legacy(f.d); old || err != nil {
		t.Fatalf("with instances: %v %v", old, err)
	}
}
