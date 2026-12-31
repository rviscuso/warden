package checks

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/checks/checkstest"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/docker/dockertest"
	"github.com/rviscuso/warden/internal/paths"
	"github.com/rviscuso/warden/internal/refimage"
	"github.com/rviscuso/warden/internal/state"
)

var (
	argsCompose   = []string{"compose", "version", "--format", "json"}
	argsInfo      = []string{"info", "--format", "{{json .}}"}
	argsVersion   = []string{"version", "--format", "{{json .}}"}
	argsPS        = []string{"ps", "-aq", "--no-trunc"}
	argsCtrlImage = []string{"image", "inspect", "--format", "{{json .}}", "sha256:" + strings.Repeat("0", 64)}
)

const zeroID = "00000000-0000-0000-0000-000000000000"

// harness is a fake host: siblings root/home, root/ws, root/config,
// root/state, root/share, root/hostfs (filesystem root for host files),
// a real unix socket and a fake docker binary.
type harness struct {
	t          *testing.T
	root       string
	ws         string
	sock       string
	fake       *dockertest.Fake
	env        Env
	runnerOpts []docker.Options
	cn         *checkstest.Canary
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, root: root, ws: filepath.Join(root, "ws"), fake: dockertest.New(t)}
	dirs := paths.Dirs{
		Config: filepath.Join(root, "config", "warden"),
		State:  filepath.Join(root, "state", "warden"),
		Share:  filepath.Join(root, "share", "warden"),
	}.WithInstance("app")
	for _, d := range []string{filepath.Join(root, "home"), h.ws, filepath.Join(h.ws, ".git"), dirs.Config, dirs.InstancesConfigDir(), dirs.State, dirs.InstanceStateDir(), dirs.Share, dirs.DockerConfigDir(), filepath.Join(root, "hostfs/sys/fs/cgroup"), filepath.Join(root, "bin")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.write("hostfs/sys/fs/cgroup/cgroup.controllers", "cpu memory pids\n", 0o644)
	os.MkdirAll(filepath.Join(root, "hostfs/proc/sys/net/mptcp"), 0o755) // a kernel with MPTCP
	h.write("bin/docker", "", 0o755)

	h.sock = filepath.Join(root, "d.sock")
	l, err := net.Listen("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })

	h.writeConfig(h.ws, h.sock)
	h.env = Env{
		Mode:        ModeInit,
		EUID:        os.Geteuid(),
		UID:         os.Getuid(),
		Home:        filepath.Join(root, "home"),
		Dirs:        dirs,
		Root:        filepath.Join(root, "hostfs"),
		GOOS:        "linux",
		GOARCH:      "amd64",
		DockerPaths: []string{filepath.Join(root, "bin/docker")},
		// Fixture system dirs: the temp dir may itself be under /tmp, a
		// real system directory (it is in a stock golang container).
		SystemDirs: []string{filepath.Join(root, "hostfs/etc"), filepath.Join(root, "hostfs/usr")},
		NewRunner: func(o docker.Options) (docker.Runner, error) {
			h.runnerOpts = append(h.runnerOpts, o)
			return h.fake, nil
		},
		Ctx: context.Background(),
	}
	h.fake.OnFile(argsCompose, "testdata/compose-version.json")
	h.fake.OnFile(argsInfo, "testdata/docker-info-rootful.json")
	h.fake.OnFile(argsVersion, "testdata/docker-version.json")
	h.fake.On(argsPS, dockertest.Response{})
	h.fake.OnFile(argsCtrlImage, "testdata/image-inspect-good.json")
	h.setupCanary()
	return h
}

func (h *harness) write(rel, content string, mode os.FileMode) {
	h.t.Helper()
	p := filepath.Join(h.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) writeConfig(workspace, socket string) {
	h.t.Helper()
	digest := "sha256:" + strings.Repeat("0", 64)
	cfg := `{
  "version": 1,
  "docker": {"socket": "` + socket + `"},
  "egress": {"allow": ["api.anthropic.com"]},
  "controller": {"image": "` + digest + `", "workspace": "` + workspace + `",
    "remote_control_name": "warden", "resources": {"memory_mb": 1536, "cpus": 1.5, "pids": 512}}
}`
	if err := os.WriteFile(filepath.Join(h.root, "config/warden/instances/app.json"), []byte(cfg), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// fixture reads testdata/name with @ROOT@ replaced by the harness root.
func (h *harness) fixture(name string) string {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "@ROOT@", h.root)
}

func (h *harness) run() *Report {
	h.t.Helper()
	return Run(h.env)
}

func result(t *testing.T, rep *Report, id string) Result {
	t.Helper()
	for _, r := range rep.Results {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no result for %s in %v", id, ids(rep))
	return Result{}
}

func ids(rep *Report) []string {
	var out []string
	for _, r := range rep.Results {
		out = append(out, r.ID)
	}
	return out
}

func expect(t *testing.T, rep *Report, id string, st Status, detail string) Result {
	t.Helper()
	r := result(t, rep, id)
	if r.Status != st || !strings.Contains(r.Detail, detail) {
		t.Fatalf("%s: got %s %q, want %s containing %q", id, r.Status, r.Detail, st, detail)
	}
	return r
}

func TestAllPassInit(t *testing.T) {
	h := newHarness(t)
	rep := h.run()
	for _, r := range rep.Results {
		if r.Status != Pass {
			t.Errorf("%s: %s %q", r.ID, r.Status, r.Detail)
		}
	}
	if !rep.OK() {
		t.Fatal("report not OK")
	}
	want := []string{"config.valid", "workspace.valid", "workspace.git", "workspace.unique", "host.not-root", "host.os", "host.cgroup2",
		"host.docker-cli", "host.docker-access", "host.compose", "daemon.reachable", "daemon.mode",
		"daemon.cgroup", "daemon.seccomp", "daemon.apparmor", "daemon.version", "host.shared-mounts"}
	for _, c := range canaryIDs() {
		want = append(want, c.ID)
	}
	if !slices.Equal(ids(rep), want) {
		t.Fatalf("checks %v\nwant %v", ids(rep), want)
	}
	wantDaemon := state.Daemon{ID: zeroID, Socket: h.sock, ServerVersion: "29.1.3", Runc: "1.4.0-0ubuntu1", Containerd: "2.2.2", Compose: "2.40.3+ds1-0ubuntu1"}
	if rep.Daemon != wantDaemon {
		t.Fatalf("daemon %+v", rep.Daemon)
	}
	if rep.Workspace != h.ws {
		t.Fatalf("workspace %q", rep.Workspace)
	}
	expect(t, rep, "host.docker-access", Pass, RootEquivalent)
	expect(t, rep, "daemon.version", Pass, "29.1.3, on the tested list; runc 1.4.0-0ubuntu1, containerd 2.2.2")
	expect(t, rep, "host.shared-mounts", Pass, "no containers")
	o := h.runnerOpts[0]
	if len(h.runnerOpts) != 1 || o.Socket != h.sock || o.StateDir != h.env.Dirs.State || o.Binary != h.env.DockerPaths[0] {
		t.Fatalf("runner options %+v", h.runnerOpts)
	}
}

func pin(t *testing.T, h *harness, id, sock string) {
	t.Helper()
	err := state.Save(h.env.Dirs.StateFile(), &state.State{
		Version: 1, WardenVersion: "test",
		Daemon:        state.Daemon{ID: id, Socket: sock},
		InitializedAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCheckModePin(t *testing.T) {
	h := newHarness(t)
	h.run() // init first: check needs the canary state it creates
	h.env.Mode = ModeCheck

	rep := h.run()
	expect(t, rep, "daemon.pin", Fail, "no pinned daemon")
	if result(t, rep, "daemon.pin").Fix != "run warden init" {
		t.Fatal("fix")
	}

	pin(t, h, zeroID, h.sock)
	rep = h.run()
	expect(t, rep, "daemon.pin", Pass, "pinned "+zeroID)
	if !rep.OK() {
		t.Fatal("not OK")
	}

	pin(t, h, "11111111-1111-1111-1111-111111111111", h.sock)
	r := expect(t, h.run(), "daemon.pin", Fail, "daemon changed")
	if r.Fix != "daemon changed; re-run init" {
		t.Fatalf("fix %q", r.Fix)
	}

	pin(t, h, zeroID, "/other/docker.sock")
	expect(t, h.run(), "daemon.pin", Fail, "pinned "+zeroID+" at /other/docker.sock")

	os.WriteFile(h.env.Dirs.StateFile(), []byte("{"), 0o600)
	expect(t, h.run(), "daemon.pin", Fail, "state")
}

func TestInitModeHasNoPinCheck(t *testing.T) {
	h := newHarness(t)
	pin(t, h, "11111111-1111-1111-1111-111111111111", h.sock)
	rep := h.run()
	if slices.Contains(ids(rep), "daemon.pin") {
		t.Fatal("init ran daemon.pin")
	}
}

func TestCheckModeCreatesNothing(t *testing.T) {
	h := newHarness(t)
	h.env.Mode = ModeCheck
	os.Remove(h.env.Dirs.DockerConfigDir())
	rep := h.run()
	r := expect(t, rep, "host.compose", Fail, "does not exist")
	if r.Fix != "run warden init" {
		t.Fatalf("fix %q", r.Fix)
	}
	if strings.Contains(r.Detail, "fix:") {
		t.Fatalf("the fix is repeated in the detail: %q", r.Detail)
	}
	if len(h.runnerOpts) != 0 {
		t.Fatal("check created a runner (which would create docker-config)")
	}
	if _, err := os.Stat(h.env.Dirs.DockerConfigDir()); err == nil {
		t.Fatal("docker-config was created")
	}
}

// A non-empty docker-config fails each docker check once, with its fix shown
// once: on the fix line, not again in the detail. The fix ends with init,
// the only command that recreates the directory.
func TestDockerConfigNotEmptyFixShownOnce(t *testing.T) {
	h := newHarness(t)
	dc := h.env.Dirs.DockerConfigDir()
	if err := os.WriteFile(filepath.Join(dc, ".token_seed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env.NewRunner = func(o docker.Options) (docker.Runner, error) { return docker.New(o) }
	rep := h.run()
	for _, id := range []string{"host.compose", "daemon.reachable"} {
		r := expect(t, rep, id, Fail, "cannot run docker: docker: "+dc+": must be empty but contains .token_seed")
		if strings.Contains(r.Detail, "fix:") {
			t.Errorf("%s: the fix is repeated in the detail: %q", id, r.Detail)
		}
		if r.Fix != "rm -r "+paths.ShellQuote(dc)+" && warden init" {
			t.Errorf("%s: fix %q", id, r.Fix)
		}
	}
}

func TestDaemonFixtures(t *testing.T) {
	cases := []struct {
		fixture string
		id      string
		st      Status
		detail  string
	}{
		{"docker-info-rootless.json", "daemon.mode", Fail, "name=rootless: not supported in v1"},
		{"docker-info-userns.json", "daemon.mode", Fail, "name=userns: not supported in v1"},
		{"docker-info-cgroupv1.json", "daemon.cgroup", Fail, `CgroupVersion is "1"`},
		{"docker-info-no-apparmor.json", "daemon.apparmor", Warn, "weaker isolation"},
		{"docker-info-rootful.json", "daemon.seccomp", Pass, "seccomp"},
	}
	for _, c := range cases {
		h := newHarness(t)
		h.fake.OnFile(argsInfo, "testdata/"+c.fixture)
		rep := h.run()
		expect(t, rep, c.id, c.st, c.detail)
		if c.st == Warn && !rep.OK() {
			t.Errorf("%s: a warning must not fail the run", c.fixture)
		}
	}
}

func TestNoSeccomp(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsInfo, dockertest.Response{Stdout: `{"ID":"x","CgroupVersion":"2","SecurityOptions":["name=seccompx","name=apparmor"]}`})
	expect(t, h.run(), "daemon.seccomp", Fail, "no name=seccomp")
}

func TestCgroupVersionMustBeAString(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsInfo, dockertest.Response{Stdout: `{"ID":"x","CgroupVersion":2,"SecurityOptions":["name=seccomp"]}`})
	expect(t, h.run(), "daemon.reachable", Fail, "unexpected docker info output")
}

func TestUnreachable(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsInfo, dockertest.Response{Stdout: h.fixture("docker-info-unreachable.json"), ExitCode: 1})
	rep := h.run()
	expect(t, rep, "daemon.reachable", Fail, "Cannot connect to the Docker daemon")
	for _, id := range []string{"daemon.mode", "daemon.cgroup", "daemon.seccomp", "daemon.apparmor", "daemon.version", "host.shared-mounts"} {
		expect(t, rep, id, Fail, "not run: depends on daemon.reachable")
	}
	if rep.OK() {
		t.Fatal("unreachable daemon reported OK")
	}

	h = newHarness(t)
	h.fake.On(argsInfo, dockertest.Response{Stderr: "permission denied while trying to connect", ExitCode: 1})
	expect(t, h.run(), "daemon.reachable", Fail, "permission denied")

	h = newHarness(t)
	h.fake.On(argsInfo, dockertest.Response{Stdout: `{"ID":""}`})
	expect(t, h.run(), "daemon.reachable", Fail, "no daemon ID")

	h = newHarness(t)
	h.fake.On(argsInfo, dockertest.Response{Err: context.DeadlineExceeded})
	expect(t, h.run(), "daemon.reachable", Fail, "deadline exceeded")
}

func TestConfigMissing(t *testing.T) {
	h := newHarness(t)
	os.Remove(filepath.Join(h.root, "config/warden/instances/app.json"))
	rep := h.run()
	r := expect(t, rep, "config.valid", Fail, "does not exist")
	if !strings.Contains(r.Fix, "warden init prints an example") {
		t.Fatalf("fix %q", r.Fix)
	}
	for _, id := range []string{"workspace.valid", "host.docker-access", "host.compose", "daemon.reachable"} {
		expect(t, rep, id, Fail, "not run: depends on config.valid")
	}
	expect(t, rep, "host.docker-cli", Pass, "docker") // independent checks still run
	if len(h.fake.Calls) != 0 {
		t.Fatalf("docker called without a config: %v", h.fake.Calls)
	}
}

func TestConfigInvalid(t *testing.T) {
	h := newHarness(t)
	os.WriteFile(filepath.Join(h.root, "config/warden/instances/app.json"), []byte(`{"version":2}`), 0o600)
	expect(t, h.run(), "config.valid", Fail, "version: must be 1")
}

func TestWorkspaceInvalid(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(h.env.Home, h.sock)
	rep := h.run()
	expect(t, rep, "workspace.valid", Fail, "[rule home]")
	expect(t, rep, "host.shared-mounts", Fail, "not run: depends on workspace.valid")

	h = newHarness(t)
	h.writeConfig(filepath.Join(h.root, "state"), h.sock) // contains Warden's state dir
	expect(t, h.run(), "workspace.valid", Fail, "[rule warden-dir]")
}

// A workspace that holds the running warden binary fails: the agent could
// replace it. So does a run that can't find the binary.
func TestWorkspaceHoldsTheWardenBinary(t *testing.T) {
	h := newHarness(t)
	data, err := os.ReadFile(h.cn.Executable)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(h.ws, "warden")
	if err := os.WriteFile(exe, data, 0o755); err != nil {
		t.Fatal(err)
	}
	h.env.Canary.Executable = func() (string, error) { return exe, nil }
	expect(t, h.run(), "workspace.valid", Fail, "contains the running warden binary "+exe+" [rule warden-binary]")

	h = newHarness(t)
	h.env.Canary.Executable = func() (string, error) { return "", errors.New("readlink /proc/self/exe: no such file") }
	expect(t, h.run(), "workspace.valid", Fail, "cannot find the running warden binary: readlink /proc/self/exe: no such file")
}

func TestHostChecks(t *testing.T) {
	h := newHarness(t)
	h.env.EUID = 0
	expect(t, h.run(), "host.not-root", Fail, "effective UID is 0")

	for _, oa := range [][2]string{{"darwin", "arm64"}, {"linux", "386"}, {"linux", "riscv64"}} {
		h = newHarness(t)
		h.env.GOOS, h.env.GOARCH = oa[0], oa[1]
		expect(t, h.run(), "host.os", Fail, "is not supported")
	}
	h = newHarness(t)
	h.env.GOARCH = "arm64"
	expect(t, h.run(), "host.os", Pass, "linux/arm64")

	h = newHarness(t)
	os.Remove(filepath.Join(h.root, "hostfs/sys/fs/cgroup/cgroup.controllers"))
	expect(t, h.run(), "host.cgroup2", Fail, "not found")
}

func TestDockerCLIMissing(t *testing.T) {
	h := newHarness(t)
	h.env.DockerPaths = []string{filepath.Join(h.root, "bin/nope")}
	rep := h.run()
	expect(t, rep, "host.docker-cli", Fail, "not found")
	expect(t, rep, "host.compose", Fail, "not run: depends on host.docker-cli")
	expect(t, rep, "daemon.reachable", Fail, "not run: depends on host.docker-cli")
}

func TestDockerAccess(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(h.ws, filepath.Join(h.root, "missing.sock"))
	rep := h.run()
	expect(t, rep, "host.docker-access", Fail, RootEquivalent)
	expect(t, rep, "daemon.reachable", Fail, "not run: depends on host.docker-access")

	h = newHarness(t)
	h.write("plain.sock", "", 0o600)
	h.writeConfig(h.ws, filepath.Join(h.root, "plain.sock"))
	expect(t, h.run(), "host.docker-access", Fail, "is not a socket")

	if os.Geteuid() != 0 { // root bypasses permission bits
		h = newHarness(t)
		os.Chmod(h.sock, 0o000)
		r := expect(t, h.run(), "host.docker-access", Fail, "no read/write access")
		if !strings.Contains(r.Fix, "usermod -aG docker") || !strings.Contains(r.Detail, RootEquivalent) {
			t.Fatalf("got %+v", r)
		}
	}
}

func TestCompose(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsCompose, dockertest.Response{Stderr: "docker: 'compose' is not a docker command.", ExitCode: 1})
	expect(t, h.run(), "host.compose", Fail, "'compose' is not a docker command")

	h = newHarness(t)
	h.fake.On(argsCompose, dockertest.Response{Stdout: `{"version":""}`})
	expect(t, h.run(), "host.compose", Fail, "unexpected output")

	h = newHarness(t)
	h.fake.On(argsCompose, dockertest.Response{Stdout: `Docker Compose version v2.40.3`})
	expect(t, h.run(), "host.compose", Fail, "unexpected output")
}

func versionJSON(v string) string {
	return `{"Server":{"Version":"` + v + `","Components":[{"Name":"runc","Version":"1.1.0"}]}}`
}

func TestDaemonVersion(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsVersion, dockertest.Response{Stdout: versionJSON("24.0.7")})
	rep := h.run()
	expect(t, rep, "daemon.version", Warn, "older than 25.0")
	if !rep.OK() {
		t.Fatal("a version warning must not fail the run")
	}

	h = newHarness(t)
	h.fake.On(argsVersion, dockertest.Response{Stdout: versionJSON("25.0.0")})
	expect(t, h.run(), "daemon.version", Pass, "not on the tested list (29.1.3)")

	h = newHarness(t)
	h.fake.On(argsVersion, dockertest.Response{Stdout: versionJSON("30.0.1+distro")})
	r := expect(t, h.run(), "daemon.version", Pass, "Engine 30.0.1+distro, not on the tested list")
	if !strings.Contains(r.Detail, "containerd unknown") {
		t.Fatalf("detail %q", r.Detail)
	}

	h = newHarness(t)
	h.fake.On(argsVersion, dockertest.Response{Stdout: versionJSON("dev")})
	expect(t, h.run(), "daemon.version", Fail, `cannot parse engine version "dev"`)

	h = newHarness(t)
	h.fake.On(argsVersion, dockertest.Response{Stdout: `{"Server":null}`, ExitCode: 0})
	expect(t, h.run(), "daemon.version", Fail, "unexpected docker version output")
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string][3]int{
		"29.1.3": {29, 1, 3}, "2.40.3+ds1-0ubuntu1": {2, 40, 3}, "1.4.0-0ubuntu1": {1, 4, 0}, "25.0.10": {25, 0, 10},
	} {
		if got, ok := ParseVersion(in); !ok || got != want {
			t.Errorf("ParseVersion(%q) = %v, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "v29.1.3", "29.1", "dev", "x.1.2"} {
		if _, ok := ParseVersion(bad); ok {
			t.Errorf("ParseVersion(%q) accepted", bad)
		}
	}
	if !less([3]int{24, 9, 9}, MinEngineVersion) || less([3]int{25, 0, 0}, MinEngineVersion) {
		t.Fatal("version comparison")
	}
}

func inspectArgs(ids ...string) []string {
	return append([]string{"inspect", "--type", "container"}, ids...)
}

var fixtureIDs = []string{
	"1111111111111111111111111111111111111111111111111111111111111111",
	"2222222222222222222222222222222222222222222222222222222222222222",
	"3333333333333333333333333333333333333333333333333333333333333333",
	"4444444444444444444444444444444444444444444444444444444444444444",
}

func TestSharedMounts(t *testing.T) {
	h := newHarness(t)
	os.MkdirAll(filepath.Join(h.root, "srv/data"), 0o700)
	h.fake.On(argsPS, dockertest.Response{Stdout: strings.Join(fixtureIDs, "\n") + "\n"})
	h.fake.On(inspectArgs(fixtureIDs...), dockertest.Response{Stdout: h.fixture("docker-inspect-shared.json")})
	h.fake.On([]string{"volume", "inspect", "wsvol", "plainvol"}, dockertest.Response{Stdout: h.fixture("docker-volume-inspect.json")})
	rep := h.run()
	r := expect(t, rep, "host.shared-mounts", Fail, "container mounts-workspace (222222222222): bind mount "+h.ws+" -> /src is "+h.ws)
	for _, want := range []string{
		"container mounts-parent-of-state (333333333333): bind mount " + h.root + " -> /host contains",
		"container bind-volume (444444444444): volume wsvol (o=bind) " + h.ws + "/sub -> /w is inside " + h.ws,
	} {
		if !strings.Contains(r.Detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, r.Detail)
		}
	}
	for _, not := range []string{"unrelated", "plainvol", "/run"} {
		if strings.Contains(r.Detail, not) {
			t.Errorf("detail mentions %q:\n%s", not, r.Detail)
		}
	}
	if r.Fix != "remove that container (docker rm -f <name>) or recreate it without the mount" {
		t.Errorf("fix %q", r.Fix)
	}
	if rep.OK() {
		t.Fatal("shared mounts reported OK")
	}
}

func TestSharedMountsUnrelatedPasses(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0] + "\n"})
	insp := `[{"Id":"` + fixtureIDs[0] + `","Name":"/unrelated","Mounts":[{"Type":"bind","Source":"` + h.root + `/srv/data","Destination":"/data"}]}]`
	h.fake.On(inspectArgs(fixtureIDs[0]), dockertest.Response{Stdout: insp})
	expect(t, h.run(), "host.shared-mounts", Pass, "1 container inspected")
}

func TestSharedMountsPluralDetail(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0] + "\n" + fixtureIDs[1] + "\n"})
	insp := `[{"Id":"` + fixtureIDs[0] + `","Name":"/c0","Mounts":[]},{"Id":"` + fixtureIDs[1] + `","Name":"/c1","Mounts":[]}]`
	h.fake.On(inspectArgs(fixtureIDs[0], fixtureIDs[1]), dockertest.Response{Stdout: insp})
	expect(t, h.run(), "host.shared-mounts", Pass, "2 containers inspected")
}

func TestSharedMountsResolvesSymlinkedSource(t *testing.T) {
	// The container's recorded source is a symlink to the workspace.
	h := newHarness(t)
	link := filepath.Join(h.root, "link-to-ws")
	os.Symlink(h.ws, link)
	h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0]})
	insp := `[{"Id":"` + fixtureIDs[0] + `","Name":"/sneaky","Mounts":[{"Type":"bind","Source":"` + link + `","Destination":"/x"}]}]`
	h.fake.On(inspectArgs(fixtureIDs[0]), dockertest.Response{Stdout: insp})
	expect(t, h.run(), "host.shared-mounts", Fail, "container sneaky")
}

func TestSharedMountsMountingWardenDirs(t *testing.T) {
	h := newHarness(t)
	for i, dir := range []string{h.env.Dirs.Config, h.env.Dirs.State + "/compose", filepath.Join(h.root, "share")} {
		h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0]})
		insp := `[{"Id":"` + fixtureIDs[0] + `","Name":"/c","Mounts":[{"Type":"bind","Source":"` + dir + `","Destination":"/x"}]}]`
		h.fake.On(inspectArgs(fixtureIDs[0]), dockertest.Response{Stdout: insp})
		if r := result(t, h.run(), "host.shared-mounts"); r.Status != Fail {
			t.Errorf("case %d (%s): %+v", i, dir, r)
		}
	}
}

func TestSharedMountsFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0]})
	h.fake.On(inspectArgs(fixtureIDs[0]), dockertest.Response{Stderr: "Error: No such object", ExitCode: 1})
	expect(t, h.run(), "host.shared-mounts", Fail, "No such object")

	h = newHarness(t)
	h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0]})
	h.fake.On(inspectArgs(fixtureIDs[0]), dockertest.Response{Stdout: "not json"})
	expect(t, h.run(), "host.shared-mounts", Fail, "unexpected docker inspect output")

	h = newHarness(t)
	h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0]})
	insp := `[{"Id":"` + fixtureIDs[0] + `","Name":"/v","Mounts":[{"Type":"volume","Name":"gone","Destination":"/x"}]}]`
	h.fake.On(inspectArgs(fixtureIDs[0]), dockertest.Response{Stdout: insp})
	h.fake.On([]string{"volume", "inspect", "gone"}, dockertest.Response{Stdout: "[]"})
	expect(t, h.run(), "host.shared-mounts", Fail, `volume "gone" was not inspected`)

	h = newHarness(t)
	h.fake.On(argsPS, dockertest.Response{Stdout: fixtureIDs[0]})
	insp = `[{"Id":"` + fixtureIDs[0] + `","Name":"/r","Mounts":[{"Type":"bind","Source":"relative/path","Destination":"/x"}]}]`
	h.fake.On(inspectArgs(fixtureIDs[0]), dockertest.Response{Stdout: insp})
	expect(t, h.run(), "host.shared-mounts", Fail, "non-absolute source")

	h = newHarness(t)
	h.fake.On(argsPS, dockertest.Response{Stderr: "boom", ExitCode: 1})
	expect(t, h.run(), "host.shared-mounts", Fail, "boom")
}

func TestBindDevice(t *testing.T) {
	cases := []struct {
		opts map[string]string
		dev  string
		ok   bool
	}{
		{map[string]string{"o": "bind", "device": "/a", "type": "none"}, "/a", true},
		{map[string]string{"o": "rw,bind", "device": "/a"}, "/a", true},
		{map[string]string{"o": "rbind", "device": "/a"}, "", false},
		{map[string]string{"o": "bind"}, "", false},
		{map[string]string{"device": "/a"}, "", false},
		{nil, "", false},
	}
	for _, c := range cases {
		dev, ok := inspectedVolume{Options: c.opts}.bindDevice()
		if dev != c.dev || ok != c.ok {
			t.Errorf("%v: got %q %v", c.opts, dev, ok)
		}
	}
}

func TestSecurityOption(t *testing.T) {
	i := &dockerInfo{SecurityOptions: []string{"name=seccomp,profile=builtin", "name=cgroupns"}}
	if !i.securityOption("seccomp") || !i.securityOption("cgroupns") || i.securityOption("apparmor") || i.securityOption("profile=builtin") {
		t.Fatal("securityOption")
	}
}

func TestTestedVersions(t *testing.T) {
	if !slices.Equal(TestedEngineVersions, []string{"29.1.3"}) || MinEngineVersion != [3]int{25, 0, 0} {
		t.Fatalf("tested %v min %v", TestedEngineVersions, MinEngineVersion)
	}
}

func TestInjectedSystemDirsAreUsed(t *testing.T) {
	h := newHarness(t)
	sysWS := filepath.Join(h.root, "hostfs/etc/repo")
	os.MkdirAll(sysWS, 0o700)
	h.writeConfig(sysWS, h.sock)
	expect(t, h.run(), "workspace.valid", Fail, "[rule system-dir]")
}

func TestEmptySystemDirsMeanTheDefault(t *testing.T) {
	// Production passes no list. /etc and /usr can never contain the test's
	// temp dir, so the system-dir rule is what refuses them.
	for _, ws := range []string{"/etc", "/usr"} {
		h := newHarness(t)
		h.env.SystemDirs = nil
		h.writeConfig(ws, h.sock)
		expect(t, h.run(), "workspace.valid", Fail, "is the system directory "+ws)
	}
	// /tmp is refused too. When the temp dir is under /tmp (stock golang
	// container) an earlier rule (home, Warden dir) fires first; either way
	// it is never accepted.
	h := newHarness(t)
	h.env.SystemDirs = nil
	h.writeConfig("/tmp", h.sock)
	expect(t, h.run(), "workspace.valid", Fail, "workspace /tmp refused")
}

// recordUp writes a state file, and the instance's controller record naming
// proxyID and controllerID, as up leaves them.
func (h *harness) recordUp(proxyID, controllerID string) {
	h.t.Helper()
	h.recordUpFor("app", proxyID, controllerID)
}

// recordUpFor writes the named instance's controller record, and the state
// file.
func (h *harness) recordUpFor(inst, proxyID, controllerID string) {
	h.t.Helper()
	s := &state.State{Version: 1, Daemon: state.Daemon{ID: zeroID, Socket: h.sock}, InitializedAt: time.Now()}
	if err := state.Save(h.env.Dirs.StateFile(), s); err != nil {
		h.t.Fatal(err)
	}
	d := h.env.Dirs.WithInstance(inst)
	os.MkdirAll(d.InstanceStateDir(), 0o700)
	c := &state.Controller{AppliedCompose: "{}", AppliedAt: time.Now(), ProxyID: proxyID, ControllerID: controllerID}
	if err := state.SaveController(d.ControllerFile(), c); err != nil {
		h.t.Fatal(err)
	}
}

type mnt struct{ src, dst string }

func containerJSON(id, name string, ms ...mnt) string {
	var parts []string
	for _, m := range ms {
		parts = append(parts, `{"Type":"bind","Source":"`+m.src+`","Destination":"`+m.dst+`"}`)
	}
	return `{"Id":"` + id + `","Name":"/` + name + `","Mounts":[` + strings.Join(parts, ",") + `]}`
}

// TestSharedMountsWardensOwn: while up, Warden's own containers mount the
// workspace, the agent home and the binary copy; by recorded ID, exactly
// those are allowed, and nothing else.
func TestSharedMountsWardensOwn(t *testing.T) {
	pID, cID, other := fixtureIDs[0], fixtureIDs[1], fixtureIDs[2]
	h0 := newHarness(t)
	home := filepath.Join(h0.env.Dirs.Share, "agents", "app")
	bin := filepath.Join(h0.env.Dirs.State, "bin", "warden-"+strings.Repeat("a", 64))
	ws := h0.ws
	// Paths differ per harness root: rebuild them for each case.
	fix := func(h *harness, s string) string { return strings.ReplaceAll(s, h0.root, h.root) }

	good := func(h *harness) []string {
		return []string{
			containerJSON(pID, "warden-app-proxy", mnt{fix(h, bin), "/warden"}),
			containerJSON(cID, "warden-app-controller", mnt{fix(h, ws), "/workspace"}, mnt{fix(h, home), "/home/agent"}),
		}
	}
	t.Run("allowed", func(t *testing.T) {
		h := newHarness(t)
		h.recordUp(pID, cID)
		cs := good(h)
		h.fake.On(argsPS, dockertest.Response{Stdout: pID + "\n" + cID})
		h.fake.On(inspectArgs(pID, cID), dockertest.Response{Stdout: "[" + strings.Join(cs, ",") + "]"})
		expect(t, h.run(), "host.shared-mounts", Pass, "Warden's own mounts allowed on warden-app-proxy, warden-app-controller")
	})
	cases := map[string]func(h *harness) (record bool, cs []string){
		"not recorded": func(h *harness) (bool, []string) { return false, good(h) },
		"unrecorded ID": func(h *harness) (bool, []string) {
			return true, []string{containerJSON(other, "warden-app-controller", mnt{fix(h, ws), "/workspace"})}
		},
		"extra mount on the controller": func(h *harness) (bool, []string) {
			return true, []string{containerJSON(cID, "warden-app-controller", mnt{fix(h, ws), "/workspace"}, mnt{h.env.Dirs.Config, "/cfg"})}
		},
		"workspace at another target": func(h *harness) (bool, []string) {
			return true, []string{containerJSON(cID, "warden-app-controller", mnt{fix(h, ws), "/src"})}
		},
		"roles swapped": func(h *harness) (bool, []string) {
			return true, []string{containerJSON(pID, "warden-app-proxy", mnt{fix(h, ws), "/workspace"})}
		},
		"binary in the controller": func(h *harness) (bool, []string) {
			return true, []string{containerJSON(cID, "warden-app-controller", mnt{fix(h, bin), "/warden"})}
		},
		"state dir in the proxy": func(h *harness) (bool, []string) {
			return true, []string{containerJSON(pID, "warden-app-proxy", mnt{h.env.Dirs.State, "/warden"})}
		},
		"not a binary copy": func(h *harness) (bool, []string) {
			return true, []string{containerJSON(pID, "warden-app-proxy", mnt{filepath.Join(h.env.Dirs.State, "bin", "warden-x"), "/warden"})}
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			record, cs := fn(h)
			if record {
				h.recordUp(pID, cID)
			}
			var ids []string
			for _, c := range cs {
				ids = append(ids, c[len(`{"Id":"`):len(`{"Id":"`)+64])
			}
			h.fake.On(argsPS, dockertest.Response{Stdout: strings.Join(ids, "\n")})
			h.fake.On(inspectArgs(ids...), dockertest.Response{Stdout: "[" + strings.Join(cs, ",") + "]"})
			if r := result(t, h.run(), "host.shared-mounts"); r.Status != Fail {
				t.Errorf("%+v", r)
			}
		})
	}
}

// TestSharedMountsAfterDown: down clears the IDs, so the same mounts are
// findings again.
func TestSharedMountsAfterDown(t *testing.T) {
	h := newHarness(t)
	h.recordUp("", "")
	cID := fixtureIDs[1]
	h.fake.On(argsPS, dockertest.Response{Stdout: cID})
	h.fake.On(inspectArgs(cID), dockertest.Response{Stdout: "[" + containerJSON(cID, "warden-app-controller", mnt{h.ws, "/workspace"}) + "]"})
	expect(t, h.run(), "host.shared-mounts", Fail, "warden-app-controller")
}

func TestControllerImageOnlyInCheckMode(t *testing.T) {
	h := newHarness(t)
	rep := h.run()
	if slices.Contains(ids(rep), "controller.image") || h.fake.Called(argsCtrlImage) {
		t.Fatal("init mode checked the controller image")
	}
	h.env.Mode = ModeCheck
	rep = h.run()
	expect(t, rep, "controller.image", Pass, "sha256:"+strings.Repeat("0", 64))
	got := ids(rep)
	if i := slices.Index(got, "controller.image"); i < 1 || got[i-1] != "daemon.reachable" {
		t.Fatalf("controller.image not right after daemon.reachable: %v", got)
	}
}

func TestControllerImageNotLocal(t *testing.T) {
	h := newHarness(t)
	h.env.Mode = ModeCheck
	h.fake.On(argsCtrlImage, dockertest.Response{ExitCode: 1, Stderr: "Error: No such image: sha256:0000"})
	r := expect(t, h.run(), "controller.image", Fail, "is not on this machine")
	if !strings.Contains(r.Fix, "warden build") {
		t.Fatalf("fix %q", r.Fix)
	}
}

func TestControllerImageBreaksTheContract(t *testing.T) {
	h := newHarness(t)
	h.env.Mode = ModeCheck
	bad := strings.Replace(h.fixture("image-inspect-good.json"), `"User":"65534:65534"`, `"User":"root"`, 1)
	h.fake.On(argsCtrlImage, dockertest.Response{Stdout: bad})
	expect(t, h.run(), "controller.image", Fail, "USER is root")

	h.fake.On(argsCtrlImage, dockertest.Response{ExitCode: 1, Stderr: "permission denied"})
	expect(t, h.run(), "controller.image", Fail, "permission denied")
}

func TestControllerImageNeedsTheDaemon(t *testing.T) {
	h := newHarness(t)
	h.env.Mode = ModeCheck
	h.fake.OnFile(argsInfo, "testdata/docker-info-unreachable.json")
	expect(t, h.run(), "controller.image", Fail, "not run: depends on daemon.reachable")
	if h.fake.Called(argsCtrlImage) {
		t.Fatal("inspected the image without a daemon")
	}
}

func TestControllerImageByDigestShowsTheID(t *testing.T) {
	h := newHarness(t)
	h.env.Mode = ModeCheck
	ref := "registry.example/warden/controller@sha256:" + strings.Repeat("ab", 32)
	cfg, err := os.ReadFile(filepath.Join(h.root, "config/warden/instances/app.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg = []byte(strings.Replace(string(cfg), `"image": "sha256:`+strings.Repeat("0", 64)+`"`, `"image": "`+ref+`"`, 1))
	h.write("config/warden/instances/app.json", string(cfg), 0o600)
	h.fake.On([]string{"image", "inspect", "--format", "{{json .}}", ref}, dockertest.Response{Stdout: h.fixture("image-inspect-good.json")})
	expect(t, h.run(), "controller.image", Pass, ref+" is sha256:"+strings.Repeat("0", 64))
}

// declarePorts adds controller.ports to the harness config.
func (h *harness) declarePorts(ports string) {
	h.t.Helper()
	file := filepath.Join(h.root, "config/warden/instances/app.json")
	cfg, err := os.ReadFile(file)
	if err != nil {
		h.t.Fatal(err)
	}
	out := strings.Replace(string(cfg), `"remote_control_name": "warden",`, `"remote_control_name": "warden", "ports": `+ports+`,`, 1)
	if out == string(cfg) {
		h.t.Fatal("no place for ports in the config")
	}
	h.write("config/warden/instances/app.json", out, 0o600)
}

// busyListen fails for the given addresses, and listens for real (on a
// free port) otherwise.
func busyListen(busy ...string) func(string, string) (net.Listener, error) {
	return func(network, addr string) (net.Listener, error) {
		if slices.Contains(busy, addr) {
			return nil, errors.New("bind: address already in use")
		}
		return net.Listen(network, "127.0.0.1:0")
	}
}

func TestHostPorts(t *testing.T) {
	t.Run("only in check mode", func(t *testing.T) {
		h := newHarness(t)
		h.declarePorts(`[{"port": 3000}]`)
		if slices.Contains(ids(h.run()), "host.ports") {
			t.Fatal("init ran host.ports")
		}
	})
	t.Run("none declared", func(t *testing.T) {
		h := newHarness(t)
		h.env.Mode = ModeCheck
		expect(t, h.run(), "host.ports", Pass, "no ports declared")
	})
	t.Run("free", func(t *testing.T) {
		h := newHarness(t)
		h.env.Mode = ModeCheck
		h.declarePorts(`[{"port": 3000}, {"port": 5173, "host_port": 8080}]`)
		var asked []string
		h.env.HostListen = func(network, addr string) (net.Listener, error) {
			asked = append(asked, network+" "+addr)
			return net.Listen(network, "127.0.0.1:0")
		}
		expect(t, h.run(), "host.ports", Pass, "free: 127.0.0.1:3000, 127.0.0.1:8080")
		if strings.Join(asked, ",") != "tcp 127.0.0.1:3000,tcp 127.0.0.1:8080" {
			t.Fatalf("listened on %v", asked)
		}
	})
	t.Run("in use", func(t *testing.T) {
		h := newHarness(t)
		h.env.Mode = ModeCheck
		h.declarePorts(`[{"port": 3000}, {"port": 5173, "host_port": 8080}]`)
		h.env.HostListen = busyListen("127.0.0.1:8080")
		r := expect(t, h.run(), "host.ports", Fail, "in use: 127.0.0.1:8080 (bind: address already in use)")
		if !strings.Contains(r.Fix, "host_port") {
			t.Fatalf("fix %q", r.Fix)
		}
	})
	t.Run("no listener", func(t *testing.T) {
		h := newHarness(t)
		h.env.Mode = ModeCheck
		h.declarePorts(`[{"port": 3000}]`)
		expect(t, h.run(), "host.ports", Fail, "cannot test the ports")
	})
}

// A port Warden's own running proxy publishes passes; one another
// container holds fails, and so does one when the proxy can't be checked.
func TestHostPortsHeldByWardensProxy(t *testing.T) {
	pID, cID := fixtureIDs[0], fixtureIDs[1]
	inspect := []string{"inspect", "--type", "container", "--format", "{{json .NetworkSettings.Ports}}", pID}
	setup := func(t *testing.T) *harness {
		h := newHarness(t)
		h.run() // init: the canary state check needs
		h.env.Mode = ModeCheck
		h.declarePorts(`[{"port": 3000}, {"port": 5173, "host_port": 8080}]`)
		h.env.HostListen = busyListen("127.0.0.1:3000", "127.0.0.1:8080")
		return h
	}
	t.Run("held", func(t *testing.T) {
		h := setup(t)
		h.recordUp(pID, cID)
		h.fake.On(inspect, dockertest.Response{Stdout: `{"3000/tcp":[{"HostIp":"127.0.0.1","HostPort":"3000"}],"5173/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}],"3128/tcp":null}`})
		expect(t, h.run(), "host.ports", Pass, "held by Warden's running proxy: 127.0.0.1:3000, 127.0.0.1:8080")
	})
	t.Run("published on another address", func(t *testing.T) {
		h := setup(t)
		h.recordUp(pID, cID)
		h.fake.On(inspect, dockertest.Response{Stdout: `{"3000/tcp":[{"HostIp":"0.0.0.0","HostPort":"3000"}],"5173/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]}`})
		expect(t, h.run(), "host.ports", Fail, "in use: 127.0.0.1:3000")
	})
	t.Run("not up", func(t *testing.T) {
		h := setup(t)
		expect(t, h.run(), "host.ports", Fail, "in use: 127.0.0.1:3000")
		if h.fake.Called(inspect) {
			t.Fatal("inspected a proxy that isn't recorded")
		}
	})
	t.Run("inspect fails", func(t *testing.T) {
		h := setup(t)
		h.recordUp(pID, cID)
		h.fake.On(inspect, dockertest.Response{ExitCode: 1, Stderr: "No such container"})
		expect(t, h.run(), "host.ports", Fail, "Warden's own proxies can't be checked")
	})
}

// workspace.git takes a real .git directory only: not missing, not a file
// (a worktree's), not a symlink. It never runs git.
func TestWorkspaceGit(t *testing.T) {
	const fix = "point controller.workspace at the repository itself, or run git init in it"
	h := newHarness(t)
	dotgit := filepath.Join(h.ws, ".git")
	r := expect(t, h.run(), "workspace.git", Pass, dotgit)
	if r.Fix != "" {
		t.Errorf("fix on a pass: %q", r.Fix)
	}

	os.Remove(dotgit)
	r = expect(t, h.run(), "workspace.git", Fail, dotgit+" does not exist")
	if r.Fix != fix {
		t.Errorf("fix %q", r.Fix)
	}

	os.WriteFile(dotgit, []byte("gitdir: /elsewhere/.git/worktrees/x\n"), 0o600)
	expect(t, h.run(), "workspace.git", Fail, dotgit+" is not a directory (a git worktree has a .git file")

	os.Remove(dotgit)
	real := filepath.Join(h.root, "real-git")
	os.Mkdir(real, 0o700)
	os.Symlink(real, dotgit)
	expect(t, h.run(), "workspace.git", Fail, dotgit+" is a symlink, not a directory")

	// A workspace that fails validation isn't looked at.
	os.Remove(dotgit)
	os.Mkdir(dotgit, 0o700)
	h.writeConfig(h.root, h.sock)
	expect(t, h.run(), "workspace.git", Fail, "not run: depends on workspace.valid")
}

// recordBuild records the configured image as Warden's reference build.
func (h *harness) recordBuild(id, version, channel string) {
	h.t.Helper()
	rec := refimage.Record{ImageID: id, DockerfileSHA256: images.DockerfileSHA256(), ClaudeVersion: version, ClaudeChannel: channel, Runtimes: []string{}, BuiltAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	if err := refimage.SaveRecord(h.env.Dirs.InstanceStateDir(), rec); err != nil {
		h.t.Fatal(err)
	}
}

func TestClaudeVersion(t *testing.T) {
	zero := "sha256:" + strings.Repeat("0", 64)
	h := newHarness(t)
	var lookups []string
	latest, lookupErr := "2.1.352", error(nil)
	h.env.ClaudeLatest = func(_ context.Context, ch string) (string, error) {
		lookups = append(lookups, ch)
		return latest, lookupErr
	}
	// Not in init mode.
	if slices.Contains(ids(h.run()), "controller.claude-version") {
		t.Fatal("init mode ran controller.claude-version")
	}
	h.env.Mode = ModeCheck
	// Right after controller.image.
	rep := h.run()
	got := ids(rep)
	if i := slices.Index(got, "controller.claude-version"); i < 1 || got[i-1] != "controller.image" {
		t.Fatalf("controller.claude-version not right after controller.image: %v", got)
	}
	// No record: another image, not checked, no lookup.
	expect(t, rep, "controller.claude-version", Pass, "not Warden's reference build; not checked")
	h.recordBuild("sha256:"+strings.Repeat("1", 64), "2.1.352", "stable")
	expect(t, h.run(), "controller.claude-version", Pass, "not Warden's reference build; not checked")
	if len(lookups) != 0 {
		t.Fatalf("looked up for another image: %v", lookups)
	}

	h.recordBuild(zero, "2.1.352", "stable")
	expect(t, h.run(), "controller.claude-version", Pass, "Claude Code 2.1.352 (stable), up to date")
	if !slices.Equal(lookups, []string{"stable"}) {
		t.Fatalf("lookups %v", lookups)
	}
	latest = "2.1.358"
	r := expect(t, h.run(), "controller.claude-version", Warn, "Claude Code 2.1.358 (stable) is available; the image has 2.1.352")
	if r.Fix != "run warden build, then warden up" {
		t.Fatalf("fix %q", r.Fix)
	}
	latest = "2.1.300" // the channel moved back: not newer
	expect(t, h.run(), "controller.claude-version", Pass, "Claude Code 2.1.352 (stable), up to date")
	latest, lookupErr = "", errors.New("dial tcp: i/o timeout")
	expect(t, h.run(), "controller.claude-version", Warn, "couldn't check for a newer Claude Code: dial tcp: i/o timeout")
	latest, lookupErr = "<html>", nil
	expect(t, h.run(), "controller.claude-version", Warn, "couldn't check for a newer Claude Code: ")
	h.env.ClaudeLatest = nil
	expect(t, h.run(), "controller.claude-version", Warn, "couldn't check for a newer Claude Code: no lookup")

	// The config asks for another channel than the build has.
	h.recordBuild(zero, "2.1.358", "latest")
	r = expect(t, h.run(), "controller.claude-version", Warn, "the image has Claude Code 2.1.358 from the latest channel; claude_channel is stable")
	if r.Fix != "run warden build, then warden up" {
		t.Fatalf("fix %q", r.Fix)
	}
	// An unreadable record warns; it never fails.
	h.write("state/warden/instances/app/reference-image.json", "{", 0o600)
	expect(t, h.run(), "controller.claude-version", Warn, "not checked: ")
	// A failing controller.image: not checked.
	h.fake.On(argsCtrlImage, dockertest.Response{ExitCode: 1, Stderr: "Error: No such image"})
	rep = h.run()
	expect(t, rep, "controller.claude-version", Pass, "not checked: controller.image did not pass")
}

// writeInstance writes another instance's config, its workspace ws (a
// repository root).
func (h *harness) writeInstance(name, ws string) {
	h.t.Helper()
	os.MkdirAll(filepath.Join(ws, ".git"), 0o700)
	cfg, err := os.ReadFile(h.env.Dirs.ConfigFile())
	if err != nil {
		h.t.Fatal(err)
	}
	out := strings.Replace(string(cfg), `"workspace": "`+h.ws+`"`, `"workspace": "`+ws+`"`, 1)
	if err := os.WriteFile(h.env.Dirs.WithInstance(name).ConfigFile(), []byte(out), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// workspace.unique: one instance per workspace (docs/phase-1c.md).
func TestWorkspaceUnique(t *testing.T) {
	h := newHarness(t)
	expect(t, h.run(), "workspace.unique", Pass, "0 other instance(s)")

	h.writeInstance("site", filepath.Join(h.root, "site"))
	expect(t, h.run(), "workspace.unique", Pass, "1 other instance(s)")

	for name, ws := range map[string]string{
		"the same workspace":   h.ws,
		"inside this one":      filepath.Join(h.ws, "sub"),
		"containing this one":  h.root,
		"through a symlink to": filepath.Join(h.root, "link"),
	} {
		t.Run(name, func(t *testing.T) {
			os.Symlink(h.ws, filepath.Join(h.root, "link"))
			h.writeInstance("site", ws)
			r := expect(t, h.run(), "workspace.unique", Fail, "instance site's workspace is ")
			if !strings.Contains(r.Fix, "one instance per workspace") {
				t.Fatalf("fix %q", r.Fix)
			}
		})
	}

	// Another instance's config that doesn't load fails it: its workspace
	// can't be proven apart.
	os.WriteFile(h.env.Dirs.WithInstance("site").ConfigFile(), []byte("{"), 0o600)
	expect(t, h.run(), "workspace.unique", Fail, "instance site's config ")

	// A file in the instances directory that isn't an instance config.
	os.Remove(h.env.Dirs.WithInstance("site").ConfigFile())
	os.WriteFile(filepath.Join(h.env.Dirs.InstancesConfigDir(), "notes.txt"), nil, 0o600)
	expect(t, h.run(), "workspace.unique", Fail, "not an instance config")
}

// A port another instance's running proxy publishes fails, naming it.
func TestHostPortsHeldByAnotherInstance(t *testing.T) {
	pID, cID := fixtureIDs[0], fixtureIDs[1]
	h := newHarness(t)
	h.run()
	h.env.Mode = ModeCheck
	h.declarePorts(`[{"port": 3000}]`)
	h.env.HostListen = busyListen("127.0.0.1:3000")
	h.writeInstance("site", filepath.Join(h.root, "site"))
	h.recordUpFor("site", pID, cID)
	h.fake.On([]string{"inspect", "--type", "container", "--format", "{{json .NetworkSettings.Ports}}", pID},
		dockertest.Response{Stdout: `{"3000/tcp":[{"HostIp":"127.0.0.1","HostPort":"3000"}]}`})
	expect(t, h.run(), "host.ports", Fail, "127.0.0.1:3000 (published by instance site's proxy")
}

// Another instance's own containers may have its own mounts: its
// workspace and its agent home, by the IDs its up recorded. Its controller
// mounting this instance's workspace or agent home is a finding.
func TestSharedMountsAnotherInstance(t *testing.T) {
	pID, cID, sp, sc := fixtureIDs[0], fixtureIDs[1], fixtureIDs[2], fixtureIDs[3]
	run := func(t *testing.T, siteMounts ...mnt) Result {
		h := newHarness(t)
		site := filepath.Join(h.root, "site")
		h.writeInstance("site", site)
		h.recordUp(pID, cID)
		h.recordUpFor("site", sp, sc)
		bin := filepath.Join(h.env.Dirs.State, "bin", "warden-"+strings.Repeat("a", 64))
		for i := range siteMounts {
			siteMounts[i].src = strings.NewReplacer("@SITE@", site, "@WS@", h.ws, "@SHARE@", h.env.Dirs.Share).Replace(siteMounts[i].src)
		}
		cs := []string{
			containerJSON(pID, "warden-app-proxy", mnt{bin, "/warden"}),
			containerJSON(cID, "warden-app-controller", mnt{h.ws, "/workspace"}, mnt{filepath.Join(h.env.Dirs.Share, "agents", "app"), "/home/agent"}),
			containerJSON(sp, "warden-site-proxy", mnt{bin, "/warden"}),
			containerJSON(sc, "warden-site-controller", siteMounts...),
		}
		ids := []string{pID, cID, sp, sc}
		h.fake.On(argsPS, dockertest.Response{Stdout: strings.Join(ids, "\n")})
		h.fake.On(inspectArgs(ids...), dockertest.Response{Stdout: "[" + strings.Join(cs, ",") + "]"})
		return result(t, h.run(), "host.shared-mounts")
	}
	r := run(t, mnt{"@SITE@", "/workspace"}, mnt{"@SHARE@/agents/site", "/home/agent"})
	if r.Status != Pass || !strings.Contains(r.Detail, "warden-site-controller") {
		t.Fatalf("%+v", r)
	}
	for name, m := range map[string]mnt{
		"this workspace":       {"@WS@", "/workspace"},
		"this agent home":      {"@SHARE@/agents/app", "/home/agent"},
		"its home elsewhere":   {"@SHARE@/agents/site", "/workspace"},
		"the agents directory": {"@SHARE@/agents", "/home/agent"},
	} {
		t.Run(name, func(t *testing.T) {
			if r := run(t, m); r.Status != Fail || !strings.Contains(r.Detail, "warden-site-controller") {
				t.Fatalf("%+v", r)
			}
		})
	}
}
