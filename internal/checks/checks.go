// Package checks runs Warden's host, config and daemon checks. Each check
// returns a Result; a check whose dependency failed is itself a fail ("not
// run: depends on …"), so nothing is ever assumed to hold (fail closed).
//
// Everything outside the process comes in through Env: the filesystem root
// for host files, the IDs, the docker runner. Tests need no Docker.
package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/rviscuso/warden/internal/claudever"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/instance"
	"github.com/rviscuso/warden/internal/mounts"
	"github.com/rviscuso/warden/internal/paths"
	"github.com/rviscuso/warden/internal/refimage"
	"github.com/rviscuso/warden/internal/state"
)

// Status of one check.
type Status string

// Statuses.
const (
	Pass Status = "pass"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Result is one check's outcome.
type Result struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// Mode selects which checks run.
type Mode int

// Modes.
const (
	ModeInit  Mode = iota // every check except daemon.pin and controller.image
	ModeCheck             // every check, read-only
)

// MinEngineVersion: daemon.version warns below it.
var MinEngineVersion = [3]int{25, 0, 0}

// TestedEngineVersions are the Docker Engine versions Warden has been
// verified on, live. daemon.version reports whether the daemon is one.
var TestedEngineVersions = []string{"29.1.3"}

// RootEquivalent is printed with host.docker-access on every run.
const RootEquivalent = "Docker socket access is root-equivalent on this host"

// Env is everything the checks may touch.
type Env struct {
	Mode        Mode
	EUID        int
	UID         int
	GID         int
	Home        string
	Dirs        paths.Dirs
	Root        string // filesystem root for host files: "/" in production
	GOOS        string
	GOARCH      string
	DockerPaths []string
	// SystemDirs overrides mounts.DefaultSystemDirs for workspace validation.
	// Tests point it at fixtures so they pass wherever the temp dir lives;
	// empty means the default list (it can never switch the rule off).
	SystemDirs []string
	// NewRunner builds the docker runner (production: docker.New).
	NewRunner func(docker.Options) (docker.Runner, error)
	Ctx       context.Context
	// Canary is what the canary touches on the host besides Docker.
	Canary CanaryEnv
	// HostListen opens a listener on the host, for host.ports.
	HostListen func(network, address string) (net.Listener, error)
	// ClaudeLatest looks up a channel's newest Claude Code version, for
	// controller.claude-version (production: claudever.Lookup{}.Latest). nil
	// is a lookup that fails.
	ClaudeLatest func(ctx context.Context, channel string) (string, error)
}

// Report is the outcome of a run, plus what init needs to pin the daemon.
type Report struct {
	Results   []Result
	Config    *config.Config
	Workspace string       // resolved, if workspace.valid passed
	Daemon    state.Daemon // what was observed (valid when OK())
}

// OK reports whether no check failed.
func (r *Report) OK() bool {
	for _, res := range r.Results {
		if res.Status == Fail {
			return false
		}
	}
	return true
}

type run struct {
	env    Env
	rep    *Report
	status map[string]Status

	imageID   string              // controller.image resolved, once it passed
	instances []instance.Instance // every instance's config, read once
	listErr   error
	listed    bool
	runner    docker.Runner
	runnerErr error
	info      *dockerInfo
}

// Run runs the checks for env.Mode in dependency order.
func Run(env Env) *Report {
	if env.Ctx == nil {
		env.Ctx = context.Background()
	}
	r := &run{env: env, rep: &Report{}, status: map[string]Status{}}

	r.configValid()
	r.workspaceValid()
	r.workspaceGit()
	r.workspaceUnique()
	r.notRoot()
	r.hostOS()
	r.cgroup2()
	r.dockerCLI()
	r.dockerAccess()
	r.compose()
	r.daemonReachable()
	if env.Mode == ModeCheck {
		r.controllerImage()
		r.claudeVersion()
	}
	r.daemonMode()
	r.daemonCgroup()
	r.daemonSeccomp()
	r.daemonAppArmor()
	r.daemonVersion()
	if env.Mode == ModeCheck {
		r.daemonPin()
	}
	r.sharedMounts()
	if env.Mode == ModeCheck {
		r.hostPorts()
		r.egressOpen()
	}
	r.canary()
	return r.rep
}

func (r *run) add(res Result) {
	r.rep.Results = append(r.rep.Results, res)
	r.status[res.ID] = res.Status
}

func (r *run) pass(id, title, detail string) {
	r.add(Result{ID: id, Title: title, Status: Pass, Detail: detail})
}
func (r *run) warn(id, title, detail, fix string) {
	r.add(Result{ID: id, Title: title, Status: Warn, Detail: detail, Fix: fix})
}

// fail records a failed check. A fix that the detail already ends with (an
// error that carries its fix, such as *paths.DirError) is shown once, on its
// own line.
func (r *run) fail(id, title, detail, fix string) {
	detail = withoutFix(detail, fix)
	r.add(Result{ID: id, Title: title, Status: Fail, Detail: detail, Fix: fix})
}

// need records a fail for id unless every dependency passed or warned.
func (r *run) need(id, title string, deps ...string) bool {
	for _, d := range deps {
		if s, ok := r.status[d]; !ok || s == Fail {
			r.fail(id, title, "not run: depends on "+d, "")
			return false
		}
	}
	return true
}

func oneLine(err error) string { return strings.ReplaceAll(err.Error(), "\n", "; ") }

// ---- config ----

func (r *run) configValid() {
	const id, title = "config.valid", "config.json is valid"
	file := r.env.Dirs.ConfigFile()
	c, err := config.Load(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.fail(id, title, file+" does not exist", "write "+paths.ShellQuote(file)+" (warden init prints an example)")
	case err != nil:
		r.fail(id, title, oneLine(err), "edit "+paths.ShellQuote(file))
	default:
		r.rep.Config = c
		r.pass(id, title, file)
	}
}

// policy is the mount policy. Without the running warden binary's path it
// fails: a workspace that may hold it must not pass.
func (r *run) policy() (mounts.Policy, error) {
	if r.env.Canary.Executable == nil {
		return mounts.Policy{}, errors.New("cannot find the running warden binary")
	}
	exe, err := r.env.Canary.Executable()
	if err != nil {
		return mounts.Policy{}, fmt.Errorf("cannot find the running warden binary: %w", err)
	}
	return mounts.Policy{
		UID:        r.env.UID,
		Home:       r.env.Home,
		WardenDirs: r.wardenDirs(),
		Socket:     r.rep.Config.Docker.Socket,
		Binary:     exe,
		SystemDirs: r.env.SystemDirs,
	}, nil
}

func (r *run) wardenDirs() []string {
	return []string{r.env.Dirs.Config, r.env.Dirs.State, r.env.Dirs.Share}
}

func (r *run) workspaceValid() {
	const id, title = "workspace.valid", "workspace passes mount validation"
	if !r.need(id, title, "config.valid") {
		return
	}
	policy, err := r.policy()
	if err != nil {
		r.fail(id, title, oneLine(err), "run the warden binary directly, from a path that exists")
		return
	}
	ws, err := mounts.ValidateWorkspace(r.rep.Config.Controller.Workspace, policy)
	if err != nil {
		var me *mounts.Error
		rule := ""
		if errors.As(err, &me) {
			rule = " [rule " + string(me.Rule) + "]"
		}
		r.fail(id, title, err.Error()+rule, "point controller.workspace at the repository directory itself, owned by you")
		return
	}
	r.rep.Workspace = ws
	r.pass(id, title, ws)
}

// workspaceGit requires the workspace to be a repository root: worktree
// sessions need one. It looks with lstat only: Warden never runs git in a
// folder the agent can write to.
func (r *run) workspaceGit() {
	const id, title = "workspace.git", "workspace is a git repository root"
	if !r.need(id, title, "workspace.valid") {
		return
	}
	const fix = "point controller.workspace at the repository itself, or run git init in it"
	p := filepath.Join(r.rep.Workspace, ".git")
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.fail(id, title, p+" does not exist", fix)
	case err != nil:
		r.fail(id, title, oneLine(err), fix)
	case fi.Mode()&fs.ModeSymlink != 0:
		r.fail(id, title, p+" is a symlink, not a directory", fix)
	case !fi.IsDir():
		r.fail(id, title, p+" is not a directory (a git worktree has a .git file; its repository root is elsewhere)", fix)
	default:
		r.pass(id, title, p)
	}
}

// list returns every instance's config, read once per run.
func (r *run) list() ([]instance.Instance, error) {
	if !r.listed {
		r.instances, r.listErr = instance.List(r.env.Dirs, r.env.UID)
		r.listed = true
	}
	return r.instances, r.listErr
}

// workspaceUnique requires no other instance's workspace to be this one,
// inside it, or to contain it (docs/phase-1c.md): one agent could
// otherwise write the other's workspace. Another instance whose config
// doesn't load fails it too: its workspace can't be proven apart.
func (r *run) workspaceUnique() {
	const id, title = "workspace.unique", "no other instance's workspace overlaps this one"
	if !r.need(id, title, "workspace.valid") {
		return
	}
	list, err := r.list()
	if err != nil {
		r.fail(id, title, oneLine(err), "")
		return
	}
	var found []string
	var fix string
	for _, in := range instance.Conflicts(list, r.env.Dirs.Instance, r.rep.Workspace) {
		if in.Err != nil {
			found = append(found, fmt.Sprintf("instance %s's config %s doesn't load: %s", in.Name, in.File, oneLine(in.Err)))
			fix = "fix " + paths.ShellQuote(in.File) + ", or move it out of " + paths.ShellQuote(r.env.Dirs.InstancesConfigDir())
			continue
		}
		found = append(found, fmt.Sprintf("instance %s's workspace is %s", in.Name, in.Workspace))
		if fix == "" {
			fix = "one instance per workspace: point controller.workspace at a folder no other instance's workspace is, contains or is inside"
		}
	}
	if len(found) > 0 {
		r.fail(id, title, strings.Join(found, "; "), fix)
		return
	}
	r.pass(id, title, fmt.Sprintf("%d other instance(s)", countOthers(list, r.env.Dirs.Instance)))
}

func countOthers(list []instance.Instance, self string) int {
	n := 0
	for _, in := range list {
		if in.Name != self {
			n++
		}
	}
	return n
}

// running is one instance's recorded, running containers.
type running struct {
	inst      string
	workspace string // resolved; "" if its config doesn't load
	names     controller.Names
	rec       *state.Controller
}

// runningInstances returns every instance with a running controller record:
// this one (its workspace the one workspace.valid resolved) and the
// others. A record that can't be read is an error (fail closed).
func (r *run) runningInstances() ([]running, error) {
	list, err := r.list()
	if err != nil {
		return nil, err
	}
	self := r.env.Dirs.Instance
	if !slices.ContainsFunc(list, func(in instance.Instance) bool { return in.Name == self }) {
		list = append(list, instance.Instance{Name: self}) // init of a new instance: no config yet
	}
	var out []running
	for _, in := range list {
		names, err := controller.NamesFor(in.Name)
		if err != nil {
			return nil, err
		}
		file := r.env.Dirs.WithInstance(in.Name).ControllerFile()
		rec, err := state.LoadController(file)
		if err != nil {
			return nil, err
		}
		if !rec.Running() {
			continue
		}
		ws := in.Workspace
		if in.Err != nil {
			ws = ""
		}
		if in.Name == self {
			ws = r.rep.Workspace
		}
		out = append(out, running{inst: in.Name, workspace: ws, names: names, rec: rec})
	}
	return out, nil
}

// ---- host ----

func (r *run) notRoot() {
	const id, title = "host.not-root", "not running as root"
	if r.env.EUID == 0 {
		r.fail(id, title, "effective UID is 0", "run Warden as your own user, not root or sudo")
		return
	}
	r.pass(id, title, "uid "+strconv.Itoa(r.env.EUID))
}

func (r *run) hostOS() {
	const id, title = "host.os", "Linux on amd64 or arm64"
	osarch := r.env.GOOS + "/" + r.env.GOARCH
	if r.env.GOOS != "linux" || (r.env.GOARCH != "amd64" && r.env.GOARCH != "arm64") {
		r.fail(id, title, osarch+" is not supported", "run Warden on Linux, amd64 or arm64")
		return
	}
	r.pass(id, title, osarch)
}

func (r *run) cgroup2() {
	const id, title = "host.cgroup2", "cgroup v2"
	p := filepath.Join(r.env.Root, "sys/fs/cgroup/cgroup.controllers")
	if _, err := os.Stat(p); err != nil {
		r.fail(id, title, "/sys/fs/cgroup/cgroup.controllers not found: cgroup v2 is not mounted", "boot with the unified cgroup hierarchy (systemd.unified_cgroup_hierarchy=1)")
		return
	}
	r.pass(id, title, "unified hierarchy mounted")
}

func (r *run) dockerCLI() {
	const id, title = "host.docker-cli", "docker CLI at a fixed path"
	bin, err := docker.FindBinary(r.env.DockerPaths)
	if err != nil {
		r.fail(id, title, err.Error(), "install the Docker CLI (it must be at "+strings.Join(r.env.DockerPaths, " or ")+")")
		return
	}
	r.pass(id, title, bin)
}

const (
	accessR = 0x4 // R_OK
	accessW = 0x2 // W_OK
)

func (r *run) dockerAccess() {
	const id, title = "host.docker-access", "Docker socket accessible"
	if !r.need(id, title, "config.valid") {
		return
	}
	sock := r.rep.Config.Docker.Socket
	fi, err := os.Stat(sock)
	if err != nil {
		r.fail(id, title, sock+": "+err.Error()+"; "+RootEquivalent, "start Docker, or set docker.socket in config.json to the daemon's socket")
		return
	}
	if fi.Mode()&fs.ModeSocket == 0 {
		r.fail(id, title, sock+" is not a socket; "+RootEquivalent, "set docker.socket in config.json to the daemon's socket")
		return
	}
	if err := syscall.Access(sock, accessR|accessW); err != nil {
		r.fail(id, title, sock+": no read/write access ("+err.Error()+"); "+RootEquivalent,
			"sudo usermod -aG docker \"$USER\", then log out and back in")
		return
	}
	r.pass(id, title, sock+"; "+RootEquivalent)
}

// dockerRunner builds the runner once. In check mode docker-config must
// already exist: check creates nothing.
func (r *run) dockerRunner() (docker.Runner, error) {
	if r.runner != nil || r.runnerErr != nil {
		return r.runner, r.runnerErr
	}
	if r.env.Mode == ModeCheck {
		if err := paths.CheckDir(r.env.Dirs.DockerConfigDir(), r.env.UID); err != nil {
			r.runnerErr = err
			return nil, err
		}
	}
	bin, err := docker.FindBinary(r.env.DockerPaths)
	if err != nil {
		r.runnerErr = err
		return nil, err
	}
	r.runner, r.runnerErr = r.env.NewRunner(docker.Options{
		Binary:   bin,
		Socket:   r.rep.Config.Docker.Socket,
		Home:     r.env.Home,
		StateDir: r.env.Dirs.State,
		UID:      r.env.UID,
	})
	return r.runner, r.runnerErr
}

// docker runs one docker command; any failure to run, or a non-zero exit,
// is an error carrying stderr.
func (r *run) docker(args ...string) ([]byte, error) {
	rn, err := r.dockerRunner()
	if err != nil {
		return nil, fmt.Errorf("cannot run docker: %w", err)
	}
	out, errOut, code, err := rn.Run(r.env.Ctx, args, nil)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		msg := strings.TrimSpace(string(errOut))
		if msg == "" {
			msg = strings.TrimSpace(string(out))
		}
		return out, fmt.Errorf("docker %s exited %d: %s", args[0], code, msg)
	}
	return out, nil
}

func fixOf(err error) string {
	var de *paths.DirError
	if errors.As(err, &de) {
		return de.Fix
	}
	return ""
}

func (r *run) compose() {
	const id, title = "host.compose", "docker compose works"
	if !r.need(id, title, "config.valid", "host.docker-cli") {
		return
	}
	out, err := r.docker("compose", "version", "--format", "json")
	if err != nil {
		r.fail(id, title, oneLine(err), or(fixOf(err), "install the Docker Compose v2 plugin"))
		return
	}
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out, &v); err != nil || v.Version == "" {
		r.fail(id, title, "unexpected output from docker compose version: "+strings.TrimSpace(string(out)), "install the Docker Compose v2 plugin")
		return
	}
	r.rep.Daemon.Compose = v.Version
	r.pass(id, title, "Compose "+v.Version)
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ---- daemon ----

type dockerInfo struct {
	ID              string   `json:"ID"`
	CgroupVersion   string   `json:"CgroupVersion"`
	SecurityOptions []string `json:"SecurityOptions"`
	ServerErrors    []string `json:"ServerErrors"`
}

// securityOption reports whether the daemon lists name=<name>
// ("name=seccomp,profile=builtin" counts as seccomp).
func (i *dockerInfo) securityOption(name string) bool {
	for _, opt := range i.SecurityOptions {
		for _, kv := range strings.Split(opt, ",") {
			if kv == "name="+name {
				return true
			}
		}
	}
	return false
}

func (r *run) daemonReachable() {
	const id, title = "daemon.reachable", "daemon answers on the configured socket"
	if !r.need(id, title, "config.valid", "host.docker-cli", "host.docker-access") {
		return
	}
	out, err := r.docker("info", "--format", "{{json .}}")
	var info dockerInfo
	if out != nil {
		if jerr := json.Unmarshal(out, &info); jerr != nil && err == nil {
			err = fmt.Errorf("unexpected docker info output: %v", jerr)
		}
	}
	switch {
	case len(info.ServerErrors) > 0:
		r.fail(id, title, strings.Join(info.ServerErrors, "; "), "start Docker (sudo systemctl start docker) or fix docker.socket in config.json")
		return
	case err != nil:
		r.fail(id, title, oneLine(err), or(fixOf(err), "start Docker (sudo systemctl start docker) or fix docker.socket in config.json"))
		return
	case info.ID == "":
		r.fail(id, title, "docker info returned no daemon ID", "")
		return
	}
	r.info = &info
	r.rep.Daemon.ID = info.ID
	r.rep.Daemon.Socket = r.rep.Config.Docker.Socket
	r.pass(id, title, "daemon "+info.ID)
}

// controllerImage checks controller.image the way the guided init checks
// the image it is given: local, and passing the controller image contract
// (DESIGN.md, section 6). Without it, an ID typed into config.json by hand
// would never be checked.
func (r *run) controllerImage() {
	const id, title = "controller.image", "controller image is local and passes the image contract"
	if !r.need(id, title, "daemon.reachable") {
		return
	}
	rn, err := r.dockerRunner()
	if err != nil {
		r.fail(id, title, oneLine(err), fixOf(err))
		return
	}
	ref := r.rep.Config.Controller.Image
	got, err := refimage.Check(r.env.Ctx, rn, ref, r.env.GOARCH)
	const fix = "build or pull the image, or run warden build to build Warden's reference image"
	switch {
	case errors.Is(err, refimage.ErrNotLocal):
		r.fail(id, title, ref+" is not on this machine", fix)
		return
	case err != nil:
		r.fail(id, title, ref+": "+oneLine(err), fix)
		return
	}
	r.imageID = got
	detail := got
	if got != ref {
		detail = ref + " is " + got
	}
	r.pass(id, title, detail)
}

func (r *run) daemonMode() {
	const id, title = "daemon.mode", "rootful daemon (no rootless, no userns-remap)"
	if !r.need(id, title, "daemon.reachable") {
		return
	}
	for _, m := range []string{"rootless", "userns"} {
		if r.info.securityOption(m) {
			r.fail(id, title, "daemon runs with name="+m+": not supported in v1 (container UIDs no longer map to host UIDs)", "use Docker's default rootful daemon")
			return
		}
	}
	r.pass(id, title, "rootful")
}

func (r *run) daemonCgroup() {
	const id, title = "daemon.cgroup", "daemon uses cgroup v2"
	if !r.need(id, title, "daemon.reachable") {
		return
	}
	if r.info.CgroupVersion != "2" {
		r.fail(id, title, fmt.Sprintf("CgroupVersion is %q", r.info.CgroupVersion), "boot with the unified cgroup hierarchy and restart Docker")
		return
	}
	r.pass(id, title, "CgroupVersion 2")
}

func (r *run) daemonSeccomp() {
	const id, title = "daemon.seccomp", "seccomp available"
	if !r.need(id, title, "daemon.reachable") {
		return
	}
	if !r.info.securityOption("seccomp") {
		r.fail(id, title, "SecurityOptions has no name=seccomp", "use a Docker build with seccomp support")
		return
	}
	r.pass(id, title, "seccomp")
}

func (r *run) daemonAppArmor() {
	const id, title = "daemon.apparmor", "AppArmor available"
	if !r.need(id, title, "daemon.reachable") {
		return
	}
	if !r.info.securityOption("apparmor") {
		r.warn(id, title, "SecurityOptions has no name=apparmor: weaker isolation", "enable AppArmor on the host and restart Docker")
		return
	}
	r.pass(id, title, "apparmor")
}

type dockerVersion struct {
	Server *struct {
		Version    string `json:"Version"`
		Components []struct {
			Name    string `json:"Name"`
			Version string `json:"Version"`
		} `json:"Components"`
	} `json:"Server"`
}

var leadingVersion = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// ParseVersion reads the leading major.minor.patch of a version string
// ("2.40.3+ds1-0ubuntu1" → 2, 40, 3).
func ParseVersion(s string) ([3]int, bool) {
	m := leadingVersion.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		v[i] = n
	}
	return v, true
}

func less(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func (r *run) daemonVersion() {
	const id, title = "daemon.version", "Docker Engine version"
	if !r.need(id, title, "daemon.reachable") {
		return
	}
	out, err := r.docker("version", "--format", "{{json .}}")
	if err != nil {
		r.fail(id, title, oneLine(err), "")
		return
	}
	var dv dockerVersion
	if err := json.Unmarshal(out, &dv); err != nil || dv.Server == nil {
		r.fail(id, title, "unexpected docker version output", "")
		return
	}
	d := &r.rep.Daemon
	d.ServerVersion = dv.Server.Version
	for _, c := range dv.Server.Components {
		switch c.Name {
		case "runc":
			d.Runc = c.Version
		case "containerd":
			d.Containerd = c.Version
		}
	}
	v, ok := ParseVersion(d.ServerVersion)
	if !ok {
		r.fail(id, title, fmt.Sprintf("cannot parse engine version %q", d.ServerVersion), "")
		return
	}
	tested := "on the tested list"
	if !slices.Contains(TestedEngineVersions, d.ServerVersion) {
		tested = "not on the tested list (" + strings.Join(TestedEngineVersions, ", ") + ")"
	}
	detail := fmt.Sprintf("Engine %s, %s; runc %s, containerd %s", d.ServerVersion, tested, or(d.Runc, "unknown"), or(d.Containerd, "unknown"))
	if less(v, MinEngineVersion) {
		r.warn(id, title, detail+fmt.Sprintf("; older than %d.%d", MinEngineVersion[0], MinEngineVersion[1]), "upgrade Docker Engine")
		return
	}
	r.pass(id, title, detail)
}

func (r *run) daemonPin() {
	const id, title = "daemon.pin", "daemon matches the pin"
	if !r.need(id, title, "daemon.reachable") {
		return
	}
	st, err := state.Load(r.env.Dirs.StateFile())
	if errors.Is(err, fs.ErrNotExist) {
		r.fail(id, title, "no pinned daemon", "run warden init")
		return
	}
	if err != nil {
		r.fail(id, title, oneLine(err), "inspect "+paths.ShellQuote(r.env.Dirs.StateFile())+"; warden init re-pins after approval")
		return
	}
	cur := r.rep.Daemon
	if st.Daemon.ID != cur.ID || st.Daemon.Socket != cur.Socket {
		r.fail(id, title, fmt.Sprintf("daemon changed: pinned %s at %s, now %s at %s", st.Daemon.ID, st.Daemon.Socket, cur.ID, cur.Socket), "daemon changed; re-run init")
		return
	}
	r.pass(id, title, "pinned "+st.Daemon.ID)
}

// ---- declared ports ----

// hostPorts checks that every declared host port is free on 127.0.0.1:
// Warden listens on it and closes. A port that's taken passes only if
// this instance's own running proxy, by the container ID up recorded,
// publishes it there; another instance's fails, naming it.
// egressOpen warns while egress.allow_all is set: the next up starts the
// proxy without the allowlist check (docs/phase-1b.md, "Open egress").
func (r *run) egressOpen() {
	const id, title = "egress.open", "egress follows the allowlist"
	if !r.need(id, title, "config.valid") {
		return
	}
	if !r.rep.Config.Egress.AllowAll {
		r.pass(id, title, "egress.allow_all is off")
		return
	}
	r.warn(id, title, "EGRESS OPEN: egress.allow_all is set, so the agent can reach any public HTTPS host",
		"run warden egress reset to go back to the allowlist")
}

func (r *run) hostPorts() {
	const id, title = "host.ports", "declared host ports are free on 127.0.0.1"
	if !r.need(id, title, "config.valid") {
		return
	}
	ports := r.rep.Config.Controller.Ports
	if len(ports) == 0 {
		r.pass(id, title, "no ports declared")
		return
	}
	if r.env.HostListen == nil {
		r.fail(id, title, "cannot test the ports: no listener", "")
		return
	}
	var pub map[int]string
	self := r.env.Dirs.Instance
	var free, held, busy []string
	for _, p := range ports {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p.HostPort))
		ln, err := r.env.HostListen("tcp", addr)
		if err == nil {
			ln.Close()
			free = append(free, addr)
			continue
		}
		if pub == nil {
			var perr error
			if pub, perr = r.published(); perr != nil {
				r.fail(id, title, addr+" is in use, and Warden's own proxies can't be checked: "+oneLine(perr), "")
				return
			}
		}
		switch owner := pub[p.HostPort]; {
		case owner == self:
			held = append(held, addr)
			continue
		case owner != "":
			busy = append(busy, addr+" (published by instance "+owner+"'s proxy: a host port can be published by one instance only)")
			continue
		}
		busy = append(busy, addr+" ("+oneLine(err)+")")
	}
	if len(busy) > 0 {
		r.fail(id, title, "in use: "+strings.Join(busy, "; "),
			"stop what listens there, or choose another host_port in controller.ports")
		return
	}
	detail := ""
	if len(free) > 0 {
		detail = "free: " + strings.Join(free, ", ")
	}
	if len(held) > 0 {
		if detail != "" {
			detail += "; "
		}
		detail += "held by Warden's running proxy: " + strings.Join(held, ", ")
	}
	r.pass(id, title, detail)
}

// published returns the host ports each instance's running proxy (by the
// container ID up recorded) publishes on 127.0.0.1, with the instance's
// name. No running record: none.
func (r *run) published() (map[int]string, error) {
	out := map[int]string{}
	rs, err := r.runningInstances()
	if err != nil {
		return nil, err
	}
	for _, ri := range rs {
		if s := r.status["daemon.reachable"]; s != Pass {
			return nil, errors.New("the daemon isn't reachable")
		}
		ports, err := r.proxyPorts(ri.rec.ProxyID)
		if err != nil {
			return nil, err
		}
		for _, n := range ports {
			out[n] = ri.inst
		}
	}
	return out, nil
}

// proxyPorts returns the host ports a container publishes on 127.0.0.1.
func (r *run) proxyPorts(id string) ([]int, error) {
	var out []int
	b, err := r.docker("inspect", "--type", "container", "--format", "{{json .NetworkSettings.Ports}}", id)
	if err != nil {
		return nil, err
	}
	var bindings map[string][]struct {
		HostIP   string `json:"HostIp"`
		HostPort string `json:"HostPort"`
	}
	if err := json.Unmarshal(b, &bindings); err != nil {
		return nil, fmt.Errorf("unexpected docker inspect output: %v", err)
	}
	for _, bs := range bindings {
		for _, bd := range bs {
			if n, err := strconv.Atoi(bd.HostPort); err == nil && bd.HostIP == "127.0.0.1" {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// ---- shared mounts ----

type inspectedContainer struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
}

type inspectedVolume struct {
	Name    string            `json:"Name"`
	Options map[string]string `json:"Options"`
}

// bindDevice returns the host path a named volume binds, if its options
// say o=bind (among comma-separated o options) with a device.
func (v inspectedVolume) bindDevice() (string, bool) {
	dev := v.Options["device"]
	if dev == "" {
		return "", false
	}
	if slices.Contains(strings.Split(v.Options["o"], ","), "bind") {
		return dev, true
	}
	return "", false
}

func (r *run) sharedMounts() {
	const id, title = "host.shared-mounts", "no other container mounts the workspace or a Warden directory"
	if !r.need(id, title, "daemon.reachable", "workspace.valid") {
		return
	}
	fix := "remove that container (docker rm -f <name>) or recreate it without the mount"
	out, err := r.docker("ps", "-aq", "--no-trunc")
	if err != nil {
		r.fail(id, title, oneLine(err), "")
		return
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		r.pass(id, title, "no containers")
		return
	}
	out, err = r.docker(append([]string{"inspect", "--type", "container"}, ids...)...)
	if err != nil {
		r.fail(id, title, oneLine(err), "re-run the check")
		return
	}
	var containers []inspectedContainer
	if err := json.Unmarshal(out, &containers); err != nil {
		r.fail(id, title, "unexpected docker inspect output: "+err.Error(), "")
		return
	}
	var volNames []string
	for _, c := range containers {
		for _, m := range c.Mounts {
			if m.Type == "volume" && m.Name != "" && !slices.Contains(volNames, m.Name) {
				volNames = append(volNames, m.Name)
			}
		}
	}
	volumes := map[string]inspectedVolume{}
	if len(volNames) > 0 {
		out, err = r.docker(append([]string{"volume", "inspect"}, volNames...)...)
		if err != nil {
			r.fail(id, title, oneLine(err), "re-run the check")
			return
		}
		var vs []inspectedVolume
		if err := json.Unmarshal(out, &vs); err != nil {
			r.fail(id, title, "unexpected docker volume inspect output: "+err.Error(), "")
			return
		}
		for _, v := range vs {
			volumes[v.Name] = v
		}
	}

	// Warden's own containers, by the full IDs up recorded (never by name or
	// label), may have exactly the mounts Warden gives them; anything else
	// on them is a finding like on any container.
	own := r.ownContainers()
	var ownSeen []string
	protected := append([]string{r.rep.Workspace}, r.wardenDirs()...)
	var findings []string
	for _, c := range containers {
		name := strings.TrimPrefix(c.Name, "/")
		for _, m := range c.Mounts {
			if role, ok := own[c.ID]; ok && r.ownMount(role, m.Type, m.Source, m.Destination) {
				if !slices.Contains(ownSeen, role.name) {
					ownSeen = append(ownSeen, role.name)
				}
				continue
			}
			src, what := "", ""
			switch m.Type {
			case "bind":
				src, what = m.Source, "bind mount"
			case "volume":
				v, ok := volumes[m.Name]
				if !ok {
					r.fail(id, title, fmt.Sprintf("container %s: volume %q was not inspected", name, m.Name), "re-run the check")
					return
				}
				dev, ok := v.bindDevice()
				if !ok {
					continue
				}
				src, what = dev, "volume "+m.Name+" (o=bind)"
			default:
				continue
			}
			if !filepath.IsAbs(src) {
				r.fail(id, title, fmt.Sprintf("container %s: %s has a non-absolute source %q", name, what, src), fix)
				return
			}
			for _, p := range protected {
				rel, _, formP, err := mounts.Overlap(src, p)
				if err != nil {
					r.fail(id, title, fmt.Sprintf("container %s: cannot resolve %s: %v", name, src, err), "")
					return
				}
				if rel != "" {
					findings = append(findings, fmt.Sprintf("container %s (%s): %s %s -> %s %s %s",
						name, short(c.ID), what, src, m.Destination, rel, formP))
					break
				}
			}
		}
	}
	if len(findings) > 0 {
		r.fail(id, title, strings.Join(findings, "; "), fix)
		return
	}
	detail := inspected(len(containers))
	if len(ownSeen) > 0 {
		detail += "; Warden's own mounts allowed on " + strings.Join(ownSeen, ", ") + " (by the container IDs up recorded)"
	}
	r.pass(id, title, detail)
}

// ownRole is what one of Warden's own containers is: an instance's proxy or
// controller.
type ownRole struct {
	name       string // its container name
	inst       string
	workspace  string // the instance's resolved workspace; "" if unknown
	controller bool
}

// ownContainers maps the container IDs up recorded, for every instance
// with a running record, to their roles. A record that can't be read means
// nothing is Warden's: every mount is then judged like any container's
// (fail closed).
func (r *run) ownContainers() map[string]ownRole {
	rs, err := r.runningInstances()
	if err != nil {
		return nil
	}
	out := map[string]ownRole{}
	for _, ri := range rs {
		out[ri.rec.ProxyID] = ownRole{name: ri.names.Proxy, inst: ri.inst, workspace: ri.workspace}
		out[ri.rec.ControllerID] = ownRole{name: ri.names.Controller, inst: ri.inst, workspace: ri.workspace, controller: true}
	}
	return out
}

var binCopy = regexp.MustCompile(`^warden-[0-9a-f]{64}$`)

// ownMount reports whether a mount is exactly one Warden gives the
// container with that role: a controller its own instance's workspace and
// agent home, a proxy a verified binary copy.
func (r *run) ownMount(role ownRole, typ, src, dst string) bool {
	if typ != "bind" {
		return false
	}
	if role.controller {
		home, err := r.env.Dirs.AgentHome(role.inst)
		return (role.workspace != "" && src == role.workspace && dst == controller.WorkspaceTarget) ||
			(err == nil && src == home && dst == controller.HomeTarget)
	}
	return dst == controller.BinaryTarget && filepath.Dir(src) == r.env.Dirs.BinDir() && binCopy.MatchString(filepath.Base(src))
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func inspected(n int) string {
	if n == 1 {
		return "1 container inspected"
	}
	return fmt.Sprintf("%d containers inspected", n)
}

// withoutFix removes " (fix: <fix>)" from msg, where an error that carries
// its fix put it, so output that prints the fix on its own line doesn't
// repeat it.
func withoutFix(msg, fix string) string {
	if fix == "" {
		return msg
	}
	return strings.Replace(msg, " (fix: "+fix+")", "", 1)
}

// claudeVersion is an update notice, never a failure (docs/phase-1.md,
// controller.claude-version): when controller.image is the recorded
// reference build, it warns if the configured channel has a newer Claude
// Code than the build installed, or if the lookup fails. It says nothing
// about the sandbox. It looks up the version only for the recorded build:
// for any other image it uses no network.
func (r *run) claudeVersion() {
	const id, title = "controller.claude-version", "Claude Code in the controller image is the newest of its channel"
	const fix = "run warden build, then warden up"
	if r.imageID == "" {
		r.pass(id, title, "not checked: controller.image did not pass")
		return
	}
	rec, err := refimage.LoadRecord(r.env.Dirs.InstanceStateDir())
	if err != nil {
		r.warn(id, title, "not checked: "+oneLine(err), "")
		return
	}
	if rec == nil || rec.ImageID != r.imageID {
		r.pass(id, title, "not Warden's reference build; not checked")
		return
	}
	channel := r.rep.Config.Controller.Channel()
	if rec.ClaudeChannel != channel {
		r.warn(id, title, fmt.Sprintf("the image has Claude Code %s from the %s channel; claude_channel is %s", rec.ClaudeVersion, rec.ClaudeChannel, channel), fix)
		return
	}
	lookup := r.env.ClaudeLatest
	if lookup == nil {
		lookup = func(context.Context, string) (string, error) { return "", errors.New("no lookup") }
	}
	latest, err := lookup(r.env.Ctx, channel)
	if err == nil && !claudever.Valid(latest) {
		err = fmt.Errorf("%q is not a Claude Code version", latest)
	}
	if err != nil {
		r.warn(id, title, "couldn't check for a newer Claude Code: "+oneLine(err), "")
		return
	}
	newer, err := claudever.Newer(latest, rec.ClaudeVersion)
	if err != nil {
		r.warn(id, title, "couldn't check for a newer Claude Code: "+oneLine(err), "")
		return
	}
	if newer {
		r.warn(id, title, fmt.Sprintf("Claude Code %s (%s) is available; the image has %s", latest, channel, rec.ClaudeVersion), fix)
		return
	}
	r.pass(id, title, fmt.Sprintf("Claude Code %s (%s), up to date", rec.ClaudeVersion, channel))
}
