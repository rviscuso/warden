package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rviscuso/warden/images"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rviscuso/warden/internal/compose"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/hardening"
	"github.com/rviscuso/warden/internal/mounts"
	"github.com/rviscuso/warden/internal/paths"
	"github.com/rviscuso/warden/internal/state"
	"github.com/rviscuso/warden/internal/termsafe"
	"github.com/rviscuso/warden/internal/wardenbin"
)

// Timing. Variables so tests can shorten the polls; the CLI never changes
// them.
var (
	ComposeTimeout = 5 * time.Minute
	ChildWait      = 10 * time.Second // for the container's main process to appear
	ChildPoll      = 200 * time.Millisecond
)

// Env is everything up, down, status and logs touch.
type Env struct {
	Ctx            context.Context
	Dirs           paths.Dirs
	Home           string
	UID, GID       int
	GOARCH         string
	Root           string // the host's filesystem root, for /proc: "/" in production
	DockerPaths    []string
	NewRunner      func(docker.Options) (docker.Runner, error)
	SystemDirs     []string // nil: mounts.DefaultSystemDirs
	Executable     func() (string, error)
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Now            func() time.Time
	Sleep          func(time.Duration)
	// StdoutTerminal: Stdout is a terminal, so a link may be an OSC 8
	// hyperlink.
	StdoutTerminal bool
	// StdinTerminal: Stdin is a terminal, so up may ask to sign in.
	StdinTerminal bool
	// Interruptible returns a context that SIGINT or SIGTERM cancels. up uses
	// it from the apply on, in place of Ctx, so an interrupt stops what was
	// started instead of leaving it running unverified. nil: Ctx throughout.
	Interruptible func() (context.Context, context.CancelFunc)
}

// Error is a failure with the exact fix for the user, if there is one.
type Error struct {
	Problem, Fix string
}

func (e *Error) Error() string { return e.Problem }

func fail(fix, format string, a ...any) error {
	return &Error{Problem: fmt.Sprintf(format, a...), Fix: fix}
}

// Fix returns err's fix, if it carries one.
func Fix(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Fix
	}
	var de *paths.DirError
	if errors.As(err, &de) {
		return de.Fix
	}
	var we *wardenbin.Error
	if errors.As(err, &we) {
		return we.Fix
	}
	return ""
}

// session is an opened Warden: config, state and a runner for the pinned
// daemon, with the pin checked.
type session struct {
	env   Env
	cfg   *config.Config
	st    *state.State
	names Names             // the instance's Docker names
	ctrl  *state.Controller // the instance's controller record; nil: none
	r     docker.Runner
}

const runInit = "run warden init"

// open loads the instance's config and controller record, and the state,
// and checks the daemon pin. Every command here starts with it: a
// different daemon's containers mean nothing.
//
// needConfig is true for up, which builds the sandbox from the config. down,
// status and logs work from state alone (the pinned socket and the recorded
// containers), so a config that doesn't load must not stop them: a typo in
// the config would otherwise leave no way to stop the sandbox with Warden.
// They say so on stderr and go on with session.cfg nil. A config that does
// load is still held to the pin: its socket must be the pinned one.
func open(env Env, needConfig bool) (*session, error) {
	names, err := NamesFor(env.Dirs.Instance)
	if err != nil {
		return nil, fmt.Errorf("no instance chosen: %w", err)
	}
	if err := checkDirs(env, env.Dirs.InstanceStateDir()); err != nil {
		return nil, err
	}
	cfgFile := env.Dirs.ConfigFile()
	cfg, err := config.Load(cfgFile)
	if err != nil {
		if needConfig {
			return nil, fail("edit "+paths.ShellQuote(cfgFile)+", then run warden check", "%v", err)
		}
		cfg = nil
		fmt.Fprintf(env.Stderr, "note: %s could not be loaded (%s); using the pinned daemon from Warden's state\n", cfgFile, firstLine(err))
	}
	ctrl, err := state.LoadController(env.Dirs.ControllerFile())
	if err != nil {
		return nil, fail("inspect "+paths.ShellQuote(env.Dirs.ControllerFile()), "%v", err)
	}
	s, err := openPinned(env, cfg)
	if err != nil {
		return nil, err
	}
	s.names, s.ctrl = names, ctrl
	return s, nil
}

// checkDirs requires Warden's directories, and extra, to exist as private
// directories of the user.
func checkDirs(env Env, extra ...string) error {
	for _, d := range append([]string{env.Dirs.Config, env.Dirs.State, env.Dirs.Share}, extra...) { // docker-config: the runner's
		if err := paths.CheckDir(d, env.UID); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fail(runInit, "%s does not exist", d)
			}
			return err
		}
	}
	return nil
}

// openPinned loads the state and checks the daemon pin, with no instance:
// what warden list needs. cfg, if not nil, must name the pinned socket.
func openPinned(env Env, cfg *config.Config) (*session, error) {
	if env.Ctx == nil {
		env.Ctx = context.Background()
	}
	st, err := state.Load(env.Dirs.StateFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fail(runInit, "no pinned daemon")
	}
	if err != nil {
		return nil, fail("inspect "+paths.ShellQuote(env.Dirs.StateFile())+"; warden init re-pins after approval", "%v", err)
	}
	if cfg != nil && cfg.Docker.Socket != st.Daemon.Socket {
		return nil, fail("daemon changed; re-run init",
			"docker.socket %s is not the pinned socket %s", cfg.Docker.Socket, st.Daemon.Socket)
	}
	bin, err := docker.FindBinary(env.DockerPaths)
	if err != nil {
		return nil, err
	}
	r, err := env.NewRunner(docker.Options{
		Binary: bin, Socket: st.Daemon.Socket, Home: env.Home, StateDir: env.Dirs.State, UID: env.UID,
	})
	if err != nil {
		return nil, err
	}
	s := &session{env: env, cfg: cfg, st: st, r: r}
	out, err := s.docker(env.Ctx, "info", "--format", "{{json .}}")
	if err != nil {
		return nil, fail("make sure Docker is running, then try again", "daemon not reachable: %v", err)
	}
	var info struct{ ID string }
	if err := json.Unmarshal(out, &info); err != nil || info.ID == "" {
		return nil, fail("", "unexpected docker info output")
	}
	if info.ID != st.Daemon.ID {
		return nil, fail("daemon changed; re-run init", "daemon changed: pinned %s, now %s", st.Daemon.ID, info.ID)
	}
	return s, nil
}

// docker runs one docker command; a non-zero exit is an error with stderr.
func (s *session) docker(ctx context.Context, args ...string) ([]byte, error) {
	out, errOut, code, err := s.r.Run(ctx, args, nil)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		msg := strings.TrimSpace(string(errOut))
		if msg == "" {
			msg = strings.TrimSpace(string(out))
		}
		return out, fmt.Errorf("docker %s exited %d: %s", strings.Join(firstArgs(args, 2), " "), code, msg)
	}
	return out, nil
}

// firstLine is the first line of err: a config can fail many rules at once.
func firstLine(err error) string {
	line, _, more := strings.Cut(err.Error(), "\n")
	if more {
		line += "; …"
	}
	return line
}

func firstArgs(a []string, n int) []string {
	if len(a) > n {
		return a[:n]
	}
	return a
}

// saveController writes the instance's controller record.
func (s *session) saveController() error {
	return state.SaveController(s.env.Dirs.ControllerFile(), s.ctrl)
}

// ensurePrivateDir creates dir (0700) if missing, and requires it to be a
// private directory of uid. Never repairs an existing one.
func ensurePrivateDir(dir string, uid int) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return paths.CheckDir(dir, uid)
}

// writeAtomic writes data to path with mode 0600: temp file, sync, rename.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// confirmed reads one line and accepts exactly "y" (surrounding spaces
// ignored). EOF or anything else is a no.
func confirmed(r io.Reader) bool {
	// One byte at a time: a buffered reader would take the answers to
	// later questions with it.
	var line []byte
	b := make([]byte, 1)
	for len(line) < 256 {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		if err != nil {
			break
		}
	}
	return strings.TrimSpace(string(line)) == "y"
}

// ComposeFile is where up writes the applied compose file.
func ComposeFile(d paths.Dirs) string { return filepath.Join(d.ComposeDir(), "warden.json") }

// Up generates the compose file, shows it with a diff against the last
// applied one, and on "y" starts the proxy and the controller, verifies
// them, and reports the session (and its link, if the log shows one).
func Up(env Env) error {
	s, err := open(env, true)
	if err != nil {
		return err
	}
	if c := s.ctrl; c != nil && c.Incident != "" {
		return fail("inspect the stopped containers (docker inspect "+s.names.Proxy+" "+s.names.Controller+") and "+c.Incident+", then run warden down",
			"a post-start verification failed; its stopped containers are kept as evidence")
	}
	env, cfg := s.env, s.cfg
	p, mptcp, err := s.prepare()
	if err != nil {
		return err
	}
	if err := s.requireLogin(p, mptcp); err != nil {
		return err
	}
	f, err := Project(p)
	if err != nil {
		return err
	}
	b, err := compose.Render(f, compose.Policy{UID: env.UID, GID: env.GID, Socket: cfg.Docker.Socket, MPTCP: mptcp,
		Ports: cfg.Controller.Ports, PortService: "proxy"})
	if err != nil {
		return err
	}

	file := ComposeFile(env.Dirs)
	// Approval (changed after the first live runs): the whole file is never
	// printed, and up asks only when the sandbox differs from the one last
	// applied, showing just that diff. The first up, and an up with
	// nothing changed, apply without a question.
	prev := ""
	if s.ctrl != nil {
		prev = s.ctrl.AppliedCompose
	}
	changed := prev != "" && prev != string(b)
	switch {
	case prev == "":
		fmt.Fprintf(env.Stdout, "First up: applying %s.\n", file)
	case !changed:
		fmt.Fprintf(env.Stdout, "No changes since the last up (%s).\n", file)
	default:
		fmt.Fprintf(env.Stdout, "The sandbox changed since the last up (%s):\n\n%s\n", file, Diff([]byte(prev), b))
	}
	if cfg.Egress.AllowAll {
		fmt.Fprintf(env.Stderr, "\n%s\n\n", OpenWarning)
	}
	if changed {
		fmt.Fprint(env.Stderr, "Apply? [y/N] ")
		if !confirmed(env.Stdin) {
			return fail("", "nothing applied")
		}
	}

	// From here on up makes things in Docker, so an interrupt is handled
	// rather than left to kill warden: before verification it stops what was
	// started (abort). Not earlier: a read from the terminal can't be
	// canceled, and at the prompt there is nothing to stop.
	if env.Interruptible != nil {
		ictx, stop := env.Interruptible()
		defer stop()
		env.Ctx, s.env.Ctx = ictx, ictx
	}

	if err := ensurePrivateDir(env.Dirs.ComposeDir(), env.UID); err != nil {
		return err
	}
	if err := writeAtomic(file, b); err != nil {
		return fmt.Errorf("write %s: %w", file, err)
	}
	ctx, cancel := context.WithTimeout(env.Ctx, ComposeTimeout)
	defer cancel()
	// From here until verification has run, a failure must not leave what
	// up -d started running: abort stops it (fail closed). up -d itself can
	// fail part-way, with the proxy up and the controller not.
	if _, err := s.docker(ctx, "compose", "-p", s.names.Project, "-f", file, "up", "-d"); err != nil {
		return s.abort(file, err)
	}
	ids, err := s.containerIDs()
	if err != nil {
		return s.abort(file, err)
	}
	c := &state.Controller{AppliedCompose: string(b), AppliedAt: env.Now().UTC(), ProxyID: ids[0], ControllerID: ids[1]}
	s.ctrl = c
	if err := s.saveController(); err != nil {
		return s.abort(file, err)
	}

	for _, name := range []string{s.names.Proxy, s.names.Controller} {
		if verr := s.verify(name); verr != nil {
			if env.Ctx.Err() != nil {
				// The docker calls failed because of the interrupt: nothing was
				// found wrong, so this is no incident. Still unverified: stop.
				return s.abort(file, errors.New("interrupted during verification"))
			}
			return s.incident(ctx, file, verr)
		}
	}
	fmt.Fprintf(env.Stdout, "Verified %s and %s: your UID and GID, no capabilities, no new privileges.\n", s.names.Proxy, s.names.Controller)
	ports, err := appliedPorts(c.AppliedCompose)
	if err != nil {
		return err
	}
	printPorts(env.Stdout, ports)

	return s.reportSession(file, cfg.Controller.RemoteControlName)
}

// abort handles a failure after up -d was invoked and before verification
// ran: it stops the project's containers at once, so nothing Warden
// started keeps running unverified, and says what to do next. It is not an
// incident (nothing was found wrong with a container), so no evidence file
// is written and state records nothing; the stopped containers stay until
// warden down, like after an incident.
//
// The stop gets its own time budget: the caller's may be spent (up -d can
// fail by timing out) or canceled.
func (s *session) abort(file string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.env.Ctx), ComposeTimeout)
	defer cancel()
	fmt.Fprintf(s.env.Stderr, "%v\nStopping what was started: it has not been verified.\n", cause)
	if _, err := s.docker(ctx, "compose", "-p", s.names.Project, "-f", file, "stop", "-t", "0"); err != nil {
		return fail("stop them yourself: docker compose -p "+s.names.Project+" stop -t 0; then run warden down",
			"up failed before verification (%v), and stopping what it started failed too: %v", cause, err)
	}
	return fail("run warden down to remove the stopped containers, then warden up again",
		"up failed before verification: %v; what it started was stopped", cause)
}

// prepare is what up and warden login need before anything is shown: the
// workspace through mount validation again, the verified binary copy, the
// agent home, the host's MPTCP status, and from them the project's
// parameters.
func (s *session) prepare() (Params, hardening.MPTCP, error) {
	env, cfg := s.env, s.cfg
	exe, err := env.Executable()
	if err != nil {
		return Params{}, 0, fmt.Errorf("cannot find the running warden binary: %w", err)
	}
	ws, err := mounts.ValidateWorkspace(cfg.Controller.Workspace, mounts.Policy{
		UID: env.UID, Home: env.Home, WardenDirs: []string{env.Dirs.Config, env.Dirs.State, env.Dirs.Share},
		Socket: cfg.Docker.Socket, Binary: exe, SystemDirs: env.SystemDirs,
	})
	if err != nil {
		return Params{}, 0, fail("point controller.workspace at the repository directory itself, owned by you", "workspace: %v", err)
	}
	bin, err := wardenbin.Find(exe, env.Dirs.BinDir(), env.UID, env.GOARCH)
	if err != nil {
		return Params{}, 0, err
	}
	home, err := agentHome(env.Dirs, env.UID)
	if err != nil {
		return Params{}, 0, err
	}
	mptcp, err := hardening.HostMPTCP(env.Root)
	if err != nil {
		return Params{}, 0, err
	}
	res := cfg.Controller.Resources
	return Params{
		Names: s.names, UID: env.UID, GID: env.GID,
		RuntimeImage: images.RuntimeImage, Binary: bin, Allow: cfg.Egress.Allow,
		Image: cfg.Controller.Image, Workspace: ws, AgentHome: home,
		RemoteControlName: cfg.Controller.RemoteControlName,
		MaxSessions:       cfg.Controller.Sessions(),
		Resources:         hardening.Resources{MemoryMB: res.MemoryMB, CPUs: res.CPUs, Pids: res.PIDs},
		Host:              hardening.Host{MPTCP: mptcp},
		Ports:             cfg.Controller.Ports,
		AllowAll:          cfg.Egress.AllowAll,
	}, mptcp, nil
}

// agentHome creates <share>/agents/<instance> (and agents/), 0700, or
// requires the existing ones to be private directories of uid.
func agentHome(d paths.Dirs, uid int) (string, error) {
	home, err := d.AgentHome(d.Instance)
	if err != nil {
		return "", err
	}
	for _, dir := range []string{d.AgentsDir(), home} {
		if err := ensurePrivateDir(dir, uid); err != nil {
			return "", err
		}
	}
	return home, nil
}

var fullID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// containerIDs returns the proxy's and the controller's full IDs.
func (s *session) containerIDs() ([2]string, error) {
	out, err := s.docker(s.env.Ctx, "inspect", "--type", "container", "--format", "{{.Id}}", s.names.Proxy, s.names.Controller)
	if err != nil {
		return [2]string{}, err
	}
	f := strings.Fields(string(out))
	if len(f) != 2 || !fullID.MatchString(f[0]) || !fullID.MatchString(f[1]) {
		return [2]string{}, fmt.Errorf("unexpected container IDs from docker inspect: %q", out)
	}
	return [2]string{f[0], f[1]}, nil
}

// running returns whether name is running and its main PID (docker-init).
func (s *session) running(name string) (bool, int, error) {
	out, err := s.docker(s.env.Ctx, "inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Pid}}", name)
	if err != nil {
		return false, 0, err
	}
	f := strings.Fields(string(out))
	if len(f) != 2 || (f[0] != "true" && f[0] != "false") {
		return false, 0, fmt.Errorf("unexpected docker inspect output for %s: %q", name, out)
	}
	pid, err := strconv.Atoi(f[1])
	if err != nil || pid < 0 {
		return false, 0, fmt.Errorf("unexpected PID for %s: %q", name, f[1])
	}
	return f[0] == "true", pid, nil
}

// verify is post-start verification for one container: its init and main
// process, read from the host's /proc, waiting up to ChildWait for the
// main process to appear.
func (s *session) verify(name string) error {
	var last error
	for i := 0; i <= int(ChildWait/ChildPoll); i++ {
		if i > 0 {
			s.env.Sleep(ChildPoll)
		}
		up, pid, err := s.running(name)
		if err != nil {
			return &VerifyError{name, []string{err.Error()}}
		}
		if !up || pid == 0 {
			return &VerifyError{name, []string{"not running"}}
		}
		done, err := verifyProcesses(s.env.Root, name, pid, s.env.UID, s.env.GID)
		if done {
			return err
		}
		last = err
	}
	return last
}

// Down stops and removes Warden's containers and networks, never volumes.
func Down(env Env) error {
	s, err := open(env, false)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.env.Ctx, ComposeTimeout)
	defer cancel()
	if _, err := s.docker(ctx, "compose", "-p", s.names.Project, "down"); err != nil {
		return err
	}
	if c := s.ctrl; c != nil {
		c.ProxyID, c.ControllerID = "", ""
		c.Incident = ""
		if err := s.saveController(); err != nil {
			return err
		}
	}
	fmt.Fprintf(env.Stdout, "Stopped and removed %s and %s. The agent home and the workspace are kept.\n", s.names.Proxy, s.names.Controller)
	return nil
}

// ContainerStatus is one container in status output.
type ContainerStatus struct {
	Name      string `json:"name"`
	State     string `json:"state"` // docker's .State.Status, or "not found"
	Image     string `json:"image,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
	ID        string `json:"id,omitempty"`
	Recorded  bool   `json:"started_by_warden"` // the ID is the one up recorded
}

// StatusReport is status's output.
type StatusReport struct {
	Daemon struct {
		ID     string `json:"id"`
		Socket string `json:"socket"`
	} `json:"daemon"`
	Containers []ContainerStatus `json:"containers"`
	Incident   string            `json:"incident,omitempty"` // evidence of a failed verification
	// Ports are the declared ports, while the proxy up started runs.
	Ports []PortURL `json:"ports,omitempty"`
	// EgressOpen: the running proxy was started with --allow-all.
	EgressOpen bool `json:"egress_open,omitempty"`
	// SessionLink is the start session's link, read from the log as up
	// reads it, while the controller up started runs with no incident.
	SessionLink string `json:"session_link,omitempty"`
}

// Status reports the pin and both containers.
func Status(env Env, jsonOut bool) error {
	s, err := open(env, false)
	if err != nil {
		return err
	}
	var rep StatusReport
	rep.Daemon.ID, rep.Daemon.Socket = s.st.Daemon.ID, s.st.Daemon.Socket
	c := s.ctrl
	if c != nil {
		rep.Incident = c.Incident
	}
	for _, name := range []string{s.names.Proxy, s.names.Controller} {
		cs, err := s.inspect(name)
		if err != nil {
			return err
		}
		if c != nil && cs.ID != "" {
			cs.Recorded = (name == s.names.Proxy && cs.ID == c.ProxyID) || (name == s.names.Controller && cs.ID == c.ControllerID)
		}
		rep.Containers = append(rep.Containers, cs)
	}
	if c != nil && len(rep.Containers) == 2 && rep.Containers[0].Recorded && rep.Containers[0].State == "running" {
		if rep.Ports, err = appliedPorts(c.AppliedCompose); err != nil {
			return err
		}
		if rep.EgressOpen, err = appliedAllowAll(c.AppliedCompose); err != nil {
			return err
		}
	}
	sessionUp := len(rep.Containers) == 2 && rep.Containers[1].Recorded && rep.Containers[1].State == "running" && rep.Incident == ""
	if sessionUp {
		rep.SessionLink = s.sessionLink()
	}
	if jsonOut {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	if rep.EgressOpen {
		fmt.Fprintf(env.Stdout, "%s\n\n", OpenStatus)
	}
	fmt.Fprintf(env.Stdout, "Daemon: %s at %s (matches the pin)\n\n", rep.Daemon.ID, rep.Daemon.Socket)
	for _, cs := range rep.Containers {
		if cs.State == "not found" {
			fmt.Fprintf(env.Stdout, "%s: not found\n", cs.Name)
			continue
		}
		who := "started by Warden"
		if !cs.Recorded {
			who = "NOT started by Warden: its ID isn't the one up recorded"
		}
		fmt.Fprintf(env.Stdout, "%s: %s, started %s, image %s, ID %s (%s)\n", cs.Name, cs.State, cs.StartedAt, cs.Image, cs.ID[:12], who)
	}
	if len(rep.Ports) > 0 {
		fmt.Fprintln(env.Stdout)
		printPorts(env.Stdout, rep.Ports)
	}
	if rep.Incident != "" {
		fmt.Fprintf(env.Stdout, "\nIncident: a post-start verification failed; the stopped containers are kept. Evidence: %s\nInspect them, then run warden down.\n", rep.Incident)
	}
	if sessionUp {
		name := ""
		if s.cfg != nil {
			name = s.cfg.Controller.RemoteControlName
		}
		fmt.Fprintln(env.Stdout)
		sessionLine(env.Stdout, name)
		printSessionLink(env.Stdout, rep.SessionLink, env.StdoutTerminal)
	}
	return nil
}

func (s *session) inspect(name string) (ContainerStatus, error) {
	out, errOut, code, err := s.r.Run(s.env.Ctx, []string{"inspect", "--type", "container", name}, nil)
	if err != nil {
		return ContainerStatus{}, err
	}
	if code != 0 {
		if strings.Contains(string(errOut), "No such container") {
			return ContainerStatus{Name: name, State: "not found"}, nil
		}
		return ContainerStatus{}, fmt.Errorf("docker inspect %s exited %d: %s", name, code, strings.TrimSpace(string(errOut)))
	}
	var got []struct {
		ID     string `json:"Id"`
		Config struct{ Image string }
		State  struct{ Status, StartedAt string }
	}
	if err := json.Unmarshal(out, &got); err != nil || len(got) != 1 || !fullID.MatchString(got[0].ID) {
		return ContainerStatus{}, fmt.Errorf("unexpected docker inspect output for %s", name)
	}
	g := got[0]
	return ContainerStatus{Name: name, State: g.State.Status, Image: g.Config.Image, StartedAt: g.State.StartedAt, ID: g.ID}, nil
}

// Logs prints the last n lines of the proxy's or the controller's log.
func Logs(env Env, which string, n int) error {
	if (which != "proxy" && which != "controller") || n <= 0 {
		return fmt.Errorf("logs: bad arguments %q %d", which, n)
	}
	s, err := open(env, false)
	if err != nil {
		return err
	}
	name := map[string]string{"proxy": s.names.Proxy, "controller": s.names.Controller}[which]
	out, errOut, code, err := s.r.Run(s.env.Ctx, []string{"logs", "--tail", strconv.Itoa(n), name}, nil)
	if err != nil {
		return err
	}
	// A container's log is untrusted output on its way to the user's
	// terminal (DESIGN.md, section 2). The controller's can carry escape
	// sequences the agent printed: they are removed whole first, so what termsafe then drops
	// is only what was left over, not the ESC of every colour code.
	text := string(out)
	if name == s.names.Controller {
		text = StripTerminal(strings.ReplaceAll(text, "\r\n", "\n")) // as from a terminal: CR LF
	}
	io.WriteString(env.Stdout, termsafe.String(text))
	io.WriteString(env.Stderr, termsafe.String(string(errOut)))
	if code != 0 {
		return fail("", "docker logs %s exited %d", name, code)
	}
	return nil
}

// incident handles a failed post-start verification, a security event:
// stop both containers at once (the agent stops running), keep them, save
// docker inspect of both as evidence, record the incident so up refuses
// until down, and report.
func (s *session) incident(ctx context.Context, file string, verr error) error {
	env, c := s.env, s.ctrl
	fmt.Fprintf(env.Stderr, "%v\nStopping both containers now; they are kept for inspection.\n", verr)
	_, stopErr := s.docker(ctx, "compose", "-p", s.names.Project, "-f", file, "stop", "-t", "0")

	now := env.Now().UTC()
	evidence := struct {
		Time       time.Time       `json:"time"`
		Problem    string          `json:"problem"`
		StopError  string          `json:"stop_error,omitempty"`
		Inspect    json.RawMessage `json:"inspect,omitempty"`
		InspectErr string          `json:"inspect_error,omitempty"`
	}{Time: now, Problem: verr.Error()}
	if stopErr != nil {
		evidence.StopError = stopErr.Error()
	}
	if out, err := s.docker(ctx, "inspect", "--type", "container", s.names.Proxy, s.names.Controller); err != nil {
		evidence.InspectErr = err.Error()
	} else if json.Valid(out) {
		evidence.Inspect = out
	} else {
		evidence.InspectErr = "docker inspect printed invalid JSON"
	}
	if err := ensurePrivateDir(env.Dirs.IncidentsDir(), env.UID); err != nil {
		return fmt.Errorf("%v; and the evidence couldn't be saved: %w", verr, err)
	}
	path := filepath.Join(env.Dirs.IncidentsDir(), now.Format("20060102T150405.000000000Z")+".json")
	data, err := json.MarshalIndent(evidence, "", "  ")
	if err == nil {
		err = writeAtomic(path, append(data, '\n'))
	}
	if err != nil {
		return fmt.Errorf("%v; and the evidence couldn't be saved: %w", verr, err)
	}
	c.Incident = path
	if err := s.saveController(); err != nil {
		return err
	}
	fmt.Fprintf(env.Stderr, "Evidence: %s\n", path)
	if stopErr != nil {
		return fail("stop them yourself: docker compose -p "+s.names.Project+" stop -t 0; then inspect them and "+path+", then run warden down",
			"%v; and stopping failed: %v", verr, stopErr)
	}
	return fail("inspect the stopped containers (docker inspect "+s.names.Proxy+" "+s.names.Controller+") and "+path+", then run warden down",
		"%v", verr)
}
