package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/rviscuso/warden/internal/compose"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/hardening"
	"github.com/rviscuso/warden/internal/termsafe"
)

// Names of warden login's project (docs/phase-1.md, "Signing in"). They
// differ from up's, so a stopped warden-proxy left by a failed up never
// collides with the sign-in proxy.
const (
	LoginProjectName = "warden-login"
	LoginProxyName   = "warden-login-proxy"
	LoginName        = "warden-login"
	LoginService     = "login"
	LoginSandboxNet  = "warden-login-sandbox"
	LoginEgressNet   = "warden-login-egress"
)

// SignInPrompt is printed before Claude Code asks its two questions.
const SignInPrompt = "Answer Claude Code's questions with y. When it shows a link, press Ctrl-C."

// LoginComposeFile is where warden login's compose file is written: the
// sign-in container has the user's terminal, so the file can't come on
// stdin as the canary's does.
func LoginComposeFile(stateDir string) string {
	return filepath.Join(stateDir, "compose", LoginProjectName+".json")
}

// LoginProject builds warden login's compose project from up's parameters:
// its own networks, its own proxy from ProxyService (the same allowlist,
// nothing forwarded or published), and the login service with the
// controller's image, mounts, environment (pointed at this proxy) and
// hardening, plus a terminal. Each command runs with compose run; the
// default command only checks the login.
func LoginProject(p Params) (compose.File, error) {
	for name, path := range map[string]string{"workspace": p.Workspace, "agent home": p.AgentHome, "binary": p.Binary} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return compose.File{}, fmt.Errorf("controller: %s %q must be an absolute, clean path", name, path)
		}
	}
	proxy, err := ProxyService(ProxyParams{
		UID: p.UID, GID: p.GID, ContainerName: LoginProxyName,
		RuntimeImage: p.RuntimeImage, Binary: p.Binary, Allow: p.Allow, Host: p.Host,
		AllowAll: p.AllowAll,
	})
	if err != nil {
		return compose.File{}, err
	}
	h, err := hardening.Settings(p.UID, p.GID, p.Resources, p.Host)
	if err != nil {
		return compose.File{}, err
	}
	return compose.File{
		Name: LoginProjectName,
		Services: map[string]compose.Service{
			"proxy": proxy,
			LoginService: {
				Fields:        h,
				ContainerName: LoginName,
				Hostname:      p.RemoteControlName, // as the server's, so its questions match
				Image:         p.Image,
				Entrypoint:    []string{"claude"},
				Command:       []string{"auth", "status"},
				Environment:   Environment(LoginProxyName),
				Networks:      []string{"sandbox"},
				Volumes: []compose.Bind{
					compose.BindMount(p.Workspace, WorkspaceTarget, false),
					compose.BindMount(p.AgentHome, HomeTarget, false),
				},
				DependsOn: []string{"proxy"},
				TTY:       true,
				StdinOpen: true,
			},
		},
		Networks: map[string]compose.Network{
			"sandbox": {Name: LoginSandboxNet, Internal: true},
			"egress":  {Name: LoginEgressNet},
		},
	}, nil
}

// login is one use of the warden-login project: written, used, removed.
type login struct {
	s    *session
	p    Params
	file string
}

// openLogin renders and writes the login project's file.
func (s *session) openLogin(p Params, mptcp hardening.MPTCP) (*login, error) {
	f, err := LoginProject(p)
	if err != nil {
		return nil, err
	}
	b, err := compose.Render(f, compose.Policy{UID: s.env.UID, GID: s.env.GID, Socket: s.cfg.Docker.Socket, MPTCP: mptcp,
		TerminalService: LoginService})
	if err != nil {
		return nil, err
	}
	if err := ensurePrivateDir(s.env.Dirs.ComposeDir(), s.env.UID); err != nil {
		return nil, err
	}
	file := LoginComposeFile(s.env.Dirs.State)
	if err := writeAtomic(file, b); err != nil {
		return nil, fmt.Errorf("write %s: %w", file, err)
	}
	return &login{s: s, p: p, file: file}, nil
}

// run is compose run of the login service with args after its entrypoint.
func (l *login) runArgs(terminal bool, args ...string) []string {
	a := []string{"compose", "-p", LoginProjectName, "-f", l.file, "run", "--rm"}
	if !terminal {
		a = append(a, "-T")
	}
	return append(append(a, LoginService), args...)
}

// down removes the login project (never -v), whatever happened before: on
// its own time budget, since the caller's may be spent or canceled.
func (l *login) down() error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(l.s.env.Ctx), ComposeTimeout)
	defer cancel()
	if _, err := l.s.docker(ctx, "compose", "-p", LoginProjectName, "down"); err != nil {
		return fmt.Errorf("removing the sign-in project failed: %w (fix: docker compose -p %s down)", err, LoginProjectName)
	}
	return nil
}

// authStatus is the part of claude auth status the login check reads.
type authStatus struct {
	LoggedIn   *bool  `json:"loggedIn"`
	AuthMethod string `json:"authMethod"`
}

// ParseAuthStatus reads claude auth status: exit 0 with loggedIn true and
// authMethod claude.ai is signed in; exit 1 with loggedIn false is not.
// Anything else is an error, never "signed in" (fail closed).
func ParseAuthStatus(code int, out []byte) (bool, error) {
	var st authStatus
	if err := json.Unmarshal(out, &st); err != nil || st.LoggedIn == nil {
		return false, fmt.Errorf("claude auth status exited %d without the expected JSON", code)
	}
	switch {
	case code == 0 && *st.LoggedIn && st.AuthMethod == "claude.ai":
		return true, nil
	case code == 0 && *st.LoggedIn:
		return false, fmt.Errorf("Claude Code is signed in with %q, not a claude.ai account: Remote Control needs one", st.AuthMethod)
	case code == 1 && !*st.LoggedIn:
		return false, nil
	}
	return false, fmt.Errorf("claude auth status exited %d with loggedIn %v", code, *st.LoggedIn)
}

// check is the login check: claude auth status, without a terminal.
func (l *login) check() (bool, error) {
	ctx, cancel := context.WithTimeout(l.s.env.Ctx, ComposeTimeout)
	defer cancel()
	out, errOut, code, err := l.s.r.Run(ctx, l.runArgs(false, "auth", "status"), nil)
	if err != nil {
		return false, fmt.Errorf("login check: %w", err)
	}
	ok, perr := ParseAuthStatus(code, out)
	if perr != nil && len(errOut) > 0 {
		// The container's stderr is untrusted output (DESIGN.md, section 2).
		line, _, _ := strings.Cut(strings.TrimSpace(termsafe.String(string(errOut))), "\n")
		perr = fmt.Errorf("%w: %s", perr, line)
	}
	return ok, perr
}

// interactive runs args on the user's terminal, then resets the terminal
// modes Claude Code may have left on. Claude Code's output reaches the
// terminal unfiltered while it has it: the one exception in DESIGN.md
// section 2. The exit code is returned for the caller to judge.
func (l *login) interactive(args []string) (int, error) {
	in, ok := l.s.r.(docker.Interactive)
	if !ok {
		return 0, fmt.Errorf("this docker runner can't give Claude Code the terminal")
	}
	env := l.s.env
	code, err := in.Interactive(env.Ctx, args, env.Stdin, env.Stdout, env.Stderr)
	io.WriteString(env.Stdout, TerminalReset)
	return code, err
}

// signIn is warden login's steps 1 to 3 (docs/phase-1.md): claude auth
// login on the terminal, the login check, then the server itself so Claude
// Code asks about trust and Remote Control. The caller removes the project.
func (l *login) signIn() error {
	env := l.s.env
	fmt.Fprintln(env.Stderr, "Signing in to Claude. Open the link Claude Code shows in your own browser.")
	if _, err := l.interactive(l.runArgs(true, "auth", "login")); err != nil {
		return err
	}
	ok, err := l.check()
	if err != nil {
		return err
	}
	if !ok {
		return fail("run warden login again", "Claude Code is still not signed in")
	}
	fmt.Fprintln(env.Stderr, "Signed in.")
	cmd, err := ServerCommand(l.p.RemoteControlName, l.p.MaxSessions)
	if err != nil {
		return err
	}
	fmt.Fprintln(env.Stderr, SignInPrompt)
	// Ctrl-C ends the server, so its exit code says nothing; Claude Code
	// keeps the answers in the agent home, and up's session check sees
	// whether they were given.
	if _, err := l.interactive(l.runArgs(true, append(cmd, "--no-create-session-in-dir")...)); err != nil {
		return err
	}
	fmt.Fprintln(env.Stderr, "Done. warden up starts Claude Code with these answers.")
	return nil
}

// requireLogin is up's login check, after the other checks and before the
// compose file is shown. Not signed in: on a terminal up offers to sign in;
// otherwise it stops with the fix warden login. The project is removed
// either way.
func (s *session) requireLogin(p Params, mptcp hardening.MPTCP) (err error) {
	l, err := s.openLogin(p, mptcp)
	if err != nil {
		return err
	}
	defer func() {
		if derr := l.down(); derr != nil && err == nil {
			err = derr
		}
	}()
	ok, err := l.check()
	if err != nil {
		return fail("run warden login", "%v", err)
	}
	if ok {
		return nil
	}
	if !s.env.StdinTerminal || !s.env.StdoutTerminal {
		return fail("run warden login", "Claude Code isn't signed in to Claude")
	}
	fmt.Fprint(s.env.Stderr, "Claude Code isn't signed in to Claude. Sign in to Claude now? [y/N] ")
	if !confirmed(s.env.Stdin) {
		return fail("run warden login", "Claude Code isn't signed in to Claude; nothing applied")
	}
	return l.signIn()
}

// Login is warden login: every check has passed (the CLI runs them), then
// Claude Code signs in and answers its questions in the sign-in container.
// It refuses while the controller runs: two servers in one directory share
// one record of their sessions. Env.Stdin and Env.Stdout must be the
// terminal; the CLI checks that.
func Login(env Env) (err error) {
	s, err := open(env, true)
	if err != nil {
		return err
	}
	cs, err := s.inspect(ControllerName)
	if err != nil {
		return err
	}
	if cs.State == "running" {
		return fail("run warden down first", "%s is running: two Claude Code servers would share one record of their sessions", ControllerName)
	}
	p, mptcp, err := s.prepare()
	if err != nil {
		return err
	}
	if env.Interruptible != nil {
		ictx, stop := env.Interruptible()
		defer stop()
		s.env.Ctx = ictx
	}
	l, err := s.openLogin(p, mptcp)
	if err != nil {
		return err
	}
	defer func() {
		if derr := l.down(); derr != nil && err == nil {
			err = derr
		}
	}()
	return l.signIn()
}
