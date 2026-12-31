package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/rviscuso/warden/internal/checks"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/instance"
	"github.com/rviscuso/warden/internal/paths"
	"github.com/rviscuso/warden/internal/state"
)

// setup resolves Warden's directories for the invoking user.
func (e *env) setup() (paths.Dirs, string, error) {
	home, err := e.home()
	if err != nil {
		return paths.Dirs{}, "", fmt.Errorf("cannot determine the home directory: %w", err)
	}
	dirs, err := paths.Resolve(home, e.getenv)
	return dirs, filepath.Clean(home), err
}

func (e *env) checksEnv(mode checks.Mode, dirs paths.Dirs, home string) checks.Env {
	return checks.Env{
		Mode:         mode,
		EUID:         e.geteuid(),
		UID:          e.getuid(),
		GID:          e.getgid(),
		Home:         home,
		Dirs:         dirs,
		Root:         e.root,
		GOOS:         e.goos,
		GOARCH:       e.goarch,
		DockerPaths:  e.dockerPaths,
		NewRunner:    e.newRunner,
		SystemDirs:   e.systemDirs,
		HostListen:   e.hostListen,
		ClaudeLatest: e.claudeLatest,
		Ctx:          context.Background(),
		Canary: checks.CanaryEnv{
			Executable: e.executable,
			Resolver:   e.resolver,
			Dialer:     e.dialer,
			Listen:     e.canaryListen,
			Rand:       e.rand,
		},
	}
}

func baseDirs(d paths.Dirs) []string { return []string{d.Config, d.State, d.Share} }

// interruptible returns a context that the first SIGINT or SIGTERM cancels,
// and the function that ends the signal handling.
func (e *env) interruptible() (context.Context, context.CancelFunc) {
	if e.signals == nil {
		return context.Background(), func() {}
	}
	ctx, stop := e.signals()
	// Once the first signal has canceled ctx, signals go back to their default:
	// a second Ctrl-C ends warden at once, cleanup or not.
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// runChecks runs the checks under a context that SIGINT or SIGTERM cancels,
// and reports whether that happened. The canary creates containers,
// networks and a directory; killed by the signal, warden left them all
// behind and every later run failed on the leftovers. Canceled instead, the
// canary stops and its cleanup, which ignores the cancellation, removes
// them.
//
// The handling lasts only as long as the checks. At a prompt Ctrl-C still
// ends warden at once: nothing is half-made there, and a read from the
// terminal can't be canceled.
func (e *env) runChecks(mode checks.Mode, dirs paths.Dirs, home string) (rep *checks.Report, interrupted bool) {
	ctx, stop := e.interruptible()
	defer stop()
	ce := e.checksEnv(mode, dirs, home)
	ce.Ctx = ctx
	rep = checks.Run(ce)
	return rep, ctx.Err() != nil
}

// interruptedMsg says the run was interrupted. The report above it shows
// which checks didn't finish and, in canary.cleanup, whether everything
// the canary made was removed.
func interruptedMsg(e *env, name string) int {
	fmt.Fprintf(e.stderr, "warden %s: interrupted; the checks did not finish (canary.cleanup above says whether the canary was removed)\n", name)
	return ExitFail
}

func runInit(e *env, jsonOut bool) int {
	// An old setup is refused before anything is created.
	dirs, home, list, err := e.instances()
	if err != nil {
		return report(e, "init", err)
	}
	in, err := e.findInstance(dirs, list)
	isNew := errors.Is(err, instance.ErrNotFound)
	if err != nil && !isNew {
		return report(e, "init", err)
	}
	for _, d := range append(baseDirs(dirs), dirs.InstancesConfigDir(), dirs.InstancesStateDir()) {
		if err := ensureDir(d, e.getuid()); err != nil {
			fmt.Fprintf(e.stderr, "warden init: %v\n", err)
			return ExitFail
		}
	}
	summary := !jsonOut && e.terminal()
	switch {
	case !isNew:
		e.header(in)
		dirs = dirs.WithInstance(in.Name)
	case summary:
		var ok bool
		if dirs, ok = runGuided(e, dirs, home, list); !ok {
			return ExitFail
		}
		in = instance.Instance{Name: dirs.Instance}
		if cfg, err := config.Load(dirs.ConfigFile()); err == nil {
			in.Workspace = cfg.Controller.Workspace
		}
		e.header(in)
	default:
		name := e.instanceFlag
		if name == "" {
			if cwd, err := e.getwd(); err == nil {
				name = instance.DefaultName(cwd)
			}
		}
		if name == "" {
			name = "<instance name>"
		}
		cfgFile := dirs.WithInstance(name).ConfigFile()
		q := paths.ShellQuote(cfgFile)
		fmt.Fprintf(e.stderr, "warden init: no instance here, and no terminal to set one up step by step. A new instance's config belongs at %s\n\n%s\nSave it, edit it (controller.workspace is the instance's workspace), then run warden init in that workspace:\n  warden init > %s.new; mv %s.new %s\n\n",
			cfgFile, exampleExplanation, q, q, q)
		io.WriteString(e.stdout, exampleConfig)
		return ExitFail
	}
	if err := ensureDir(dirs.InstanceStateDir(), e.getuid()); err != nil {
		fmt.Fprintf(e.stderr, "warden init: %v\n", err)
		return ExitFail
	}

	rep, interrupted := e.runChecks(checks.ModeInit, dirs, home)
	if summary {
		printSummary(e.stdout, rep)
	} else {
		printReport(e.stdout, rep, jsonOut)
	}
	if interrupted {
		return interruptedMsg(e, "init") // never pins, whatever the report says
	}
	if !rep.OK() {
		return ExitFail
	}
	return pinDaemon(e, dirs, list, rep.Daemon, jsonOut, summary)
}

// pinDaemon records the daemon. Changing an existing pin to another daemon
// or socket is a trust change and needs an explicit "y"; it drops every
// instance's controller record, since the containers they name belong to
// the old daemon.
func pinDaemon(e *env, dirs paths.Dirs, list []instance.Instance, d state.Daemon, jsonOut, summary bool) int {
	msg := e.stdout
	if jsonOut {
		msg = e.stderr // keep stdout pure JSON
	}
	file := dirs.StateFile()
	old, err := state.Load(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		fmt.Fprintf(e.stderr, "warden init: %v\n  fix: inspect %s; remove it only if you mean to re-pin from scratch\n", err, paths.ShellQuote(file))
		return ExitFail
	case old.Daemon.ID != d.ID || old.Daemon.Socket != d.Socket:
		fmt.Fprintf(e.stderr, "The daemon differs from the pinned one:\n  pinned: %s at %s\n  now:    %s at %s\nRe-pin to the new daemon? [y/N] ",
			old.Daemon.ID, old.Daemon.Socket, d.ID, d.Socket)
		if !confirmed(e.stdin) {
			fmt.Fprintln(e.stderr, "Kept the existing pin.")
			return ExitFail
		}
		for _, in := range list {
			if err := state.SaveController(dirs.WithInstance(in.Name).ControllerFile(), nil); err != nil {
				fmt.Fprintf(e.stderr, "warden init: %v\n", err)
				return ExitFail
			}
		}
	}
	s := &state.State{
		Version:       1,
		WardenVersion: e.wardenVersion(),
		Daemon:        d,
		InitializedAt: e.now().UTC(),
	}
	if err := state.Save(file, s); err != nil {
		fmt.Fprintf(e.stderr, "warden init: %v\n", err)
		return ExitFail
	}
	if summary {
		fmt.Fprintf(msg, "All checks passed. Pinned daemon %s at %s.\nNext: warden up\n", d.ID, d.Socket)
		return ExitOK
	}
	fmt.Fprintf(msg, "Pinned daemon %s at %s.\n", d.ID, d.Socket)
	return ExitOK
}

// confirmed reads one line and accepts exactly "y" (surrounding spaces
// ignored). EOF or anything else is a no.
func confirmed(r io.Reader) bool {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	return strings.TrimSpace(line) == "y"
}

func runCheck(e *env, jsonOut bool) int {
	p, err := e.pick()
	if err != nil {
		return report(e, "check", err)
	}
	dirs, home := p.dirs, p.home
	for _, d := range baseDirs(dirs) {
		if err := paths.CheckDir(d, e.getuid()); err != nil {
			fmt.Fprintf(e.stderr, "warden check: %v\n", err)
			return ExitFail
		}
	}
	rep, interrupted := e.runChecks(checks.ModeCheck, dirs, home)
	printReport(e.stdout, rep, jsonOut)
	if interrupted {
		return interruptedMsg(e, "check")
	}
	if !rep.OK() {
		return ExitFail
	}
	return ExitOK
}

// ensureDir creates dir (and missing parents) with mode 0700, then requires
// it to be a private directory of uid. An existing unsafe one is never
// repaired: the error carries the fix.
func ensureDir(dir string, uid int) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return paths.CheckDir(dir, uid)
}

func printReport(w io.Writer, rep *checks.Report, jsonOut bool) {
	if jsonOut {
		out := struct {
			OK     bool            `json:"ok"`
			Checks []checks.Result `json:"checks"`
		}{rep.OK(), rep.Results}
		if out.Checks == nil {
			out.Checks = []checks.Result{}
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(out)
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tID\tDETAIL")
	for _, r := range rep.Results {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Status, r.ID, r.Detail)
		if r.Fix != "" && r.Status != checks.Pass {
			fmt.Fprintf(tw, "\t\tfix: %s\n", r.Fix)
		}
	}
	tw.Flush()
	if rep.OK() {
		fmt.Fprintln(w, "\nAll checks passed.")
	} else {
		fmt.Fprintln(w, "\nSome checks failed.")
	}
}

// exampleConfig is printed by init when config.json is missing. It must
// pass config validation (a test enforces it); the zero digests and the
// workspace are placeholders to replace.
const exampleConfig = `{
  "version": 1,
  "docker": { "socket": "/var/run/docker.sock" },
  "egress": { "allow": ["api.anthropic.com", "platform.claude.com"] },
  "controller": {
    "image": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "workspace": "/path/to/your/repo",
    "remote_control_name": "warden",
    "max_sessions": 2,
    "claude_channel": "stable",
    "resources": { "memory_mb": 1536, "cpus": 1.5, "pids": 512 }
  }
}
`

const exampleExplanation = `An example config is printed on stdout. Fields:
  version                  always 1
  docker.socket            the Docker daemon's socket (optional; this is the default)
  egress.allow             hostnames the sandbox may reach; a leading dot allows subdomains
  controller.image         the controller image ID (sha256:<64 hex>); to build Warden's reference
                           image, run warden init in a terminal
  controller.workspace     absolute path of the repository the agent may change
  controller.remote_control_name   the Remote Control server's name in the Claude app
  controller.max_sessions  Claude Code sessions at once, 1-8 (optional; default 2)
  controller.claude_channel   the Claude Code release a build installs: stable or latest (optional; default stable)
  controller.resources     memory_mb 256-65536, cpus 0.25-64, pids 64-32768`

// terminal reports whether stdin is a terminal.
func (e *env) terminal() bool { return e.isTerminal != nil && e.isTerminal(e.stdin) }

// summaryGroups are the check groups of the summary, in order, and the ID
// prefixes each holds.
var summaryGroups = []struct {
	name     string
	prefixes []string
}{
	{"config", []string{"config.", "workspace."}},
	{"host", []string{"host."}},
	{"daemon", []string{"daemon."}},
	{"canary", []string{"canary."}},
}

// printSummary prints one line per group, then every failing or warning
// check in full with its fix. A check in no group is printed in full, so
// nothing is ever hidden by the grouping.
func printSummary(w io.Writer, rep *checks.Report) {
	grouped := make([]bool, len(rep.Results))
	for _, g := range summaryGroups {
		var pass, warn, fail int
		for i, r := range rep.Results {
			if !hasAnyPrefix(r.ID, g.prefixes) {
				continue
			}
			grouped[i] = true
			switch r.Status {
			case checks.Pass:
				pass++
			case checks.Warn:
				warn++
			default:
				fail++
			}
		}
		if pass+warn+fail == 0 {
			continue
		}
		mark, parts := "✓", []string{}
		if fail > 0 {
			mark = "✗"
			parts = append(parts, fmt.Sprintf("%d failed", fail))
		} else if warn > 0 {
			mark = "!"
		}
		parts = append(parts, fmt.Sprintf("%d passed", pass))
		if warn > 0 {
			parts = append(parts, plural(warn, "warning"))
		}
		fmt.Fprintf(w, "%s %-7s %s\n", mark, g.name, strings.Join(parts, ", "))
	}
	for i, r := range rep.Results {
		if r.Status == checks.Pass && grouped[i] {
			continue
		}
		mark := map[checks.Status]string{checks.Pass: "✓", checks.Warn: "!"}[r.Status]
		if mark == "" {
			mark = "✗"
		}
		fmt.Fprintf(w, "  %s %s  %s\n", mark, r.ID, r.Detail)
		if r.Fix != "" && r.Status != checks.Pass {
			fmt.Fprintf(w, "    fix: %s\n", r.Fix)
		}
	}
	if !rep.OK() {
		fmt.Fprintln(w, "Some checks failed.")
	}
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
