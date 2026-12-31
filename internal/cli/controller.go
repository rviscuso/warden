package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/rviscuso/warden/internal/checks"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/instance"
	"github.com/rviscuso/warden/internal/paths"
)

// controllerEnv is what up, down, status and logs touch, for the chosen
// instance.
func (e *env) controllerEnv() (controller.Env, error) {
	p, err := e.pick()
	if err != nil {
		return controller.Env{}, err
	}
	return e.controllerEnvFor(p.dirs, p.home), nil
}

// controllerEnvFor is controllerEnv with the directories given.
func (e *env) controllerEnvFor(dirs paths.Dirs, home string) controller.Env {
	return controller.Env{
		Ctx: context.Background(), Dirs: dirs, Home: home,
		UID: e.getuid(), GID: e.getgid(), GOARCH: e.goarch, Root: e.root,
		DockerPaths: e.dockerPaths, NewRunner: e.newRunner, SystemDirs: e.systemDirs,
		Executable: e.executable, Stdin: e.stdin, Stdout: e.stdout, Stderr: e.stderr,
		Now: e.now, Sleep: e.sleep, Interruptible: e.interruptible,
		StdoutTerminal: e.stdoutTerminal(),
		StdinTerminal:  e.terminal(),
	}
}

// runController runs one controller operation and prints its error and fix.
func runController(e *env, name string, fn func(controller.Env) error) int {
	ce, err := e.controllerEnv()
	if err == nil {
		err = fn(ce)
	}
	return report(e, name, err)
}

// report prints err and its fix, and returns the exit code.
func report(e *env, name string, err error) int {
	if err != nil {
		// An error that carries its fix shows it once, on its own line.
		msg, fix := err.Error(), controller.Fix(err)
		if fix != "" {
			msg = strings.Replace(msg, " (fix: "+fix+")", "", 1)
		}
		fmt.Fprintf(e.stderr, "warden %s: %s\n", name, msg)
		if fix != "" {
			fmt.Fprintf(e.stderr, "  fix: %s\n", fix)
		}
		return ExitFail
	}
	return ExitOK
}

func defineUp(*flag.FlagSet) func(*env, []string) int {
	return func(e *env, pos []string) int {
		if len(pos) > 0 {
			return usageError(e, "up", "unexpected arguments: "+strings.Join(pos, " "))
		}
		// Every check first, the canary included, exactly as warden check runs
		// them (read-only): the sandbox is proven when up starts it, not before.
		p, err := e.pick()
		if err != nil {
			return report(e, "up", err)
		}
		rep, code, ok := e.checksFirst("up", "nothing was shown or applied", p.dirs, p.home)
		if !ok {
			return code
		}
		// The update notice is a warning, never a stop (docs/phase-1.md).
		for _, res := range rep.Results {
			if res.ID == "controller.claude-version" && res.Status == checks.Warn {
				fmt.Fprintf(e.stderr, "warning: %s\n", res.Detail)
				if res.Fix != "" {
					fmt.Fprintf(e.stderr, "  fix: %s\n", res.Fix)
				}
			}
		}
		return runController(e, "up", controller.Up)
	}
}

// checksFirst runs every check, the canary included, exactly as warden
// check runs them (read-only). It returns the report and ok, or the exit
// code after printing the report and what didn't happen.
func (e *env) checksFirst(name, nothing string, dirs paths.Dirs, home string) (*checks.Report, int, bool) {
	rep, interrupted := e.runChecks(checks.ModeCheck, dirs, home)
	if interrupted {
		printReport(e.stdout, rep, false)
		fmt.Fprintf(e.stderr, "warden %s: %s\n", name, nothing)
		return rep, interruptedMsg(e, name), false
	}
	if !rep.OK() {
		printReport(e.stdout, rep, false)
		fmt.Fprintf(e.stderr, "warden %s: a check failed; %s\n", name, nothing)
		return rep, ExitFail, false
	}
	return rep, 0, true
}

func defineLogin(*flag.FlagSet) func(*env, []string) int {
	return func(e *env, pos []string) int {
		if len(pos) > 0 {
			return usageError(e, "login", "unexpected arguments: "+strings.Join(pos, " "))
		}
		// Claude Code needs the terminal itself, both ways.
		if !e.terminal() || !e.stdoutTerminal() {
			fmt.Fprintln(e.stderr, "warden login: needs a terminal: run it in an interactive shell, with nothing redirected")
			return ExitFail
		}
		p, err := e.pick()
		if err != nil {
			return report(e, "login", err)
		}
		if _, code, ok := e.checksFirst("login", "nothing was started", p.dirs, p.home); !ok {
			return code
		}
		return runController(e, "login", controller.Login)
	}
}

func defineDown(fs *flag.FlagSet) func(*env, []string) int {
	all := fs.Bool("all", false, "stop every instance, in name order")
	return func(e *env, pos []string) int {
		if len(pos) > 0 {
			return usageError(e, "down", "unexpected arguments: "+strings.Join(pos, " "))
		}
		if !*all {
			return runController(e, "down", controller.Down)
		}
		if e.instanceFlag != "" {
			return usageError(e, "down", "--all and --instance don't go together")
		}
		return downAll(e)
	}
}

// downAll is warden down --all (docs/phase-1c.md): down for every
// instance, in name order, each named as it goes. A failure for one
// doesn't stop the others; any failure is exit 1.
func downAll(e *env) int {
	dirs, home, list, err := e.instances()
	if err != nil {
		return report(e, "down", err)
	}
	if len(list) == 0 {
		fmt.Fprintln(e.stdout, "No instances; nothing to stop.")
		return ExitOK
	}
	code := ExitOK
	for _, in := range list {
		e.header(in)
		err := controller.Down(e.controllerEnvFor(dirs.WithInstance(in.Name), home))
		if report(e, "down", err) != ExitOK {
			code = ExitFail
		}
	}
	return code
}

// runStatus is warden status; outside every instance's workspace, with
// no -i, it prints what warden list prints instead (docs/phase-1c.md).
func runStatus(e *env, jsonOut bool) int {
	if e.instanceFlag == "" && !jsonOut {
		dirs, home, list, err := e.instances()
		if err != nil {
			return report(e, "status", err)
		}
		if _, err := e.findInstance(dirs, list); errors.Is(err, instance.ErrNotFound) {
			return report(e, "status", controller.List(e.controllerEnvFor(dirs, home), list))
		}
	}
	return runController(e, "status", func(ce controller.Env) error { return controller.Status(ce, jsonOut) })
}

func defineList(*flag.FlagSet) func(*env, []string) int {
	return func(e *env, pos []string) int {
		if len(pos) > 0 {
			return usageError(e, "list", "unexpected arguments: "+strings.Join(pos, " "))
		}
		dirs, home, list, err := e.instances()
		if err == nil {
			err = controller.List(e.controllerEnvFor(dirs, home), list)
		}
		return report(e, "list", err)
	}
}

func defineEgress(*flag.FlagSet) func(*env, []string) int {
	return func(e *env, pos []string) int {
		if len(pos) == 0 {
			return usageError(e, "egress", "missing subcommand: list, allow, remove, open or reset")
		}
		sub, hosts := pos[0], pos[1:]
		switch sub {
		case "list", "open", "reset":
			if len(hosts) > 0 {
				return usageError(e, "egress", "unexpected arguments: "+strings.Join(hosts, " "))
			}
		case "allow", "remove":
			if len(hosts) == 0 {
				return usageError(e, "egress", sub+" needs at least one host")
			}
		default:
			return usageError(e, "egress", "unknown subcommand "+strconv.Quote(sub)+": list, allow, remove, open or reset")
		}
		if sub != "list" && !e.terminal() {
			fmt.Fprintf(e.stderr, "warden egress %s: needs a terminal to confirm the change; nothing changed\n", sub)
			return ExitFail
		}
		return runController(e, "egress "+sub, func(ce controller.Env) error { return controller.Egress(ce, sub, hosts) })
	}
}

// stdoutTerminal reports whether stdout is a terminal, where a link may be
// an OSC 8 hyperlink.
func (e *env) stdoutTerminal() bool {
	out, ok := e.stdout.(io.Reader)
	return ok && e.isTerminal != nil && e.isTerminal(out)
}
