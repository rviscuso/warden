package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/rviscuso/warden/internal/checks"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/paths"
)

// controllerEnv is what up, down, status and logs touch.
func (e *env) controllerEnv() (controller.Env, error) {
	dirs, home, err := e.setup()
	if err != nil {
		return controller.Env{}, err
	}
	return controller.Env{
		Ctx: context.Background(), Dirs: dirs, Home: home,
		UID: e.getuid(), GID: e.getgid(), GOARCH: e.goarch, Root: e.root,
		DockerPaths: e.dockerPaths, NewRunner: e.newRunner, SystemDirs: e.systemDirs,
		Executable: e.executable, Stdin: e.stdin, Stdout: e.stdout, Stderr: e.stderr,
		Now: e.now, Sleep: e.sleep, Interruptible: e.interruptible,
		StdoutTerminal: e.stdoutTerminal(),
		StdinTerminal:  e.terminal(),
	}, nil
}

// runController runs one controller operation and prints its error and fix.
func runController(e *env, name string, fn func(controller.Env) error) int {
	ce, err := e.controllerEnv()
	if err == nil {
		err = fn(ce)
	}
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
		dirs, home, err := e.setup()
		if err != nil {
			fmt.Fprintf(e.stderr, "warden up: %v\n", err)
			return ExitFail
		}
		if code, ok := e.checksFirst("up", "nothing was shown or applied", dirs, home); !ok {
			return code
		}
		return runController(e, "up", controller.Up)
	}
}

// checksFirst runs every check, the canary included, exactly as warden
// check runs them (read-only). It returns ok, or the exit code after
// printing the report and what didn't happen.
func (e *env) checksFirst(name, nothing string, dirs paths.Dirs, home string) (int, bool) {
	rep, interrupted := e.runChecks(checks.ModeCheck, dirs, home)
	if interrupted {
		printReport(e.stdout, rep, false)
		fmt.Fprintf(e.stderr, "warden %s: %s\n", name, nothing)
		return interruptedMsg(e, name), false
	}
	if !rep.OK() {
		printReport(e.stdout, rep, false)
		fmt.Fprintf(e.stderr, "warden %s: a check failed; %s\n", name, nothing)
		return ExitFail, false
	}
	return 0, true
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
		dirs, home, err := e.setup()
		if err != nil {
			fmt.Fprintf(e.stderr, "warden login: %v\n", err)
			return ExitFail
		}
		if code, ok := e.checksFirst("login", "nothing was started", dirs, home); !ok {
			return code
		}
		return runController(e, "login", controller.Login)
	}
}

func defineDown(*flag.FlagSet) func(*env, []string) int {
	return func(e *env, pos []string) int {
		if len(pos) > 0 {
			return usageError(e, "down", "unexpected arguments: "+strings.Join(pos, " "))
		}
		return runController(e, "down", controller.Down)
	}
}

func defineAttach(*flag.FlagSet) func(*env, []string) int {
	return func(e *env, pos []string) int {
		if len(pos) > 0 {
			return usageError(e, "attach", "unexpected arguments: "+strings.Join(pos, " "))
		}
		// docker attach needs the terminal itself, both ways.
		out, ok := e.stdout.(io.Reader)
		if !e.terminal() || !ok || !e.isTerminal(out) {
			fmt.Fprintln(e.stderr, "warden attach: needs a terminal: run it in an interactive shell, with nothing redirected")
			return ExitFail
		}
		return runController(e, "attach", controller.Attach)
	}
}

func runStatus(e *env, jsonOut bool) int {
	return runController(e, "status", func(ce controller.Env) error { return controller.Status(ce, jsonOut) })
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
