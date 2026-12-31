// Package cli implements Warden's command line: subcommand dispatch, one
// flag.FlagSet per subcommand, and help text.
//
// Conventions (docs/phase-1.md):
//   - --help / -h prints usage to stdout and exits 0;
//   - a usage error prints the error and usage to stderr and exits 2;
//   - a failed check or operation exits 1.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/rviscuso/warden/internal/canary"
	"github.com/rviscuso/warden/internal/claudever"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/gitinit"
	"github.com/rviscuso/warden/internal/netx"
	"github.com/rviscuso/warden/internal/proxy"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitFail  = 1
	ExitUsage = 2
)

// env is everything a command may touch outside its arguments. Tests
// replace it; Run fills it from the real process.
type env struct {
	stdin      io.Reader
	isTerminal func(io.Reader) bool // nil: never a terminal
	stdout     io.Writer
	stderr     io.Writer
	getenv     func(string) string
	buildInfo  func() (*debug.BuildInfo, bool)
	buildTime  string // set with -ldflags; see version.go
	geteuid    func() int

	getuid      func() int
	getgid      func() int
	home        func() (string, error)
	now         func() time.Time
	sleep       func(time.Duration)
	root        string // filesystem root for host files
	goos        string
	goarch      string
	dockerPaths []string
	newRunner   func(docker.Options) (docker.Runner, error)
	systemDirs  []string // nil in production: mounts.DefaultSystemDirs

	// the guided init
	getwd         func() (string, error)
	defaultSocket string   // config.DefaultSocket in production
	gitPaths      []string // gitinit.BinaryPaths in production
	gitInit       func(ctx context.Context, binary, dir, home string) error
	// claudeLatest looks up a channel's newest Claude Code version (guided
	// init, warden build, controller.claude-version). nil fails.
	claudeLatest func(ctx context.Context, channel string) (string, error)

	// the canary (init, check)
	executable   func() (string, error)
	canaryListen func(network, address string) (net.Listener, error)
	rand         io.Reader // nil: crypto/rand
	// hostListen opens a listener on the host for host.ports (check, up).
	hostListen func(network, address string) (net.Listener, error)
	probeEnv   func() canary.ProbeEnv // nil: canary.DefaultProbeEnv

	// warden proxy
	listen   func(address string) (net.Listener, error)
	signals  func() (context.Context, context.CancelFunc) // done on SIGTERM or SIGINT
	resolver proxy.Resolver
	dialer   proxy.Dialer

	// instanceFlag is -i/--instance; picked the instance chosen (pick).
	instanceFlag string
	picked       *picked
}

// Run executes the command line args (args[0] is the program name) and
// returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return run(&env{
		stdin:      stdin,
		isTerminal: isTerminal,
		stdout:     stdout,
		stderr:     stderr,
		getenv:     os.Getenv,
		buildInfo:  debug.ReadBuildInfo,
		buildTime:  buildTime,
		geteuid:    os.Geteuid,

		getuid:      os.Getuid,
		getgid:      os.Getgid,
		home:        os.UserHomeDir,
		now:         time.Now,
		sleep:       time.Sleep,
		root:        "/",
		goos:        runtime.GOOS,
		goarch:      runtime.GOARCH,
		dockerPaths: docker.BinaryPaths,
		newRunner:   func(o docker.Options) (docker.Runner, error) { return docker.New(o) },

		getwd:         os.Getwd,
		defaultSocket: config.DefaultSocket,
		gitPaths:      gitinit.BinaryPaths,
		gitInit:       gitinit.Init,
		claudeLatest:  claudever.Lookup{}.Latest,

		// Every listener goes through netx: MPTCP off (DESIGN.md §2).
		listen: func(address string) (net.Listener, error) {
			return netx.Listen(context.Background(), "tcp", address)
		},
		signals: func() (context.Context, context.CancelFunc) {
			return signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		},
		executable: os.Executable,
		canaryListen: func(network, address string) (net.Listener, error) {
			return netx.Listen(context.Background(), network, address)
		},
		hostListen: func(network, address string) (net.Listener, error) {
			return netx.Listen(context.Background(), network, address)
		},
		resolver: net.DefaultResolver,
		dialer:   &net.Dialer{},
	}, args)
}

// command is one subcommand. define registers the command's flags on fs
// and returns the function that runs it with the positional arguments.
type command struct {
	name    string
	args    string // synopsis after "warden <name>", e.g. "[--json]"
	summary string
	detail  string
	hidden  bool // left out of the main help (warden proxy)
	// instance: the command acts on one instance, chosen with -i/--instance
	// or by the current directory (docs/phase-1c.md).
	instance bool
	define   func(fs *flag.FlagSet) func(e *env, pos []string) int
}

func commands() []*command {
	return []*command{
		{
			name:    "version",
			summary: "Print version information",
			detail:  "Print Warden's version, VCS revision and Go version from the binary's embedded build info.",
			define: func(fs *flag.FlagSet) func(*env, []string) int {
				return func(e *env, pos []string) int {
					if len(pos) > 0 {
						return usageError(e, "version", "unexpected arguments: "+strings.Join(pos, " "))
					}
					return runVersion(e)
				}
			},
		},
		{
			name:     "init",
			instance: true,
			args:     "[--json]",
			summary:  "Run the checks and, on success, pin the daemon",
			detail:   "Create Warden's directories, run every check, and on success pin the daemon in Warden's state. Re-pinning to a different daemon asks for approval. In a directory with no instance, init sets up a new one: on a terminal it asks for its config step by step (it can create the workspace, pull the runtime image and build the reference controller image, each only after a y); otherwise it prints an example config.",
			define:   jsonCommand(runInit),
		},
		{
			name:     "check",
			instance: true,
			args:     "[--json]",
			summary:  "Re-run the checks, read-only",
			detail:   "Run the same checks as init plus the daemon pin, read-only, to re-prove that the sandbox holds. Creates nothing.",
			define:   jsonCommand(runCheck),
		},
		{
			name:     "up",
			instance: true,
			summary:  "Start the egress proxy and the controller (asks y/N)",
			detail:   "Run every check, check that Claude Code is signed in (offering to sign in on a terminal), generate the compose file, show it with a diff against the last applied one, and start the proxy and the controller after approval. Then say where the sessions are, with the start session's link if Claude Code's log shows one.",
			define:   defineUp,
		},
		{
			name:     "login",
			instance: true,
			summary:  "Sign in to Claude and answer Claude Code's first-run questions",
			detail:   "Run every check, then, in a separate sign-in container with the controller's image, mounts and hardening: sign Claude Code in to your claude.ai account (open its link in your own browser), then start its Remote Control server once so it asks whether to trust /workspace and enable Remote Control. Answer y; when it shows a link, press Ctrl-C. Claude Code keeps the login and the answers in the agent home. Refuses while the controller runs. Needs a terminal.",
			define:   defineLogin,
		},
		{
			name:     "build",
			instance: true,
			summary:  "Rebuild the controller image with the newest Claude Code (asks y/N)",
			detail:   "Ask guided init's image questions again with the last build's runtimes as defaults, look up the newest Claude Code of controller.claude_channel, and build the reference controller image after a y, or say it is already up to date. If the image or egress.allow changes, show the new config.json with a diff and write it on y; warden up then starts the new image. Uses the pinned daemon; changes nothing else in Docker. Needs a terminal.",
			define:   defineBuild,
		},
		{
			name:     "down",
			instance: true,
			args:     "[--all]",
			summary:  "Stop and remove the proxy and the controller",
			detail:   "Stop and remove the instance's containers and networks. The agent home and the workspace are kept. With --all, do that for every instance, in name order: a failure for one doesn't stop the others, and any failure makes the exit code 1.",
			define:   defineDown,
		},
		{
			name:    "list",
			summary: "List the instances and whether each one's controller runs",
			detail:  "List every instance (one per workspace), its workspace, and whether its controller runs, by the container ID up recorded. Needs no instance.",
			define:  defineList,
		},
		{
			name:     "status",
			instance: true,
			args:     "[--json]",
			summary:  "Show the daemon pin, container states and Remote Control URL",
			detail:   "Show the daemon pin, container states, images, start times and the last Remote Control URL. Outside every instance's workspace and without -i, print what warden list prints.",
			define:   jsonCommand(runStatus),
		},
		{
			name:     "logs",
			instance: true,
			args:     "proxy|controller [-n N]",
			summary:  "Print the last N lines of a container's log",
			detail:   "Print the last N lines of the proxy's or the controller's log.",
			define: func(fs *flag.FlagSet) func(*env, []string) int {
				n := fs.Int("n", 100, "number of lines to print (positive)")
				return func(e *env, pos []string) int {
					if len(pos) != 1 {
						return usageError(e, "logs", "expected exactly one of: proxy, controller")
					}
					if pos[0] != "proxy" && pos[0] != "controller" {
						return usageError(e, "logs", fmt.Sprintf("unknown container %q: expected proxy or controller", pos[0]))
					}
					if *n <= 0 {
						return usageError(e, "logs", "-n must be positive")
					}
					which := pos[0]
					return runController(e, "logs", func(ce controller.Env) error { return controller.Logs(ce, which, *n) })
				}
			},
		},
		{
			name:     "egress",
			instance: true,
			args:     "list | allow HOST... | remove HOST... | open | reset",
			summary:  "List or change the hosts the agent may reach (asks y/N)",
			detail:   "list prints egress.allow and whether egress is open. allow adds entries (a leading dot such as .example.com also allows subdomains) and remove takes them out; the Anthropic hosts can't be removed. open lets the agent reach any public HTTPS host until warden egress reset, which also sets the list back to the Anthropic hosts alone. Each change shows the new config.json with a diff and is written on y; it takes effect at the next warden up. Changes need a terminal.",
			define:   defineEgress,
		},
		{
			name:    "proxy",
			args:    "[flags]",
			summary: "The egress proxy (internal)",
			detail:  "The egress proxy itself. Internal: it runs only inside Warden's proxy container, where WARDEN_ROLE=proxy is set.",
			hidden:  true,
			define:  defineProxy,
		},
		{
			name:    "probe",
			args:    "[flags]",
			summary: "The canary probe (internal)",
			detail:  "The canary probe. Internal: it runs only inside Warden's canary container, where WARDEN_ROLE=canary is set, and prints what it observes as key=value lines.",
			hidden:  true,
			define:  defineProbe,
		},
	}
}

func findCommand(name string) *command {
	for _, c := range commands() {
		if c.name == name {
			return c
		}
	}
	return nil
}

func isHelp(arg string) bool {
	return arg == "-h" || arg == "-help" || arg == "--help"
}

func run(e *env, args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(e.stderr, "warden: missing command")
		printMainUsage(e.stderr)
		return ExitUsage
	}
	name := args[1]
	if isHelp(name) {
		printMainUsage(e.stdout)
		return ExitOK
	}
	c := findCommand(name)
	if c == nil {
		fmt.Fprintf(e.stderr, "warden: unknown command %q\n", name)
		printMainUsage(e.stderr)
		return ExitUsage
	}

	fs := flag.NewFlagSet("warden "+c.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // we print errors and usage ourselves
	fs.Usage = func() {}
	runFn := defineFlags(c, fs, &e.instanceFlag)

	pos, err := parseInterspersed(fs, args[2:])
	if errors.Is(err, flag.ErrHelp) {
		printCommandUsage(e.stdout, c, fs)
		return ExitOK
	}
	if err != nil {
		return usageError(e, c.name, err.Error())
	}
	if c.name != "version" && e.geteuid() == 0 {
		fmt.Fprintf(e.stderr, "warden %s: refusing to run as root: run Warden as your own user, not root or sudo\n", c.name)
		return ExitFail
	}
	return runFn(e, pos)
}

// defineFlags registers c's flags on fs, and -i/--instance into inst for a
// command that acts on an instance.
func defineFlags(c *command, fs *flag.FlagSet, inst *string) func(*env, []string) int {
	runFn := c.define(fs)
	if c.instance {
		const usage = "the instance to act on (default: the one whose workspace holds the current directory)"
		fs.StringVar(inst, "instance", "", usage)
		fs.StringVar(inst, "i", "", "short for --instance")
	}
	return runFn
}

// parseInterspersed parses flags that may appear before or after positional
// arguments ("warden logs proxy -n 5"). The standard flag package stops at
// the first positional argument, so parsing resumes after each one.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func usageError(e *env, name, msg string) int {
	fmt.Fprintf(e.stderr, "warden %s: %s\n", name, msg)
	c := findCommand(name)
	fs := flag.NewFlagSet("warden "+c.name, flag.ContinueOnError)
	var ignored string
	defineFlags(c, fs, &ignored)
	printCommandUsage(e.stderr, c, fs)
	return ExitUsage
}

func printMainUsage(w io.Writer) {
	var b strings.Builder
	b.WriteString("Usage: warden <command> [flags]\n\n")
	b.WriteString("Warden runs a coding agent in a hardened container that can change the\n")
	b.WriteString("repository and nothing else, reaches only the domains you allow, and exposes only the ports\n")
	b.WriteString("you declare, on 127.0.0.1.\n\n")
	b.WriteString("Commands:\n")
	for _, c := range commands() {
		if c.hidden {
			continue
		}
		fmt.Fprintf(&b, "  %-8s  %s\n", c.name, c.summary)
	}
	b.WriteString("\nRun 'warden <command> --help' for a command's usage.\n")
	io.WriteString(w, b.String())
}

func printCommandUsage(w io.Writer, c *command, fs *flag.FlagSet) {
	synopsis := "warden " + c.name
	if c.args != "" {
		synopsis += " " + c.args
	}
	fmt.Fprintf(w, "Usage: %s\n\n%s\n", synopsis, c.detail)
	hasFlags := false
	fs.VisitAll(func(*flag.Flag) { hasFlags = true })
	if hasFlags {
		fmt.Fprint(w, "\nFlags:\n")
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
}

// jsonCommand defines a command with a --json flag and no arguments.
func jsonCommand(fn func(e *env, jsonOut bool) int) func(*flag.FlagSet) func(*env, []string) int {
	return func(fs *flag.FlagSet) func(*env, []string) int {
		jsonOut := fs.Bool("json", false, "print results as JSON")
		return func(e *env, pos []string) int {
			if len(pos) > 0 {
				return usageError(e, strings.TrimPrefix(fs.Name(), "warden "), "unexpected arguments: "+strings.Join(pos, " "))
			}
			return fn(e, *jsonOut)
		}
	}
}
