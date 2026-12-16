// Package docker runs the docker CLI. Everything that talks to Docker goes
// through the Runner interface, so tests need no daemon.
//
// The exec implementation finds docker at a fixed path (never $PATH), runs
// it with argv only (never a shell), with a fixed environment that inherits
// nothing from Warden's own (no DOCKER_HOST, DOCKER_CONTEXT, credential
// helpers or plugins from the user's Docker config), from "/" as the working
// directory, and with a timeout on every call.
package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rviscuso/warden/internal/paths"
)

// Timeouts. DefaultTimeout applies when the caller's context has no
// deadline; a caller overrides it by passing a context with one.
const (
	DefaultTimeout = 30 * time.Second
	ComposeTimeout = 5 * time.Minute // docker compose up / down
)

// SafePath is the only PATH the docker CLI sees.
const SafePath = "/usr/sbin:/usr/bin:/sbin:/bin"

// BinaryPaths are the only places Warden looks for the docker CLI.
var BinaryPaths = []string{"/usr/bin/docker", "/usr/local/bin/docker"}

// Runner runs one docker CLI invocation.
//
// err is non-nil only when docker could not be run or did not finish
// (not found, timed out, killed). A command that ran and exited non-zero
// returns its exit code with err == nil; callers must check both.
type Runner interface {
	Run(ctx context.Context, args []string, stdin io.Reader) (stdout, stderr []byte, exitCode int, err error)
}

// Streamer runs one docker CLI invocation with stdout and stderr copied to
// w as they arrive, for long commands whose progress the user watches (a
// build). w gets both streams; it must not need them apart. The error rules
// are Runner's.
type Streamer interface {
	Stream(ctx context.Context, args []string, w io.Writer) (exitCode int, err error)
}

// Interactive runs one docker CLI invocation connected straight to the
// user's terminal (docker attach): stdin, stdout and stderr are handed to
// docker as they are, so it can put the terminal in raw mode. There is no
// timeout: it ends when docker exits or ctx is done. The error rules are
// Runner's.
type Interactive interface {
	Interactive(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (exitCode int, err error)
}

// FindBinary returns the first candidate that is an executable regular
// file. Candidates must be absolute.
func FindBinary(candidates []string) (string, error) {
	for _, c := range candidates {
		if !filepath.IsAbs(c) {
			return "", fmt.Errorf("docker binary candidate %q is not an absolute path", c)
		}
		fi, err := os.Stat(c)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			continue
		}
		return c, nil
	}
	return "", fmt.Errorf("docker CLI not found at any of %v", candidates)
}

// Options configure an Exec runner.
type Options struct {
	Binary   string // absolute path of the docker CLI, usually from FindBinary
	Socket   string // absolute path of the daemon's socket (from config)
	Home     string // the user's home directory
	StateDir string // Warden's state directory; must exist (created by init)
	UID      int    // the invoking user; owns StateDir and docker-config
	Timeout  time.Duration
}

// Exec runs the real docker CLI.
type Exec struct {
	binary  string
	env     []string
	timeout time.Duration
	// maxOutput overrides MaxOutput (tests only; 0 means MaxOutput).
	maxOutput int
}

var _ Runner = (*Exec)(nil)
var _ Streamer = (*Exec)(nil)
var _ Interactive = (*Exec)(nil)

// New validates opts and prepares <state>/docker-config: created with mode
// 0700 if missing; if it exists, it must already be a 0700 directory owned
// by the user, and it must be empty (see checkEmpty). Nothing is ever
// chmod-ed, chown-ed or cleaned up.
func New(opts Options) (*Exec, error) {
	for name, p := range map[string]string{
		"docker binary": opts.Binary, "socket": opts.Socket,
		"home": opts.Home, "state directory": opts.StateDir,
	} {
		if p == "" || !filepath.IsAbs(p) {
			return nil, fmt.Errorf("docker: %s %q is not an absolute path", name, p)
		}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if err := paths.CheckDir(opts.StateDir, opts.UID); err != nil {
		return nil, fmt.Errorf("docker: state directory: %w", err)
	}
	dockerConfig := filepath.Join(opts.StateDir, "docker-config")
	if err := ensurePrivateDir(dockerConfig, opts.UID); err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	if err := checkEmpty(dockerConfig); err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	return &Exec{
		binary: opts.Binary,
		env: []string{
			"PATH=" + SafePath,
			"HOME=" + opts.Home,
			"DOCKER_HOST=unix://" + opts.Socket,
			"DOCKER_CONFIG=" + dockerConfig,
		},
		timeout: timeout,
	}, nil
}

// ConfigScoper is a runner that can run docker with another DOCKER_CONFIG
// directory. docker buildx writes its own state into DOCKER_CONFIG (a
// buildx/ directory and .token_seed files), which would leave the shared
// <state>/docker-config non-empty and stop every later command. A build
// runs with a throwaway directory instead, deleted with the build.
type ConfigScoper interface {
	WithConfig(dir string, uid int) (Runner, error)
}

var _ ConfigScoper = (*Exec)(nil)

// WithConfig returns a runner that is e with DOCKER_CONFIG=dir. dir must be
// absolute, a 0700 directory owned by uid, and empty, like
// <state>/docker-config when New runs. e itself is unchanged.
func (e *Exec) WithConfig(dir string, uid int) (Runner, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("docker: config directory %q is not an absolute path", dir)
	}
	if err := paths.CheckDir(dir, uid); err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	if err := checkEmpty(dir); err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	c := *e
	c.env = slices.Clone(e.env)
	replaced := false
	for i, kv := range c.env {
		if strings.HasPrefix(kv, "DOCKER_CONFIG=") {
			c.env[i] = "DOCKER_CONFIG=" + dir
			replaced = true
		}
	}
	if !replaced {
		return nil, errors.New("docker: the runner has no DOCKER_CONFIG to replace")
	}
	return &c, nil
}

func ensurePrivateDir(dir string, uid int) error {
	err := paths.CheckDir(dir, uid)
	if !errors.Is(err, fs.ErrNotExist) {
		return err // nil, or unsafe: never repaired here
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	// Re-check what is actually there now (umask, or a concurrent creator).
	return paths.CheckDir(dir, uid)
}

// checkEmpty requires dir to have no entries. Anything in DOCKER_CONFIG
// changes what the docker CLI does: config.json can name credential helpers
// (programs docker runs) and cli-plugins/ can shadow docker compose.
func checkEmpty(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read %s: %w", dir, err)
	}
	if len(entries) == 0 {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return &paths.DirError{
		Path:    dir,
		Problem: fmt.Sprintf("must be empty but contains %s (Warden's docker CLI config must not name credential helpers or plugins)", strings.Join(names, ", ")),
		// Only init recreates it: check and up create nothing.
		Fix: "rm -r " + paths.ShellQuote(dir) + " && warden init",
	}
}

// Env returns the exact environment docker runs with.
func (e *Exec) Env() []string { return slices.Clone(e.env) }

// Run runs docker with args as argv. If ctx has no deadline, the runner's
// timeout applies.
func (e *Exec) Run(ctx context.Context, args []string, stdin io.Reader) ([]byte, []byte, int, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.timeout)
		defer cancel()
	}
	// Overflowing either stream kills docker at once (no point reading
	// further) and fails the call: output is never silently truncated.
	runCtx, kill := context.WithCancel(ctx)
	defer kill()
	limit := e.maxOutput
	if limit <= 0 {
		limit = MaxOutput
	}
	stdout := &cappedBuffer{limit: limit, onOverflow: kill}
	stderr := &cappedBuffer{limit: limit, onOverflow: kill}

	cmd := exec.CommandContext(runCtx, e.binary, args...)
	cmd.Env = slices.Clone(e.env)
	cmd.Dir = "/"
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// If docker leaves a child holding our pipes, don't wait forever.
	cmd.WaitDelay = 5 * time.Second

	err := cmd.Run()
	for _, s := range []struct {
		name string
		b    *cappedBuffer
	}{{"stdout", stdout}, {"stderr", stderr}} {
		if s.b.overflowed() {
			return nil, nil, -1, fmt.Errorf("docker %s: %s exceeded %d bytes; output discarded", describe(args), s.name, limit)
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return stdout.Bytes(), stderr.Bytes(), -1, fmt.Errorf("docker %s: %w", describe(args), ctxErr)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if exitErr.Exited() {
			return stdout.Bytes(), stderr.Bytes(), exitErr.ExitCode(), nil
		}
		return stdout.Bytes(), stderr.Bytes(), -1, fmt.Errorf("docker %s: %v", describe(args), exitErr)
	}
	if err != nil {
		return stdout.Bytes(), stderr.Bytes(), -1, fmt.Errorf("docker %s: %w", describe(args), err)
	}
	return stdout.Bytes(), stderr.Bytes(), 0, nil
}

func describe(args []string) string {
	if len(args) == 0 {
		return "(no arguments)"
	}
	return args[0]
}

// MaxOutput caps each of stdout and stderr per call.
const MaxOutput = 16 << 20 // 16 MiB

// cappedBuffer collects up to limit bytes. Past the limit it records the
// overflow, calls onOverflow once and drops further bytes, still reporting
// them as written so the copying goroutine never blocks the child.
type cappedBuffer struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	limit      int
	overflow   bool
	onOverflow func()
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.overflow {
		return len(p), nil
	}
	if b.buf.Len()+len(p) > b.limit {
		b.overflow = true
		b.buf.Reset()
		if b.onOverflow != nil {
			b.onOverflow()
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *cappedBuffer) overflowed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overflow
}

func (b *cappedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Bytes()
}

// Stream runs docker with args as argv, copying its output to w as it
// arrives. If ctx has no deadline, the runner's timeout applies. Nothing
// is buffered, so there is no output cap.
func (e *Exec) Stream(ctx context.Context, args []string, w io.Writer) (int, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, e.binary, args...)
	cmd.Env = slices.Clone(e.env)
	cmd.Dir = "/"
	cmd.Stdout = w
	cmd.Stderr = w // the same writer: os/exec serializes the two streams
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return -1, fmt.Errorf("docker %s: %w", describe(args), ctxErr)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if exitErr.Exited() {
			return exitErr.ExitCode(), nil
		}
		return -1, fmt.Errorf("docker %s: %v", describe(args), exitErr)
	}
	if err != nil {
		return -1, fmt.Errorf("docker %s: %w", describe(args), err)
	}
	return 0, nil
}

// Interactive runs docker with args as argv on the given streams, with no
// timeout and nothing captured. Pass the *os.File of a terminal: os/exec
// gives a file's descriptor to docker directly, so docker sees the
// terminal itself.
func (e *Exec) Interactive(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	cmd := exec.CommandContext(ctx, e.binary, args...)
	cmd.Env = slices.Clone(e.env)
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return -1, fmt.Errorf("docker %s: %w", describe(args), ctxErr)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if exitErr.Exited() {
			return exitErr.ExitCode(), nil
		}
		return -1, fmt.Errorf("docker %s: %v", describe(args), exitErr)
	}
	if err != nil {
		return -1, fmt.Errorf("docker %s: %w", describe(args), err)
	}
	return 0, nil
}
