// Package dockertest provides a scripted docker.Runner for tests. Any call
// that wasn't scripted fails the test, so tests notice unexpected docker
// invocations instead of passing by accident.
package dockertest

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/rviscuso/warden/internal/docker"
)

// Response is what one scripted invocation returns.
type Response struct {
	Stdout, Stderr string
	ExitCode       int
	Err            error
	// Do, if set, runs when the call is made, with its stdin: a stand-in
	// for what the real command would do (a container writing a file).
	Do func(stdin []byte)
}

// Fake is a docker.Runner that answers from a script keyed by the
// space-joined argv.
type Fake struct {
	t     testing.TB
	mu    sync.Mutex
	resp  map[string]Response
	Calls [][]string
	// Stdins holds each call's stdin (nil if none), parallel to Calls.
	Stdins [][]byte
	// Configs holds the DOCKER_CONFIG each call ran with, parallel to
	// Calls: "" for the shared one, otherwise the directory given to
	// WithConfig.
	Configs []string
}

// New returns an empty Fake bound to t.
func New(t testing.TB) *Fake {
	return &Fake{t: t, resp: make(map[string]Response)}
}

// On scripts the response for argv.
func (f *Fake) On(argv []string, r Response) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resp[strings.Join(argv, " ")] = r
	return f
}

// OnFile scripts a successful call whose stdout is the content of a file
// (a recorded fixture).
func (f *Fake) OnFile(argv []string, path string) *Fake {
	f.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatalf("fixture %s: %v", path, err)
	}
	return f.On(argv, Response{Stdout: string(data)})
}

// Run implements docker.Runner.
func (f *Fake) Run(ctx context.Context, args []string, stdin io.Reader) ([]byte, []byte, int, error) {
	return f.run(ctx, args, stdin, "")
}

func (f *Fake) run(ctx context.Context, args []string, stdin io.Reader, config string) ([]byte, []byte, int, error) {
	// Like the real runner: a call on a context that is already done doesn't
	// run. It isn't recorded either.
	if err := ctx.Err(); err != nil {
		return nil, nil, -1, fmt.Errorf("docker %s: %w", strings.Join(args, " "), err)
	}
	var in []byte
	if stdin != nil {
		in, _ = io.ReadAll(stdin)
	}
	f.mu.Lock()
	f.Calls = append(f.Calls, append([]string(nil), args...))
	f.Stdins = append(f.Stdins, in)
	f.Configs = append(f.Configs, config)
	r, ok := f.resp[strings.Join(args, " ")]
	f.mu.Unlock()
	if ok && r.Do != nil {
		r.Do(in)
	}
	if !ok {
		f.t.Errorf("unexpected docker call: docker %s", strings.Join(args, " "))
		return nil, nil, -1, fmt.Errorf("dockertest: unscripted call")
	}
	return []byte(r.Stdout), []byte(r.Stderr), r.ExitCode, r.Err
}

// Called reports whether argv was invoked.
func (f *Fake) Called(argv []string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := strings.Join(argv, " ")
	for _, c := range f.Calls {
		if strings.Join(c, " ") == want {
			return true
		}
	}
	return false
}

// Stream implements docker.Streamer from the same script: the response's
// Stdout then Stderr are written to w.
func (f *Fake) Stream(ctx context.Context, args []string, w io.Writer) (int, error) {
	stdout, stderr, code, err := f.Run(ctx, args, nil)
	w.Write(stdout)
	w.Write(stderr)
	return code, err
}

// Interactive implements docker.Interactive from the same script: the
// response's Stdout and Stderr are written to stdout and stderr. stdin
// isn't read: a terminal session has no end to read to.
func (f *Fake) Interactive(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	o, e, code, err := f.Run(ctx, args, nil)
	stdout.Write(o)
	stderr.Write(e)
	return code, err
}

// WithConfig implements docker.ConfigScoper. Like the real runner, it
// requires dir to exist and be empty. Calls through the returned runner
// share f's script and are recorded in f, with dir in Configs.
func (f *Fake) WithConfig(dir string, uid int) (docker.Runner, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("dockertest: %w", err)
	}
	if len(entries) != 0 {
		return nil, fmt.Errorf("dockertest: %s is not empty", dir)
	}
	return &scoped{f: f, dir: dir}, nil
}

// ConfigOf returns the DOCKER_CONFIG the first call to argv ran with ("" for
// the shared one), and whether there was such a call.
func (f *Fake) ConfigOf(argv []string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := strings.Join(argv, " ")
	for i, c := range f.Calls {
		if strings.Join(c, " ") == want {
			return f.Configs[i], true
		}
	}
	return "", false
}

type scoped struct {
	f   *Fake
	dir string
}

func (s *scoped) Run(ctx context.Context, args []string, stdin io.Reader) ([]byte, []byte, int, error) {
	return s.f.run(ctx, args, stdin, s.dir)
}

func (s *scoped) Stream(ctx context.Context, args []string, w io.Writer) (int, error) {
	stdout, stderr, code, err := s.Run(ctx, args, nil)
	w.Write(stdout)
	w.Write(stderr)
	return code, err
}
