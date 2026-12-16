package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rviscuso/warden/internal/paths"
)

// The test binary doubles as a fake docker CLI. Warden passes a clean
// environment, so helper mode is signalled through argv:
//
//	<test binary> -test.run=^TestHelperProcess$ -- warden-helper <mode> [args...]
func TestHelperProcess(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || i+2 >= len(os.Args) || os.Args[i+1] != "warden-helper" {
		return
	}
	mode, args := os.Args[i+2], os.Args[i+3:]
	switch mode {
	case "env":
		env := os.Environ()
		slices.Sort(env)
		fmt.Println(strings.Join(env, "\n"))
	case "args":
		for _, a := range args {
			fmt.Printf("[%s]\n", a)
		}
	case "pwd":
		wd, _ := os.Getwd()
		fmt.Println(wd)
	case "cat":
		io.Copy(os.Stdout, os.Stdin)
	case "exit":
		fmt.Fprint(os.Stdout, "out")
		fmt.Fprint(os.Stderr, "err")
		code, _ := strconv.Atoi(args[0])
		os.Exit(code)
	case "spew": // spew <stdout|stderr> <n|forever>
		w := os.Stdout
		if args[0] == "stderr" {
			w = os.Stderr
		}
		chunk := make([]byte, 4096)
		if args[1] == "forever" {
			for {
				if _, err := w.Write(chunk); err != nil {
					os.Exit(1)
				}
			}
		}
		n, _ := strconv.Atoi(args[1])
		w.Write(make([]byte, n))
	case "progress": // two lines, a pause between, on both streams
		fmt.Fprintln(os.Stdout, "step 1")
		time.Sleep(300 * time.Millisecond)
		fmt.Fprintln(os.Stderr, "step 2")
		os.Exit(3)
	case "sleep":
		d, _ := time.ParseDuration(args[0])
		time.Sleep(d)
		fmt.Print("woke")
	}
	os.Exit(0)
}

func helperArgs(mode string, args ...string) []string {
	return append([]string{"-test.run=^TestHelperProcess$", "--", "warden-helper", mode}, args...)
}

type setup struct {
	state string
	opts  Options
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	return &setup{state: state, opts: Options{
		Binary:   bin,
		Socket:   "/run/test/docker.sock",
		Home:     "/home/test",
		StateDir: state,
		UID:      os.Getuid(),
	}}
}

func (s *setup) runner(t *testing.T) *Exec {
	t.Helper()
	r, err := New(s.opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEnvironmentIsExactlyTheSanitizedOne(t *testing.T) {
	t.Setenv("DOCKER_HOST", "tcp://evil:2375")
	t.Setenv("DOCKER_CONTEXT", "evil")
	t.Setenv("DOCKER_CONFIG", "/evil")
	t.Setenv("DOCKER_CERT_PATH", "/evil")
	t.Setenv("COMPOSE_FILE", "/evil.yaml")
	t.Setenv("SOME_SECRET", "hunter2")
	s := newSetup(t)
	r := s.runner(t)
	out, errOut, code, err := r.Run(context.Background(), helperArgs("env"), nil)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v stderr %s", code, err, errOut)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	want := []string{
		"DOCKER_CONFIG=" + filepath.Join(s.state, "docker-config"),
		"DOCKER_HOST=unix:///run/test/docker.sock",
		"HOME=/home/test",
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("environment:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !slices.Equal(r.Env(), []string{want[3], want[2], want[1], want[0]}) {
		t.Fatalf("Env() = %v", r.Env())
	}
}

func TestArgvIsPassedVerbatim(t *testing.T) {
	r := newSetup(t).runner(t)
	tricky := []string{"a b", "$(id)", "; rm -rf /", "'quoted'", "`x`", "", "--flag=v w"}
	out, _, code, err := r.Run(context.Background(), helperArgs("args", tricky...), nil)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	var want strings.Builder
	for _, a := range tricky {
		fmt.Fprintf(&want, "[%s]\n", a)
	}
	if string(out) != want.String() {
		t.Fatalf("got\n%s\nwant\n%s", out, want.String())
	}
}

func TestWorkingDirectoryIsRoot(t *testing.T) {
	r := newSetup(t).runner(t)
	t.Chdir(t.TempDir()) // a directory that could hold an agent-written .env
	out, _, _, err := r.Run(context.Background(), helperArgs("pwd"), nil)
	if err != nil || strings.TrimSpace(string(out)) != "/" {
		t.Fatalf("pwd %q err %v", out, err)
	}
}

func TestStdin(t *testing.T) {
	r := newSetup(t).runner(t)
	out, _, _, err := r.Run(context.Background(), helperArgs("cat"), strings.NewReader("hello"))
	if err != nil || string(out) != "hello" {
		t.Fatalf("out %q err %v", out, err)
	}
}

func TestNonZeroExitIsNotAnError(t *testing.T) {
	r := newSetup(t).runner(t)
	out, errOut, code, err := r.Run(context.Background(), helperArgs("exit", "3"), nil)
	if err != nil || code != 3 || string(out) != "out" || string(errOut) != "err" {
		t.Fatalf("out %q stderr %q code %d err %v", out, errOut, code, err)
	}
}

func TestDefaultTimeout(t *testing.T) {
	s := newSetup(t)
	s.opts.Timeout = 200 * time.Millisecond
	r := s.runner(t)
	start := time.Now()
	_, _, code, err := r.Run(context.Background(), helperArgs("sleep", "20s"), nil)
	if !errors.Is(err, context.DeadlineExceeded) || code != -1 {
		t.Fatalf("code %d err %v", code, err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("timeout took %v", elapsed)
	}
}

func TestCallerDeadlineOverridesDefault(t *testing.T) {
	s := newSetup(t)
	s.opts.Timeout = 50 * time.Millisecond
	r := s.runner(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, _, code, err := r.Run(ctx, helperArgs("sleep", "300ms"), nil)
	if err != nil || code != 0 || string(out) != "woke" {
		t.Fatalf("out %q code %d err %v", out, code, err)
	}
}

func TestDefaultTimeoutValue(t *testing.T) {
	if r := newSetup(t).runner(t); r.timeout != 30*time.Second {
		t.Fatalf("default timeout %v", r.timeout)
	}
	if ComposeTimeout != 5*time.Minute {
		t.Fatalf("compose timeout %v", ComposeTimeout)
	}
}

func TestMissingBinaryIsAnError(t *testing.T) {
	s := newSetup(t)
	s.opts.Binary = filepath.Join(t.TempDir(), "no-docker")
	r := s.runner(t)
	if _, _, code, err := r.Run(context.Background(), []string{"version"}, nil); err == nil || code != -1 {
		t.Fatalf("code %d err %v", code, err)
	}
}

func TestDockerConfigCreated(t *testing.T) {
	s := newSetup(t)
	s.runner(t)
	dc := filepath.Join(s.state, "docker-config")
	fi, err := os.Lstat(dc)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("docker-config mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(dc)
	if len(entries) != 0 {
		t.Fatalf("docker-config not empty: %v", entries)
	}
	s.runner(t) // an existing correct directory is accepted
}

func TestDockerConfigLoosePermissions(t *testing.T) {
	s := newSetup(t)
	dc := filepath.Join(s.state, "docker-config")
	if err := os.Mkdir(dc, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dc, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := New(s.opts)
	var de *paths.DirError
	if !errors.As(err, &de) || de.Fix != "chmod 700 "+paths.ShellQuote(dc) {
		t.Fatalf("got %v", err)
	}
	if fi, _ := os.Stat(dc); fi.Mode().Perm() != 0o755 {
		t.Fatalf("permissions were changed to %v", fi.Mode().Perm())
	}
}

func TestDockerConfigWrongOwner(t *testing.T) {
	s := newSetup(t)
	if err := os.Mkdir(filepath.Join(s.state, "docker-config"), 0o700); err != nil {
		t.Fatal(err)
	}
	// We can't chown without root, so check the state dir against another
	// UID: it fails before docker-config is touched, with a chown fix.
	s.opts.UID = os.Getuid() + 1
	_, err := New(s.opts)
	var de *paths.DirError
	if !errors.As(err, &de) || !strings.HasPrefix(de.Fix, "sudo chown ") {
		t.Fatalf("got %v", err)
	}
}

func TestDockerConfigWrongOwnerDirect(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "docker-config")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	err := ensurePrivateDir(dir, os.Getuid()+1)
	var de *paths.DirError
	if !errors.As(err, &de) || !strings.Contains(de.Problem, "owned by uid") {
		t.Fatalf("got %v", err)
	}
}

func TestDockerConfigSymlinkRefused(t *testing.T) {
	s := newSetup(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(s.state, "docker-config")); err != nil {
		t.Fatal(err)
	}
	if _, err := New(s.opts); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("got %v", err)
	}
}

func TestStateDirMustExist(t *testing.T) {
	s := newSetup(t)
	s.opts.StateDir = filepath.Join(t.TempDir(), "missing")
	_, err := New(s.opts)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "run warden init") {
		t.Fatalf("got %v", err)
	}
	if _, statErr := os.Stat(s.opts.StateDir); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatal("New created the state directory")
	}
}

func TestStateDirLoosePermissions(t *testing.T) {
	s := newSetup(t)
	if err := os.Chmod(s.state, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New(s.opts); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("got %v", err)
	}
}

func TestNewRejectsRelativePaths(t *testing.T) {
	for name, mod := range map[string]func(*Options){
		"binary":       func(o *Options) { o.Binary = "docker" },
		"socket":       func(o *Options) { o.Socket = "docker.sock" },
		"empty socket": func(o *Options) { o.Socket = "" },
		"home":         func(o *Options) { o.Home = "~" },
		"state":        func(o *Options) { o.StateDir = "state" },
	} {
		s := newSetup(t)
		mod(&s.opts)
		if _, err := New(s.opts); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestFindBinary(t *testing.T) {
	dir := t.TempDir()
	notExec := filepath.Join(dir, "not-exec")
	os.WriteFile(notExec, nil, 0o644)
	aDir := filepath.Join(dir, "a-dir")
	os.Mkdir(aDir, 0o755)
	good := filepath.Join(dir, "docker")
	os.WriteFile(good, nil, 0o755)
	second := filepath.Join(dir, "docker2")
	os.WriteFile(second, nil, 0o755)
	link := filepath.Join(dir, "link")
	os.Symlink(good, link)

	got, err := FindBinary([]string{filepath.Join(dir, "missing"), notExec, aDir, good, second})
	if err != nil || got != good {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := FindBinary([]string{link}); err != nil || got != link {
		t.Fatalf("symlinked binary: got %q, %v", got, err)
	}
	if _, err := FindBinary([]string{notExec, aDir}); err == nil {
		t.Fatal("expected not found")
	}
	if _, err := FindBinary([]string{"docker"}); err == nil {
		t.Fatal("relative candidate accepted")
	}
	if _, err := FindBinary(nil); err == nil {
		t.Fatal("expected not found for no candidates")
	}
}

func TestBinaryPaths(t *testing.T) {
	if !slices.Equal(BinaryPaths, []string{"/usr/bin/docker", "/usr/local/bin/docker"}) {
		t.Fatalf("BinaryPaths = %v", BinaryPaths)
	}
}

func TestMaxOutputValue(t *testing.T) {
	if MaxOutput != 16<<20 {
		t.Fatalf("MaxOutput = %d", MaxOutput)
	}
}

func TestOutputAtCapIsKept(t *testing.T) {
	r := newSetup(t).runner(t)
	r.maxOutput = 1024
	for _, stream := range []string{"stdout", "stderr"} {
		out, errOut, code, err := r.Run(context.Background(), helperArgs("spew", stream, "1024"), nil)
		if err != nil || code != 0 || len(out)+len(errOut) != 1024 {
			t.Errorf("%s: len %d+%d code %d err %v", stream, len(out), len(errOut), code, err)
		}
	}
}

func TestOutputOverCapIsAnError(t *testing.T) {
	r := newSetup(t).runner(t)
	r.maxOutput = 1024
	for _, stream := range []string{"stdout", "stderr"} {
		out, errOut, code, err := r.Run(context.Background(), helperArgs("spew", stream, "1025"), nil)
		if err == nil || !strings.Contains(err.Error(), stream+" exceeded 1024 bytes") {
			t.Errorf("%s: err %v", stream, err)
		}
		if out != nil || errOut != nil || code != -1 {
			t.Errorf("%s: output must be discarded, got %d+%d bytes, code %d", stream, len(out), len(errOut), code)
		}
	}
}

func TestOutputOverflowKillsDocker(t *testing.T) {
	// A command that would write forever is stopped at the cap, long
	// before the runner's timeout.
	s := newSetup(t)
	s.opts.Timeout = 20 * time.Second
	r := s.runner(t)
	r.maxOutput = 64 << 10
	start := time.Now()
	_, _, _, err := r.Run(context.Background(), helperArgs("spew", "stdout", "forever"), nil)
	if err == nil || !strings.Contains(err.Error(), "stdout exceeded") {
		t.Fatalf("err %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("took %v: overflow didn't stop docker", elapsed)
	}
}

func TestCappedBuffer(t *testing.T) {
	calls := 0
	b := &cappedBuffer{limit: 5, onOverflow: func() { calls++ }}
	for _, w := range []string{"ab", "cde"} {
		if n, err := b.Write([]byte(w)); n != len(w) || err != nil {
			t.Fatalf("write %q: %d %v", w, n, err)
		}
	}
	if string(b.Bytes()) != "abcde" || b.overflowed() {
		t.Fatalf("at cap: %q %v", b.Bytes(), b.overflowed())
	}
	if n, err := b.Write([]byte("f")); n != 1 || err != nil {
		t.Fatalf("overflow write: %d %v", n, err)
	}
	b.Write([]byte("more"))
	if !b.overflowed() || calls != 1 || len(b.Bytes()) != 0 {
		t.Fatalf("after overflow: %v, %d calls, %q", b.overflowed(), calls, b.Bytes())
	}
}

func TestDockerConfigMustBeEmpty(t *testing.T) {
	for _, entry := range []string{"config.json", "cli-plugins", ".hidden"} {
		s := newSetup(t)
		dc := filepath.Join(s.state, "docker-config")
		if err := os.Mkdir(dc, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dc, entry)
		if entry == "cli-plugins" {
			os.Mkdir(p, 0o700)
		} else {
			os.WriteFile(p, []byte(`{"credsStore":"evil"}`), 0o600)
		}
		_, err := New(s.opts)
		var de *paths.DirError
		if !errors.As(err, &de) {
			t.Fatalf("%s: got %v", entry, err)
		}
		if !strings.Contains(de.Problem, "must be empty but contains "+entry) {
			t.Errorf("%s: problem %q", entry, de.Problem)
		}
		if de.Fix != "rm -r "+paths.ShellQuote(dc)+" && warden init" {
			t.Errorf("%s: fix %q", entry, de.Fix)
		}
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s: New removed it: %v", entry, err)
		}
	}
}

func TestDockerConfigEmptyAfterFix(t *testing.T) {
	// Following the fix (removing the directory) lets New recreate it.
	s := newSetup(t)
	dc := filepath.Join(s.state, "docker-config")
	os.Mkdir(dc, 0o700)
	os.WriteFile(filepath.Join(dc, "config.json"), nil, 0o600)
	if _, err := New(s.opts); err == nil {
		t.Fatal("expected an error")
	}
	if err := os.RemoveAll(dc); err != nil {
		t.Fatal(err)
	}
	s.runner(t)
}

// syncBuffer records writes with their arrival time.
type syncBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	times []time.Time
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.times = append(b.times, time.Now())
	return b.buf.Write(p)
}

// Stream delivers output as it arrives, both streams to one writer, with
// the exit code and the sanitized environment.
func TestStream(t *testing.T) {
	r := newSetup(t).runner(t)
	var w syncBuffer
	start := time.Now()
	code, err := r.Stream(context.Background(), helperArgs("progress"), &w)
	if err != nil || code != 3 {
		t.Fatalf("code %d err %v", code, err)
	}
	if w.buf.String() != "step 1\nstep 2\n" {
		t.Fatalf("output %q", w.buf.String())
	}
	if len(w.times) < 2 || w.times[0].Sub(start) >= 300*time.Millisecond {
		t.Fatalf("output not streamed: first write after %v", w.times[0].Sub(start))
	}

	var env syncBuffer
	if code, err := r.Stream(context.Background(), helperArgs("env"), &env); err != nil || code != 0 {
		t.Fatalf("env: %d %v", code, err)
	}
	if strings.Contains(env.buf.String(), "GOTMPDIR") || !strings.Contains(env.buf.String(), "DOCKER_CONFIG=") {
		t.Fatalf("environment not sanitized:\n%s", env.buf.String())
	}
}

func TestStreamTimeout(t *testing.T) {
	r := newSetup(t).runner(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var w syncBuffer
	if _, err := r.Stream(ctx, helperArgs("sleep", "10s"), &w); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

// TestInteractive: the streams go to docker as given, the environment is
// the sanitized one, a non-zero exit is a code and no error, and there is
// no timeout of its own: only ctx ends it.
func TestInteractive(t *testing.T) {
	s := newSetup(t)
	s.opts.Timeout = 50 * time.Millisecond // must not apply
	r := s.runner(t)
	var out, errb bytes.Buffer
	code, err := r.Interactive(context.Background(), helperArgs("cat"), strings.NewReader("typed"), &out, &errb)
	if err != nil || code != 0 || out.String() != "typed" {
		t.Fatalf("cat: %d %v %q", code, err, out.String())
	}
	out.Reset()
	if code, err := r.Interactive(context.Background(), helperArgs("exit", "1"), nil, &out, &errb); err != nil || code != 1 || out.String() != "out" {
		t.Fatalf("exit 1: %d %v %q", code, err, out.String())
	}
	out.Reset()
	if code, err := r.Interactive(context.Background(), helperArgs("env"), nil, &out, &errb); err != nil || code != 0 ||
		strings.Contains(out.String(), "GOTMPDIR") || !strings.Contains(out.String(), "DOCKER_CONFIG=") {
		t.Fatalf("env: %d %v\n%s", code, err, out.String())
	}
	if code, err := r.Interactive(context.Background(), helperArgs("sleep", "200ms"), nil, &out, &errb); err != nil || code != 0 {
		t.Fatalf("outlived the runner's timeout? %d %v", code, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := r.Interactive(ctx, helperArgs("sleep", "10s"), nil, &out, &errb); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx: %v", err)
	}
}

// WithConfig runs docker with another, empty DOCKER_CONFIG and changes
// nothing else, in the new runner or the old one.
func TestWithConfig(t *testing.T) {
	s := newSetup(t)
	r := s.runner(t)
	dir := filepath.Join(t.TempDir(), "build-config")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	scoped, err := r.WithConfig(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := scoped.(Streamer); !ok {
		t.Fatal("the scoped runner cannot stream")
	}
	env := func(r Runner) []string {
		out, _, code, err := r.Run(context.Background(), helperArgs("env"), nil)
		if err != nil || code != 0 {
			t.Fatalf("code %d err %v", code, err)
		}
		return strings.Split(strings.TrimSpace(string(out)), "\n")
	}
	want := []string{
		"DOCKER_CONFIG=" + dir,
		"DOCKER_HOST=unix:///run/test/docker.sock",
		"HOME=/home/test",
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	}
	if got := env(scoped); !slices.Equal(got, want) {
		t.Fatalf("scoped environment:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	want[0] = "DOCKER_CONFIG=" + filepath.Join(s.state, "docker-config")
	if got := env(r); !slices.Equal(got, want) {
		t.Fatalf("the original runner changed:\n%s", strings.Join(got, "\n"))
	}
	var w syncBuffer
	if _, err := scoped.(Streamer).Stream(context.Background(), helperArgs("env"), &w); err != nil || !strings.Contains(w.buf.String(), "DOCKER_CONFIG="+dir+"\n") {
		t.Fatalf("Stream: %v\n%s", err, w.buf.String())
	}
}

// The scoped directory gets the same checks as <state>/docker-config.
func TestWithConfigRefuses(t *testing.T) {
	r := newSetup(t).runner(t)
	base := t.TempDir()
	mk := func(name string, mode os.FileMode, entry string) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if entry != "" {
			if err := os.WriteFile(filepath.Join(d, entry), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(mk("target", 0o700, ""), link); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"relative":  "build-config",
		"empty":     "",
		"missing":   filepath.Join(base, "missing"),
		"loose":     mk("loose", 0o755, ""),
		"non-empty": mk("full", 0o700, "config.json"),
		"symlink":   link,
	} {
		if _, err := r.WithConfig(dir, os.Getuid()); err == nil {
			t.Errorf("%s: accepted %q", name, dir)
		}
	}
	if _, err := r.WithConfig(mk("other-owner", 0o700, ""), os.Getuid()+1); err == nil {
		t.Error("accepted a directory owned by another user")
	}
}
