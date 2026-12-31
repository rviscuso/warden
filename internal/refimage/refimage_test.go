package refimage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/docker/dockertest"
)

var (
	goodID = "sha256:" + strings.Repeat("ab", 32)
	ctx    = context.Background()
)

func good() inspected {
	var im inspected
	im.ID, im.Os, im.Architecture = goodID, "linux", "amd64"
	im.Config.User = "65534:65534"
	im.Config.WorkingDir = "/workspace"
	im.Config.Env = []string{"PATH=/usr/bin", "HOME=/home/agent", "DISABLE_AUTOUPDATER=1"}
	return im
}

func inspectArgs(ref string) []string {
	return []string{"image", "inspect", "--format", "{{json .}}", ref}
}

func script(t *testing.T, f *dockertest.Fake, ref string, im inspected) {
	t.Helper()
	b, err := json.Marshal(im)
	if err != nil {
		t.Fatal(err)
	}
	f.On(inspectArgs(ref), dockertest.Response{Stdout: string(b) + "\n"})
}

func TestCheckPasses(t *testing.T) {
	f := dockertest.New(t)
	script(t, f, goodID, good())
	id, err := Check(ctx, f, goodID, "amd64")
	if err != nil || id != goodID {
		t.Fatalf("got %q, %v", id, err)
	}
}

func TestCheckRefuses(t *testing.T) {
	cases := map[string]struct {
		mut  func(*inspected)
		want string
	}{
		"root user":    {func(i *inspected) { i.Config.User = "root" }, "USER is root"},
		"uid 0":        {func(i *inspected) { i.Config.User = "0:1000" }, "USER is root"},
		"no user":      {func(i *inspected) { i.Config.User = "" }, "no USER"},
		"entrypoint":   {func(i *inspected) { i.Config.Entrypoint = []string{"/bin/sh"} }, "ENTRYPOINT"},
		"workdir":      {func(i *inspected) { i.Config.WorkingDir = "/" }, "WorkingDir"},
		"home":         {func(i *inspected) { i.Config.Env = []string{"HOME=/root", "DISABLE_AUTOUPDATER=1"} }, "HOME=/home/agent"},
		"autoupdater":  {func(i *inspected) { i.Config.Env = []string{"HOME=/home/agent"} }, "DISABLE_AUTOUPDATER=1"},
		"arch":         {func(i *inspected) { i.Architecture = "arm64" }, "Architecture"},
		"os":           {func(i *inspected) { i.Os = "windows" }, "Os"},
		"bad id":       {func(i *inspected) { i.ID = "sha256:xyz" }, "image ID"},
		"autoupd zero": {func(i *inspected) { i.Config.Env = []string{"HOME=/home/agent", "DISABLE_AUTOUPDATER=0"} }, "DISABLE_AUTOUPDATER=1"},
	}
	for name, c := range cases {
		f := dockertest.New(t)
		im := good()
		c.mut(&im)
		script(t, f, goodID, im)
		_, err := Check(ctx, f, goodID, "amd64")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

// An image with a CMD passes, as the reference image does with Debian's
// inherited CMD ["bash"]: Warden sets every container's entrypoint, so the
// CMD never runs.
func TestCheckAllowsACmd(t *testing.T) {
	f := dockertest.New(t)
	im := good()
	data, err := json.Marshal(im)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	json.Unmarshal(data, &raw)
	raw["Config"].(map[string]any)["Cmd"] = []string{"bash"}
	data, _ = json.Marshal(raw)
	f.On([]string{"image", "inspect", "--format", "{{json .}}", goodID}, dockertest.Response{Stdout: string(data)})
	if id, err := Check(ctx, f, goodID, "amd64"); err != nil || id != goodID {
		t.Fatalf("got %q, %v", id, err)
	}
}

func TestCheckNotLocal(t *testing.T) {
	f := dockertest.New(t)
	f.On(inspectArgs(goodID), dockertest.Response{ExitCode: 1, Stderr: "Error: No such image: " + goodID})
	if _, err := Check(ctx, f, goodID, "amd64"); !errors.Is(err, ErrNotLocal) {
		t.Fatalf("got %v", err)
	}
	f.On(inspectArgs(goodID), dockertest.Response{ExitCode: 1, Stderr: "permission denied"})
	if _, err := Check(ctx, f, goodID, "amd64"); err == nil || errors.Is(err, ErrNotLocal) {
		t.Fatalf("got %v", err)
	}
}

func stateDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// The context holds the embedded Dockerfile and nothing else, and is
// removed afterwards.
func TestBuild(t *testing.T) {
	st := stateDir(t)
	b, err := Prepare(st, os.Getuid(), bytes.NewReader(bytes.Repeat([]byte{7}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Run(ctx, dockertest.New(t), io.Discard); err == nil {
		t.Fatal("built without a Claude Code version")
	}
	for _, v := range []string{"", "latest", "2.1", "2.1.352\n", "2.1.352 --build-arg X=1"} {
		if b.SetClaudeVersion(v) == nil {
			t.Fatalf("version %q accepted", v)
		}
	}
	if err := b.SetClaudeVersion("2.1.352"); err != nil {
		t.Fatal(err)
	}
	if b.SetClaudeVersion("2.1.358") == nil || b.ClaudeVersion() != "2.1.352" {
		t.Fatal("version set twice")
	}
	if err := b.SetDockerfile(images.ControllerDockerfile); err != nil {
		t.Fatal(err)
	}
	f := dockertest.New(t)
	args := b.Args()
	want := []string{"buildx", "build", "--progress=plain", "--build-arg", "CLAUDE_VERSION=2.1.352", "--iidfile", filepath.Join(st, "build", strings.Repeat("07", 16), "iid"), filepath.Join(st, "build", strings.Repeat("07", 16), "context")}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Fatalf("args %v", args)
	}
	f.On(args, dockertest.Response{Do: func([]byte) {
		entries, _ := os.ReadDir(b.Context())
		if len(entries) != 1 || entries[0].Name() != "Dockerfile" {
			t.Errorf("context holds %v", entries)
		}
		got, _ := os.ReadFile(filepath.Join(b.Context(), "Dockerfile"))
		if !bytes.Equal(got, images.ControllerDockerfile) {
			t.Error("context Dockerfile isn't the embedded one")
		}
		for _, d := range []string{filepath.Join(st, "build"), b.dir, b.Context()} {
			if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v %v", d, fi.Mode(), err)
			}
		}
		os.WriteFile(b.iidFile(), []byte(goodID), 0o600)
	}})
	var out strings.Builder
	id, err := b.Run(ctx, f, &out)
	if err != nil || id != goodID {
		t.Fatalf("got %q, %v", id, err)
	}
	if err := b.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.dir); !os.IsNotExist(err) {
		t.Fatal("build dir left")
	}
}

func TestPrepareAlwaysFresh(t *testing.T) {
	st := stateDir(t)
	seed := bytes.Repeat([]byte{1}, 32)
	b, err := Prepare(st, os.Getuid(), bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
	if _, err := Prepare(st, os.Getuid(), bytes.NewReader(seed)); err == nil {
		t.Fatal("reused an existing build directory")
	}
	os.Chmod(filepath.Join(st, "build"), 0o755)
	if _, err := Prepare(st, os.Getuid(), nil); err == nil {
		t.Fatal("accepted a 0755 build directory")
	}
}

func TestBuildx(t *testing.T) {
	f := dockertest.New(t)
	f.On([]string{"buildx", "version"}, dockertest.Response{ExitCode: 1})
	if BuildxAvailable(ctx, f) {
		t.Fatal("missing buildx reported available")
	}
	f.On([]string{"buildx", "version"}, dockertest.Response{Stdout: "github.com/docker/buildx v0.20.0\n"})
	if !BuildxAvailable(ctx, f) {
		t.Fatal("buildx not found")
	}
}

func TestReusable(t *testing.T) {
	st := stateDir(t)
	f := dockertest.New(t)
	if rec, err := Reusable(ctx, f, st, "amd64"); rec != nil || err != nil {
		t.Fatalf("no record: %v %v", rec, err)
	}
	rec := Record{ImageID: goodID, DockerfileSHA256: images.DockerfileSHA256(), ClaudeVersion: "2.1.352", ClaudeChannel: "stable", BuiltAt: time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)}
	if err := SaveRecord(st, rec); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(RecordFile(st)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v %v", fi, err)
	}
	script(t, f, goodID, good())
	got, err := Reusable(ctx, f, st, "amd64")
	if err != nil || got == nil || !reflect.DeepEqual(*got, rec) {
		t.Fatalf("got %v, %v", got, err)
	}

	// Another Dockerfile: not reusable.
	other := rec
	other.DockerfileSHA256 = strings.Repeat("0", 64)
	SaveRecord(st, other)
	if got, err := Reusable(ctx, f, st, "amd64"); got != nil || err == nil {
		t.Fatalf("other Dockerfile: %v %v", got, err)
	}
	// Gone, or breaking the contract: not reusable.
	SaveRecord(st, rec)
	f.On(inspectArgs(goodID), dockertest.Response{ExitCode: 1, Stderr: "No such image"})
	if got, _ := Reusable(ctx, f, st, "amd64"); got != nil {
		t.Fatal("missing image reusable")
	}
	bad := good()
	bad.Config.User = "root"
	script(t, f, goodID, bad)
	if got, _ := Reusable(ctx, f, st, "amd64"); got != nil {
		t.Fatal("root image reusable")
	}
	// A record that names another image than inspect returns.
	moved := good()
	moved.ID = "sha256:" + strings.Repeat("cd", 32)
	script(t, f, goodID, moved)
	if got, _ := Reusable(ctx, f, st, "amd64"); got != nil {
		t.Fatal("mismatched ID reusable")
	}
	// A corrupt record is an error, not a default.
	os.WriteFile(RecordFile(st), []byte(`{"image_id":"latest"}`), 0o600)
	if got, err := Reusable(ctx, f, st, "amd64"); got != nil || err == nil {
		t.Fatalf("corrupt record: %v %v", got, err)
	}
	os.WriteFile(RecordFile(st), []byte(`{"image_id":"`+goodID+`","extra":1}`), 0o600)
	if _, err := LoadRecord(st); err == nil {
		t.Fatal("unknown field accepted")
	}
}

// The output streams through termsafe; a failed build is an error.
func TestBuildStreamsSafely(t *testing.T) {
	st := stateDir(t)
	b, err := Prepare(st, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetDockerfile(images.ControllerDockerfile); err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
	b.SetClaudeVersion("2.1.352")
	f := dockertest.New(t)
	f.On(b.Args(), dockertest.Response{ExitCode: 1, Stdout: "#5 RUN apt-get update\n", Stderr: "\x1b]52;c;cGF5bG9hZA==\x07\x1b[2Jfailed\n"})
	var out strings.Builder
	_, err = b.Run(ctx, f, &out)
	if err == nil || err.Error() != "docker buildx build: exit 1" {
		t.Fatalf("got %v", err)
	}
	if out.String() != "#5 RUN apt-get update\n]52;c;cGF5bG9hZA==[2Jfailed\n" {
		t.Fatalf("streamed %q", out.String())
	}
	// A build that "succeeds" without an ID file, or with a bad one, fails.
	f.On(b.Args(), dockertest.Response{})
	if _, err := b.Run(ctx, f, &out); err == nil {
		t.Fatal("no iid accepted")
	}
	os.WriteFile(b.iidFile(), []byte("latest"), 0o600)
	if _, err := b.Run(ctx, f, &out); err == nil {
		t.Fatal("bad iid accepted")
	}
}

// Each build's docker calls use its own empty Docker config, which buildx
// may fill and Remove deletes.
func TestBuildRunnerUsesItsOwnConfig(t *testing.T) {
	st := stateDir(t)
	b, err := Prepare(st, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	dc := filepath.Join(b.dir, "docker-config")
	if fi, err := os.Stat(dc); err != nil || fi.Mode().Perm() != 0o700 || !fi.IsDir() {
		t.Fatalf("%s: %v %v", dc, fi, err)
	}
	f := dockertest.New(t)
	br, err := b.Runner(f, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	f.On([]string{"buildx", "version"}, dockertest.Response{Stdout: "buildx v0.20.0\n", Do: func([]byte) {
		// What the real buildx does to DOCKER_CONFIG.
		os.WriteFile(filepath.Join(dc, ".token_seed"), []byte("x"), 0o600)
		os.Mkdir(filepath.Join(dc, "buildx"), 0o700)
	}})
	if !BuildxAvailable(ctx, br) {
		t.Fatal("buildx not found")
	}
	if got, ok := f.ConfigOf([]string{"buildx", "version"}); !ok || got != dc {
		t.Fatalf("buildx ran with DOCKER_CONFIG %q, want %q", got, dc)
	}
	if err := b.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dc); !os.IsNotExist(err) {
		t.Fatal("the build's Docker config was left")
	}
}

// onlyRun is a runner that can't change its Docker config.
type onlyRun struct{ docker.Runner }

func TestBuildRunnerRefusesARunnerWithoutScoping(t *testing.T) {
	b, err := Prepare(stateDir(t), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
	if _, err := b.Runner(onlyRun{dockertest.New(t)}, os.Getuid()); err == nil {
		t.Fatal("a runner that would use the shared Docker config was accepted")
	}
}

// The context gets exactly the Dockerfile given, once; Run refuses a
// context without one.
func TestSetDockerfile(t *testing.T) {
	st := stateDir(t)
	df, err := images.Dockerfile([]string{"python"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Prepare(st, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Remove()
	f := dockertest.New(t)
	if _, err := b.Run(ctx, f, io.Discard); err == nil || len(f.Calls) != 0 {
		t.Fatalf("built without a Dockerfile: %v %v", err, f.Calls)
	}
	if err := b.SetDockerfile(nil); err == nil {
		t.Fatal("an empty Dockerfile was accepted")
	}
	if err := b.SetDockerfile(df); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(b.Context(), "Dockerfile"))
	if err != nil || !bytes.Equal(got, df) {
		t.Fatalf("context Dockerfile differs: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(b.Context(), "Dockerfile")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := b.SetDockerfile(images.ControllerDockerfile); err == nil {
		t.Fatal("replaced the Dockerfile")
	}
}

// A record is reusable only for the Dockerfile this binary generates for
// the runtimes it records.
func TestReusableWithRuntimes(t *testing.T) {
	st := stateDir(t)
	f := dockertest.New(t)
	script(t, f, goodID, good())
	sum, err := images.DockerfileSHA256For([]string{"python"})
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{ImageID: goodID, DockerfileSHA256: sum, ClaudeVersion: "2.1.352", ClaudeChannel: "stable", Runtimes: []string{"python"}, BuiltAt: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)}
	SaveRecord(st, rec)
	if got, err := Reusable(ctx, f, st, "amd64"); err != nil || got == nil || !reflect.DeepEqual(got.Runtimes, []string{"python"}) {
		t.Fatalf("python build: %v %v", got, err)
	}
	// The reference Dockerfile's checksum with python recorded: not reusable.
	rec.DockerfileSHA256 = images.DockerfileSHA256()
	SaveRecord(st, rec)
	if got, err := Reusable(ctx, f, st, "amd64"); got != nil || err == nil {
		t.Fatalf("mismatched checksum: %v %v", got, err)
	}
	// A runtime this binary doesn't know: an error, not a default.
	os.WriteFile(RecordFile(st), []byte(`{"image_id":"`+goodID+`","dockerfile_sha256":"`+sum+`","claude_version":"2.1.352","claude_channel":"stable","runtimes":["cobol"],"built_at":"2026-12-16T00:00:00Z"}`), 0o600)
	if got, err := Reusable(ctx, f, st, "amd64"); got != nil || err == nil || !strings.Contains(err.Error(), "cobol") {
		t.Fatalf("unknown runtime: %v %v", got, err)
	}
}

// The record names the Claude Code version and channel; a record without
// them (from before Warden tracked them) or with bad ones is an error, and
// the channel is read back as written.
func TestRecordClaudeVersion(t *testing.T) {
	st := stateDir(t)
	f := dockertest.New(t)
	script(t, f, goodID, good())
	at := `,"built_at":"2026-12-16T00:00:00Z"}`
	head := `{"image_id":"` + goodID + `","dockerfile_sha256":"` + images.DockerfileSHA256() + `","runtimes":[]`
	for name, fields := range map[string]string{
		"none":        "",
		"no channel":  `,"claude_version":"2.1.352"`,
		"no version":  `,"claude_channel":"stable"`,
		"bad version": `,"claude_version":"2.1.352\n","claude_channel":"stable"`,
		"a word":      `,"claude_version":"latest","claude_channel":"stable"`,
		"bad channel": `,"claude_version":"2.1.352","claude_channel":"beta"`,
	} {
		os.WriteFile(RecordFile(st), []byte(head+fields+at), 0o600)
		if rec, err := LoadRecord(st); rec != nil || err == nil {
			t.Errorf("%s: %+v %v", name, rec, err)
		}
	}
	os.WriteFile(RecordFile(st), []byte(head+`,"claude_version":"2.1.358","claude_channel":"latest"`+at), 0o600)
	rec, err := Reusable(ctx, f, st, "amd64")
	if err != nil || rec.ClaudeVersion != "2.1.358" || rec.ClaudeChannel != "latest" {
		t.Fatalf("latest: %+v %v", rec, err)
	}
}

func TestTagName(t *testing.T) {
	rec := Record{ClaudeVersion: "2.1.352", DockerfileSHA256: "0123456789abcdef" + strings.Repeat("0", 48)}
	if got := TagName(rec); got != "warden-controller:2.1.352-0123456789ab" {
		t.Fatal(got)
	}
}
