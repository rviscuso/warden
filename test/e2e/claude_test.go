//go:build e2e

package e2e

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/claudever"
)

// claudeVersionOf runs claude --version in image: no network, no
// capabilities, the agent's UID.
func claudeVersionOf(t *testing.T, image string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	name := "warden-e2e-" + randomSuffix(t)
	recordContainer(t, name)
	out, errOut, code, err := dockerRunner(t).Run(ctx, []string{"run", "--rm", "--name", name, "--label", "warden.e2e=1",
		"--network", "none", "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"--pull", "never", "--entrypoint", "claude", image, "--version"}, nil)
	if err != nil || code != 0 {
		t.Fatalf("claude --version in %s: exit %d, %v: %s", image, code, err, errOut)
	}
	return firstLine(strings.TrimSpace(string(out)))
}

// buildVerify builds the claude-verify stage of dockerfile for version and
// returns whether it succeeded, removing any image it made. Nothing is
// pushed or tagged.
func buildVerify(t *testing.T, dockerfile, version string) bool {
	t.Helper()
	dir := t.TempDir()
	ctxDir := filepath.Join(dir, "context")
	if err := os.Mkdir(ctxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	iid := filepath.Join(dir, "iid")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	r := dockerRunner(t)
	out, errOut, code, err := r.Run(ctx, []string{"buildx", "build", "--progress=plain", "--target", "claude-verify",
		"--build-arg", "CLAUDE_VERSION=" + version, "--iidfile", iid, ctxDir}, nil)
	if err != nil {
		t.Fatalf("docker buildx build: %v", err)
	}
	t.Logf("build: exit %d\n%s", code, lastLinesOf(string(out)+string(errOut), 15))
	if id, err := os.ReadFile(iid); err == nil && len(id) > 0 {
		removeImage(t, strings.TrimSpace(string(id)))
	}
	return code == 0
}

func lastLinesOf(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// TestClaudeVerification builds the claude-verify stage of the reference
// Dockerfile for the stable channel's current version: as it is, it must
// pass; with a wrong signing-key checksum, a corrupted manifest signature,
// or a manifest changed after signing, it must fail. Only with
// WARDEN_E2E_BUILD=1: it downloads the release.
func TestClaudeVerification(t *testing.T) {
	if os.Getenv("WARDEN_E2E_BUILD") != "1" {
		t.Skip("SKIP: WARDEN_E2E_BUILD=1 builds")
	}
	version, err := claudever.Lookup{}.Latest(context.Background(), "stable")
	if err != nil {
		t.Fatalf("Claude Code lookup: %v", err)
	}
	t.Logf("Claude Code stable: %s", version)
	good := string(images.ControllerDockerfile)
	if !buildVerify(t, good, version) {
		t.Fatal("the reference Dockerfile's claude-verify stage failed: nothing below would prove anything")
	}
	keySum := regexp.MustCompile(`--checksum=sha256:[0-9a-f]{64}`)
	sigAdd := "ADD https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/manifest.json.sig /verify/manifest.json.sig\n"
	cases := map[string]string{
		"wrong key checksum": keySum.ReplaceAllString(good, "--checksum=sha256:"+strings.Repeat("ab", 32)),
		// Letters of the base64 body shifted; the armor lines and the CRC kept.
		"corrupted signature": strings.Replace(good, sigAdd, sigAdd+
			"RUN sed -i '/^-----/!{/^=/!y/ABCDEFGHIJKLMNOPQRSTUVWXYZ/BCDEFGHIJKLMNOPQRSTUVWXYZA/}' /verify/manifest.json.sig\n", 1),
		// One byte added to the signed manifest.
		"changed manifest": strings.Replace(good, sigAdd, sigAdd+"RUN printf ' ' >> /verify/manifest.json\n", 1),
	}
	for name, df := range cases {
		if df == good {
			t.Fatalf("%s: the Dockerfile didn't change", name)
		}
		if buildVerify(t, df, version) {
			t.Errorf("%s: the build passed", name)
		}
	}
}
