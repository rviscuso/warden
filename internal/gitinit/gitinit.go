// Package gitinit runs the only git command Warden ever runs on the host:
// git init, at warden init, in a workspace folder with no .git (one Warden
// has just created, or an existing one the user agreed to), into a .git
// Warden creates itself (DESIGN.md, section 2). Every later git operation
// runs in a sandboxed container.
package gitinit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// BinaryPaths are where git is looked for, in order; never $PATH.
var BinaryPaths = []string{"/usr/bin/git", "/usr/local/bin/git"}

// Timeout bounds the git run.
const Timeout = 30 * time.Second

// Find returns the first candidate that is an executable regular file.
func Find(candidates []string) (string, error) {
	for _, c := range candidates {
		if !filepath.IsAbs(c) {
			return "", fmt.Errorf("git candidate %q is not an absolute path", c)
		}
		fi, err := os.Stat(c)
		if err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return c, nil
		}
	}
	return "", fmt.Errorf("git not found at any of %v", candidates)
}

// Env is the whole environment git runs with: no system or user git
// config applies, and nothing else is inherited.
func Env(home string) []string {
	return []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + home,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
}

// Init runs "git init -q -b main --template= <dir>" with binary, in a
// folder that has no .git. Init first creates <dir>/.git itself, empty and
// 0700, with mkdir: that fails if anything is there (a directory, a file, a
// symlink, even a dangling one), so git only ever writes into a directory
// Warden has just made, and never reads a .git anyone else wrote. git init
// reads nothing else in the folder. --template= (empty) means no hook or
// other template files are copied in. If git fails, the .git Init made is
// removed, so a half-made repository can't pass the workspace.git check.
func Init(ctx context.Context, binary, dir, home string) error {
	if !filepath.IsAbs(dir) || !filepath.IsAbs(binary) || !filepath.IsAbs(home) {
		return errors.New("git init: paths must be absolute")
	}
	gitDir := filepath.Join(dir, ".git")
	if err := os.Mkdir(gitDir, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("git init: %s already exists; Warden runs git only where there is no .git", gitDir)
		}
		return fmt.Errorf("git init: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "init", "-q", "-b", "main", "--template=", dir)
	cmd.Env = Env(home)
	cmd.Dir = "/"
	out, err := cmd.CombinedOutput()
	if err != nil {
		os.RemoveAll(gitDir)
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("git init: %s", msg)
	}
	return nil
}
