package controller

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/paths"
)

// Rebuild is guided init's image step (docs/phase-1.md, "warden build"),
// run against the pinned daemon's runner and the current config. It
// returns the controller image and egress.allow (with any registry hosts
// the user accepted added).
type Rebuild func(r docker.Runner, cfg config.Config) (image string, allow []string, err error)

// Build runs warden build: it needs config.json and the pinned daemon, and
// changes nothing in Docker but what rebuild builds and tags. If the image
// or egress.allow changed, the new config.json is shown with a diff and
// written on y; the running sandbox changes at the next up.
func Build(env Env, rebuild Rebuild) error {
	s, err := open(env, true)
	if err != nil {
		return err
	}
	file := env.Dirs.ConfigFile()
	old, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fail(runInit, "no config at %s", file)
		}
		return err
	}
	cfg, err := config.Parse(old)
	if err != nil {
		return fail("edit "+paths.ShellQuote(file)+", then run warden check", "%v", err)
	}
	if cfg.Docker.Socket != s.st.Daemon.Socket {
		return fail("daemon changed; re-run init", "docker.socket %s is not the pinned socket %s", cfg.Docker.Socket, s.st.Daemon.Socket)
	}
	image, allow, err := rebuild(s.r, *cfg)
	if err != nil {
		return err
	}
	if image == cfg.Controller.Image && slices.Equal(allow, cfg.Egress.Allow) {
		fmt.Fprintln(env.Stdout, "config.json already uses it; nothing to write.")
		return nil
	}
	next := *cfg
	next.Controller.Image = image
	next.Egress.Allow = allow
	if err := proposeConfig(env, file, old, next, ""); err != nil {
		return err
	}
	fmt.Fprintln(env.Stdout, "Written. warden up starts the new image; it shows the change first.")
	return nil
}
