package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rviscuso/warden/internal/instance"
	"github.com/rviscuso/warden/internal/paths"
)

// picked is the instance a command acts on, chosen once per run.
type picked struct {
	dirs paths.Dirs
	home string
	inst instance.Instance
}

// legacyError refuses an old setup (docs/phase-1c.md, "Existing setups")
// with the exact steps. Warden never deletes the old files itself.
type legacyError struct{ dirs paths.Dirs }

func (l legacyError) Error() string {
	cfg := l.dirs.LegacyConfigFile()
	q := paths.ShellQuote(cfg)
	old, _ := l.dirs.AgentHome("controller")
	return fmt.Sprintf("this host has phase 1's single config, %s, and no instances; Warden now runs one instance per workspace and doesn't convert it. Start over:\n"+
		"  1. docker compose -p warden down    (stops the old containers)\n"+
		"  2. mv %s %s.old\n"+
		"  3. in the workspace: warden init, then warden login\n"+
		"Once the new instance works, the old agent home (%s) and the old %s, %s and %s can be deleted; Warden never deletes them.",
		cfg, q, q, old,
		filepath.Join(l.dirs.State, "compose"), filepath.Join(l.dirs.State, "incidents"), filepath.Join(l.dirs.State, "reference-image.json"))
}

// instances resolves Warden's directories, refuses an old setup, and lists
// the instances.
func (e *env) instances() (paths.Dirs, string, []instance.Instance, error) {
	dirs, home, err := e.setup()
	if err != nil {
		return dirs, home, nil, err
	}
	legacy, err := instance.Legacy(dirs)
	if err != nil {
		return dirs, home, nil, err
	}
	if legacy {
		return dirs, home, nil, legacyError{dirs}
	}
	list, err := instance.List(dirs, e.getuid())
	return dirs, home, list, err
}

// findInstance chooses the instance (docs/phase-1c.md, "Choosing the
// instance"): -i, else the current directory. instance.ErrNotFound comes
// back wrapped, for the caller to list the instances.
func (e *env) findInstance(dirs paths.Dirs, list []instance.Instance) (instance.Instance, error) {
	cwd := ""
	if e.instanceFlag == "" {
		var err error
		if cwd, err = e.getwd(); err != nil {
			return instance.Instance{}, fmt.Errorf("cannot determine the current directory: %w", err)
		}
	}
	in, err := instance.Find(list, e.instanceFlag, cwd)
	if errors.Is(err, instance.ErrNotFound) && e.instanceFlag != "" {
		// An instance whose config was removed while it had state: -i still
		// reaches it, so down, status and logs can work from its record.
		d := dirs.WithInstance(e.instanceFlag)
		if fi, serr := os.Lstat(d.InstanceStateDir()); serr == nil && fi.IsDir() {
			return instance.Instance{Name: e.instanceFlag, File: d.ConfigFile(), Err: fmt.Errorf("%s does not exist", d.ConfigFile())}, nil
		}
	}
	return in, err
}

// pick chooses the instance once per run and names it on stderr, the first
// line of the command's output: stdout may have to be pure JSON.
func (e *env) pick() (*picked, error) {
	if e.picked != nil {
		return e.picked, nil
	}
	dirs, home, list, err := e.instances()
	if err != nil {
		return nil, err
	}
	in, err := e.findInstance(dirs, list)
	if errors.Is(err, instance.ErrNotFound) {
		return nil, notFound(err, list)
	}
	if err != nil {
		return nil, err
	}
	e.header(in)
	e.picked = &picked{dirs: dirs.WithInstance(in.Name), home: home, inst: in}
	return e.picked, nil
}

func (e *env) header(in instance.Instance) {
	ws := in.Workspace
	if in.Err != nil {
		ws = "its config doesn't load"
	}
	fmt.Fprintf(e.stderr, "Instance %s (%s)\n", in.Name, ws)
}

// notFound is the error when no instance was chosen: the instances with
// their workspaces, and the fixes.
func notFound(err error, list []instance.Instance) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%v", err)
	if len(list) == 0 {
		b.WriteString("; there are no instances yet\n  fix: run warden init in the workspace")
		return errors.New(b.String())
	}
	b.WriteString("; the instances are:\n")
	b.WriteString(instanceLines(list))
	b.WriteString("  fix: cd into one of those workspaces, pass -i <name>, or run warden init here to set up a new instance")
	return errors.New(b.String())
}

func instanceLines(list []instance.Instance) string {
	var b strings.Builder
	for _, in := range list {
		ws := in.Workspace
		if in.Err != nil {
			ws = "(" + in.File + " doesn't load)"
		}
		fmt.Fprintf(&b, "    %s  %s\n", in.Name, ws)
	}
	return b.String()
}
