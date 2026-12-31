// Package instance finds Warden's instances: one per workspace, each with
// its own config in Warden's config directory (docs/phase-1c.md). It reads
// only Warden's own config files, never anything in a workspace.
package instance

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/paths"
)

// MaxName is the longest instance name: "w-" and it is still a valid
// Remote Control name, and Docker names stay short.
const MaxName = 24

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

// ValidateName checks an instance name: 1 to 24 lowercase letters, digits
// and '-', starting with a letter or digit, and not reserved. "canary" and
// names ending in "-login" are reserved: their Docker names would be the
// canary's, or another instance's sign-in project's.
func ValidateName(n string) error {
	switch {
	case !nameRE.MatchString(n):
		return fmt.Errorf("instance name %q: use 1 to %d lowercase letters, digits and '-', starting with a letter or digit", n, MaxName)
	case n == "canary":
		return fmt.Errorf("instance name %q is reserved: its Docker names would be the canary's (warden-canary)", n)
	case strings.HasSuffix(n, "-login"):
		return fmt.Errorf("instance name %q is reserved: a name ending in -login would share Docker names with instance %s's sign-in (warden-%s)", n, strings.TrimSuffix(n, "-login"), n)
	}
	return nil
}

// DefaultName is the name guided init offers for a workspace: its folder's
// name, lowercased, every other character '-', cut to MaxName, without a
// leading or trailing '-'. "" when that isn't a valid name (the user then
// types one).
func DefaultName(workspace string) string {
	var b strings.Builder
	for _, r := range filepath.Base(workspace) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		default:
			b.WriteByte('-')
		}
	}
	name := strings.TrimLeft(b.String(), "-")
	if len(name) > MaxName {
		name = name[:MaxName]
	}
	name = strings.TrimRight(name, "-")
	if ValidateName(name) != nil {
		return ""
	}
	return name
}

// Instance is one instance as its config file says.
type Instance struct {
	Name string
	File string // its config file
	// Workspace is controller.workspace resolved with filepath.EvalSymlinks,
	// or cleaned as written if it can't be resolved (it may not exist yet).
	Workspace string
	Config    *config.Config // nil when Err is set
	Err       error          // the config doesn't load
}

// List reads every instance's config, in name order. No instances
// directory: none. A file there that isn't <valid name>.json is an error:
// Warden can't tell what it is. Hidden files (Warden's atomic writes) are
// skipped. A config that doesn't load is listed with Err set.
func List(d paths.Dirs, uid int) ([]Instance, error) {
	dir := d.InstancesConfigDir()
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := paths.CheckDir(dir, uid); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var list []Instance
	for _, e := range entries {
		file := e.Name()
		if strings.HasPrefix(file, ".") {
			continue
		}
		name, ok := strings.CutSuffix(file, ".json")
		if !ok || ValidateName(name) != nil || !e.Type().IsRegular() {
			return nil, fmt.Errorf("%s: not an instance config (each is a file <instance name>.json); move it out of %s", filepath.Join(dir, file), dir)
		}
		in := Instance{Name: name, File: filepath.Join(dir, file)}
		in.Config, in.Err = config.Load(in.File)
		if in.Err == nil {
			in.Workspace = Resolve(in.Config.Controller.Workspace)
		}
		list = append(list, in)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

// Resolve resolves p with filepath.EvalSymlinks, or cleans it if that
// fails (a path that doesn't exist yet).
func Resolve(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// Within reports whether p is dir or inside it. Both must be resolved.
func Within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// Overlap reports whether two resolved workspaces are the same, or one is
// inside the other.
func Overlap(a, b string) bool { return Within(a, b) || Within(b, a) }

// Conflicts returns the instances other than self whose workspace overlaps
// ws (resolved). A config that doesn't load is a conflict too: its
// workspace can't be proven apart.
func Conflicts(list []Instance, self, ws string) []Instance {
	var out []Instance
	for _, in := range list {
		if in.Name != self && (in.Err != nil || Overlap(in.Workspace, ws)) {
			out = append(out, in)
		}
	}
	return out
}

// ErrNotFound means no instance was chosen; the caller lists the instances
// and the fixes.
var ErrNotFound = errors.New("no instance")

// Find chooses the instance a command acts on: the one named, if name is
// given, otherwise the one whose workspace is cwd or contains it (cwd
// resolved). Nothing in cwd is read.
func Find(list []Instance, name, cwd string) (Instance, error) {
	if name != "" {
		if err := ValidateName(name); err != nil {
			return Instance{}, err
		}
		for _, in := range list {
			if in.Name == name {
				return in, nil
			}
		}
		return Instance{}, fmt.Errorf("%w named %s", ErrNotFound, name)
	}
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return Instance{}, fmt.Errorf("the current directory: %w", err)
	}
	var found []Instance
	for _, in := range list {
		if in.Err != nil {
			// Its workspace might contain dir: fail closed.
			return Instance{}, fmt.Errorf("instance %s: %s doesn't load, so Warden can't tell whether it is this directory's instance: %v (fix it, or choose an instance with -i)", in.Name, in.File, in.Err)
		}
		if Within(dir, in.Workspace) {
			found = append(found, in)
		}
	}
	switch len(found) {
	case 0:
		return Instance{}, fmt.Errorf("%w for %s", ErrNotFound, dir)
	case 1:
		return found[0], nil
	}
	return Instance{}, fmt.Errorf("instances %s and %s both have this directory in their workspace; one instance per workspace: edit one of %s, %s", found[0].Name, found[1].Name, found[0].File, found[1].File)
}

// Legacy reports an old setup: phase 1's config.json and no instances
// directory. Every command refuses one (docs/phase-1c.md, "Existing
// setups").
func Legacy(d paths.Dirs) (bool, error) {
	_, err := os.Lstat(d.LegacyConfigFile())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = os.Lstat(d.InstancesConfigDir())
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	return false, err
}
