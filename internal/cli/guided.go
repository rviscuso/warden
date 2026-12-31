package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rviscuso/warden/images"
	"github.com/rviscuso/warden/internal/claudever"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker"
	"github.com/rviscuso/warden/internal/gitinit"
	"github.com/rviscuso/warden/internal/instance"
	"github.com/rviscuso/warden/internal/mounts"
	"github.com/rviscuso/warden/internal/paths"
	"github.com/rviscuso/warden/internal/refimage"
)

// PullTimeout bounds the runtime image pull.
const PullTimeout = 10 * time.Minute

// Defaults offered by the guided init.
var (
	guidedAllow     = config.AnthropicHosts
	guidedResources = config.Resources{MemoryMB: 1536, CPUs: 1.5, PIDs: 512}
)

// errNoInput ends the guided init at EOF: nothing is written.
var errNoInput = errors.New("no input")

// guide is one guided init: prompts on stderr, answers from one buffered
// reader (so confirmed() later reads from the same buffer).
type guide struct {
	e    *env
	in   *bufio.Reader
	dirs paths.Dirs
	home string
	cwd  string
	ctx  context.Context
	r    docker.Runner
	exe  string // the running warden binary: no workspace may contain it

	channel string // the Claude Code channel a build installs
	rebuild bool   // warden build, not init

	// init of a new instance (docs/phase-1c.md)
	list   []instance.Instance // the other instances
	preset string              // -i: the name offered by default
}

// runGuided asks for a new instance's config, writes it, and returns the
// directories for the instance and ok. It returns false after printing why
// when init must stop.
func runGuided(e *env, dirs paths.Dirs, home string, list []instance.Instance) (paths.Dirs, bool) {
	in, ok := e.stdin.(*bufio.Reader)
	if !ok {
		in = bufio.NewReader(e.stdin)
		e.stdin = in // the re-pin prompt reads from the same buffer
	}
	cwd, err := e.getwd()
	if err != nil {
		cwd = ""
	}
	exe, err := e.executable()
	if err != nil {
		fmt.Fprintf(e.stderr, "warden init: cannot find the running warden binary: %v\n", err)
		return dirs, false
	}
	g := &guide{e: e, in: in, dirs: dirs, home: home, cwd: cwd, ctx: context.Background(), exe: exe, channel: config.DefaultChannel,
		list: list, preset: e.instanceFlag}
	if err := g.run(); err != nil {
		if errors.Is(err, errNoInput) {
			fmt.Fprintln(e.stderr, "\nwarden init: no input; nothing written")
		} else {
			fmt.Fprintf(e.stderr, "warden init: %v\n", err)
		}
		return g.dirs, false
	}
	return g.dirs, true
}

func (g *guide) say(format string, a ...any) { fmt.Fprintf(g.e.stderr, format+"\n", a...) }

// ask prints "label [def]: " and returns the trimmed answer, or def on Enter.
func (g *guide) ask(label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(g.e.stderr, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(g.e.stderr, "%s: ", label)
	}
	line, err := g.in.ReadString('\n')
	if err != nil { // EOF, even after a partial line: not an answer
		return "", errNoInput
	}
	ans := strings.TrimSpace(line)
	if ans == "" {
		return def, nil
	}
	return ans, nil
}

// yes asks a y/N question; only "y" is yes.
func (g *guide) yes(question string) (bool, error) {
	fmt.Fprintf(g.e.stderr, "%s [y/N] ", question)
	line, err := g.in.ReadString('\n')
	if err != nil {
		return false, errNoInput
	}
	return strings.TrimSpace(line) == "y", nil
}

// yesDefault asks a question whose default is def: [Y/n] or [y/N]. Enter
// takes the default; otherwise only "y" is yes, as in yes.
func (g *guide) yesDefault(question string, def bool) (bool, error) {
	if !def {
		return g.yes(question)
	}
	fmt.Fprintf(g.e.stderr, "%s [Y/n] ", question)
	line, err := g.in.ReadString('\n')
	if err != nil {
		return false, errNoInput
	}
	ans := strings.TrimSpace(line)
	return ans == "" || ans == "y", nil
}

func (g *guide) refuse(format string, a ...any) { g.say("  ✗ "+format, a...) }

func (g *guide) run() error {
	g.say("No config yet: answer a few questions (Enter accepts the [default]).")
	ws, err := g.workspace()
	if err != nil {
		return err
	}
	inst, err := g.instanceName(ws)
	if err != nil {
		return err
	}
	allow, err := g.domains()
	if err != nil {
		return err
	}
	allowAll, err := g.openEgress()
	if err != nil {
		return err
	}
	res, err := g.limits()
	if err != nil {
		return err
	}
	name, err := g.askValid("Remote Control name", "w-"+inst, func(s string) error {
		if config.ValidateRemoteControlName(s) != nil {
			return fmt.Errorf("%q: use lowercase letters, digits and '-', at most 63, starting and ending with a letter or digit, such as w-my-repo", s)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := g.runner(); err != nil {
		return err
	}
	if err := g.runtimeImage(); err != nil {
		return err
	}
	image, allow, err := g.controllerImage(allow)
	if err != nil {
		return err
	}
	cfg := config.Config{
		Version:    1,
		Docker:     config.Docker{Socket: g.e.defaultSocket},
		Egress:     config.Egress{Allow: allow, AllowAll: allowAll},
		Controller: config.Controller{Image: image, Workspace: ws, RemoteControlName: name, Resources: res},
	}
	return g.write(cfg)
}

// instanceName asks for the new instance's name (docs/phase-1c.md): -i's,
// or the workspace folder's, by default. A name that breaks the rules, is
// reserved or is taken is refused and asked again. The instance's state
// directory is created for it, so the image step can keep its record there.
func (g *guide) instanceName(ws string) (string, error) {
	def := g.preset
	if def == "" {
		def = instance.DefaultName(ws)
	}
	name, err := g.askValid("Instance name", def, func(s string) error {
		if err := instance.ValidateName(s); err != nil {
			return err
		}
		for _, in := range g.list {
			if in.Name == s {
				return fmt.Errorf("instance %s already exists (%s): choose another name", s, in.File)
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	g.dirs = g.dirs.WithInstance(name)
	for _, d := range []string{g.dirs.InstancesStateDir(), g.dirs.InstanceStateDir()} {
		if err := ensureDir(d, g.e.getuid()); err != nil {
			return "", err
		}
	}
	return name, nil
}

// overlaps returns why workspace w can't be a new instance's: another
// instance's workspace is w, inside it or contains it. "" if none.
func (g *guide) overlaps(w string) string {
	for _, in := range instance.Conflicts(g.list, "", w) {
		if in.Err != nil {
			return fmt.Sprintf("instance %s's config %s doesn't load, so Warden can't tell whether its workspace overlaps %s: fix it first", in.Name, in.File, w)
		}
		return fmt.Sprintf("instance %s's workspace is %s: one instance per workspace, and neither may be inside the other", in.Name, in.Workspace)
	}
	return ""
}

// askValid asks until check accepts the answer.
func (g *guide) askValid(label, def string, check func(string) error) (string, error) {
	for {
		ans, err := g.ask(label, def)
		if err != nil {
			return "", err
		}
		if err := check(ans); err != nil {
			g.refuse("%v", err)
			continue
		}
		return ans, nil
	}
}

func (g *guide) policy() mounts.Policy {
	return mounts.Policy{
		UID: g.e.getuid(), Home: g.home, WardenDirs: baseDirs(g.dirs),
		Socket: g.e.defaultSocket, Binary: g.exe, SystemDirs: g.e.systemDirs,
	}
}

// workspace asks for the workspace and returns its resolved path. A path
// that doesn't exist is created, with git init, only on "y"; an existing
// folder with no .git gets git init on "y" or Enter (see repo).
func (g *guide) workspace() (string, error) {
	def := ""
	if g.cwd != "" {
		if w, err := mounts.ValidateWorkspace(g.cwd, g.policy()); err == nil && g.overlaps(w) == "" {
			def = w
		}
	}
	for {
		ans, err := g.ask("Workspace (the repository folder the agent may change)", def)
		if err != nil {
			return "", err
		}
		if ans == "" {
			g.refuse("a workspace is required: give the absolute path of a folder, such as %s", filepath.Join(g.home, "code", "project"))
			continue
		}
		if strings.HasPrefix(ans, "~/") {
			g.refuse("use an absolute path: %s", filepath.Join(g.home, ans[2:]))
			continue
		}
		if !filepath.IsAbs(ans) {
			g.refuse("use an absolute path: %s", filepath.Join(g.cwd, ans))
			continue
		}
		if _, err := os.Lstat(ans); err == nil {
			w, err := mounts.ValidateWorkspace(ans, g.policy())
			if err != nil {
				g.refuse("%s", workspaceHint(err, g.home))
				continue
			}
			if why := g.overlaps(w); why != "" {
				g.refuse("%s", why)
				continue
			}
			ok, err := g.repo(w)
			if err != nil {
				return "", err
			}
			if !ok {
				continue
			}
			return w, nil
		}
		w, err := mounts.ValidateNewWorkspace(ans, g.policy())
		if err != nil {
			g.refuse("%s", workspaceHint(err, g.home))
			continue
		}
		if why := g.overlaps(w); why != "" {
			g.refuse("%s", why)
			continue
		}
		git, err := gitinit.Find(g.e.gitPaths)
		if err != nil {
			g.refuse("%s does not exist, and %v: install git, or create the folder yourself", w, err)
			continue
		}
		ok, err := g.yes(fmt.Sprintf("%s does not exist. Create it and run git init?", w))
		if err != nil {
			return "", err
		}
		if !ok {
			continue
		}
		if err := os.Mkdir(w, 0o700); err != nil {
			return "", fmt.Errorf("create %s: %w", w, err)
		}
		if err := g.e.gitInit(g.ctx, git, w, g.home); err != nil {
			return "", fmt.Errorf("created %s, but %w", w, err)
		}
		got, err := mounts.ValidateWorkspace(w, g.policy())
		if err != nil || got != w {
			return "", fmt.Errorf("created %s, but it no longer passes mount validation: %v", w, err)
		}
		g.say("  ✓ created %s (git init, branch main)", w)
		return w, nil
	}
}

// repo makes sure the existing workspace w is a repository root, which the
// workspace.git check requires. With no .git it offers git init, Enter
// meaning yes; on no it returns false and the workspace is asked again.
// Anything else at .git (a file, a symlink) is refused: Warden never runs
// git where a .git already is. A failed git init stops init.
func (g *guide) repo(w string) (bool, error) {
	p := filepath.Join(w, ".git")
	fi, err := os.Lstat(p)
	switch {
	case err == nil && fi.IsDir():
		return true, nil
	case err == nil:
		g.refuse("%s is not a directory (a symlink, or a git worktree's .git file): use the repository's own folder", p)
		return false, nil
	case !errors.Is(err, fs.ErrNotExist):
		g.refuse("%s: %v", p, err)
		return false, nil
	}
	git, err := gitinit.Find(g.e.gitPaths)
	if err != nil {
		g.refuse("%s is not a git repository, and %v: install git, or pick a repository", w, err)
		return false, nil
	}
	ok, err := g.yesDefault(fmt.Sprintf("%s is not a git repository. Run git init in it?", w), true)
	if err != nil || !ok {
		return false, err
	}
	if err := g.e.gitInit(g.ctx, git, w, g.home); err != nil {
		return false, fmt.Errorf("%w (%s is unchanged)", err, w)
	}
	g.say("  ✓ git init in %s (branch main); make the first commit from your first session", w)
	return true, nil
}

// workspaceHint is a refusal plus how to pick a folder that works.
func workspaceHint(err error, home string) string {
	var me *mounts.Error
	if !errors.As(err, &me) {
		return err.Error()
	}
	example := filepath.Join(home, "code", "project")
	switch me.Rule {
	case mounts.RuleHome, mounts.RuleRoot:
		return fmt.Sprintf("%s %s: use the repository folder itself, such as %s", me.Workspace, me.Msg, example)
	case mounts.RuleWardenDir, mounts.RuleDotfile, mounts.RuleSystemDir, mounts.RuleDockerSocket:
		return fmt.Sprintf("%s %s: use a folder outside it, such as %s", me.Workspace, me.Msg, example)
	case mounts.RuleNotOwner:
		return fmt.Sprintf("%s %s: use a folder you own", me.Workspace, me.Msg)
	case mounts.RuleNotDir:
		return fmt.Sprintf("%s %s: give a folder, not a file", me.Workspace, me.Msg)
	case mounts.RuleMissing:
		return fmt.Sprintf("%s %s: create the parent folder first, or pick another place", me.Workspace, me.Msg)
	}
	return fmt.Sprintf("%s %s", me.Workspace, me.Msg)
}

// domains returns the allowlist: the built-ins, then each added entry. A
// line may hold several entries separated by spaces, as warden egress allow
// takes them; one invalid entry and the line adds nothing.
func (g *guide) domains() ([]string, error) {
	allow := append([]string(nil), guidedAllow...)
	g.say("Allowed domains: %s (always included).", strings.Join(guidedAllow, ", "))
lines:
	for {
		ans, err := g.ask("Add domains (Enter to finish)", "")
		if err != nil {
			return nil, err
		}
		entries := strings.Fields(ans)
		if len(entries) == 0 {
			return allow, nil
		}
		for _, e := range entries {
			if err := config.ValidateAllowEntry(e); err != nil {
				if fixed := domainHint(e); fixed != "" && fixed != e && config.ValidateAllowEntry(fixed) == nil {
					g.refuse("%v: write it as %s; nothing on this line was added", err, fixed)
				} else {
					g.refuse("%v: write a hostname such as github.com, or .github.com for its subdomains; nothing on this line was added", err)
				}
				continue lines
			}
		}
		for _, e := range entries {
			if slices.Contains(allow, e) {
				g.refuse("%s is already included", e)
				continue
			}
			allow = append(allow, e)
		}
	}
}

// openEgress shows the open-egress warning and asks; only "y" opens it, as
// warden egress open would. The allowlist is still written: it applies again
// after warden egress reset.
func (g *guide) openEgress() (bool, error) {
	g.say("\n%s\n", controller.OpenWarning)
	return g.yes("Open egress to any public HTTPS host?")
}

// domainHint turns a URL, a wildcard or an uppercase name into the
// allowlist form the user most likely meant.
func domainHint(s string) string {
	s = strings.TrimSpace(s)
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	if host, port, ok := strings.Cut(s, ":"); ok && port != "" && strings.Trim(port, "0123456789") == "" {
		s = host
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if strings.HasPrefix(s, "*.") {
		s = s[1:]
	}
	return s
}

func (g *guide) limits() (config.Resources, error) {
	var res config.Resources
	mem, err := g.askValid(fmt.Sprintf("Memory in MB (%d-%d)", config.MinMemoryMB, config.MaxMemoryMB), strconv.Itoa(guidedResources.MemoryMB), func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < config.MinMemoryMB || n > config.MaxMemoryMB {
			return fmt.Errorf("%q: give a whole number of MB between %d and %d, such as 2048", s, config.MinMemoryMB, config.MaxMemoryMB)
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	res.MemoryMB, _ = strconv.Atoi(mem)
	cpus, err := g.askValid(fmt.Sprintf("CPUs (%g-%g)", config.MinCPUs, float64(config.MaxCPUs)), strconv.FormatFloat(guidedResources.CPUs, 'f', -1, 64), func(s string) error {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || !(f >= config.MinCPUs && f <= config.MaxCPUs) {
			return fmt.Errorf("%q: give a number between %g and %g, such as 2 or 1.5", s, config.MinCPUs, float64(config.MaxCPUs))
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	res.CPUs, _ = strconv.ParseFloat(cpus, 64)
	pids, err := g.askValid(fmt.Sprintf("Process limit (%d-%d)", config.MinPIDs, config.MaxPIDs), strconv.Itoa(guidedResources.PIDs), func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < config.MinPIDs || n > config.MaxPIDs {
			return fmt.Errorf("%q: give a whole number between %d and %d, such as 1024", s, config.MinPIDs, config.MaxPIDs)
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	res.PIDs, _ = strconv.Atoi(pids)
	return res, nil
}

// runner creates the Docker runner for the image steps, on the default
// socket. If Docker can't be reached, init stops: nothing is written.
func (g *guide) runner() error {
	bin, err := docker.FindBinary(g.e.dockerPaths)
	if err != nil {
		return err
	}
	r, err := g.e.newRunner(docker.Options{
		Binary: bin, Socket: g.e.defaultSocket, Home: g.home,
		StateDir: g.dirs.State, UID: g.e.getuid(),
	})
	if err != nil {
		return err
	}
	g.r = r
	return nil
}

// local reports whether ref is a local image. Anything but "no such
// image" from Docker stops init.
func (g *guide) local(ref string) (bool, error) {
	ctx, cancel := context.WithTimeout(g.ctx, refimage.InspectTimeout)
	defer cancel()
	_, stderr, code, err := g.r.Run(ctx, []string{"image", "inspect", "--format", "{{.Id}}", ref}, nil)
	if err != nil {
		return false, fmt.Errorf("cannot reach Docker: %v; nothing written", err)
	}
	if code == 0 {
		return true, nil
	}
	if strings.Contains(strings.ToLower(string(stderr)), "no such image") {
		return false, nil
	}
	return false, fmt.Errorf("cannot reach Docker: %s; nothing written", strings.TrimSpace(string(stderr)))
}

// runtimeImage pulls the pinned runtime image on "y". Declining, or a
// failed pull, isn't fatal: the canary.image check will say what to do.
func (g *guide) runtimeImage() error {
	ref := images.RuntimeImage
	ok, err := g.local(ref)
	if err != nil {
		return err
	}
	if ok {
		g.say("  ✓ runtime image %s", ref)
		return nil
	}
	g.say("  ✗ runtime image not on this machine.")
	g.say("    docker pull %s", ref)
	pull, err := g.yes("Pull it now?")
	if err != nil || !pull {
		return err
	}
	g.say("  pulling…")
	ctx, cancel := context.WithTimeout(g.ctx, PullTimeout)
	defer cancel()
	out, stderr, code, err := g.r.Run(ctx, []string{"pull", ref}, nil)
	if err != nil || code != 0 {
		g.refuse("docker pull failed (%s)", firstNonEmpty(errString(err), "exit "+strconv.Itoa(code)))
		if t := lastLines(string(out)+string(stderr), 20); t != "" {
			g.say("%s", t)
		}
		return nil
	}
	if ok, err := g.local(ref); err != nil {
		return err
	} else if !ok {
		g.refuse("pulled, but %s is still not local", ref)
		return nil
	}
	g.say("  ✓ runtime image %s", ref)
	return nil
}

// controllerImage returns the reference image's ID, reused or built, with
// the runtimes asked for first, and allow with the package registries the
// user accepted added. There is no image question: a user who wants
// another image edits controller.image afterwards. A missing buildx, a
// failed version lookup with nothing to reuse, a declined build or a failed
// one ends init with nothing written.
//
// A build is reused when it has the runtimes chosen and the channel's
// current Claude Code. If the lookup fails, a build that matches otherwise
// is reused with a warning: freshness isn't a security check.
func (g *guide) controllerImage(allow []string) (string, []string, error) {
	rec, err := refimage.Reusable(g.ctx, g.r, g.dirs.InstanceStateDir(), g.e.goarch)
	if rec == nil && err != nil {
		g.say("  (the last reference build can't be reused: %v)", err)
	}
	var had []string
	if rec != nil {
		had = rec.Runtimes
	}
	runtimes, err := g.runtimes(had)
	if err != nil {
		return "", nil, err
	}
	allow, err = g.registries(runtimes, allow)
	if err != nil {
		return "", nil, err
	}
	current, lookupErr := g.latest()
	if rec != nil && slices.Equal(rec.Runtimes, runtimes) && rec.ClaudeChannel == g.channel {
		switch {
		case lookupErr != nil:
			g.say("  ! couldn't check for a newer Claude Code: %v", lookupErr)
			return g.reuse(rec), allow, nil
		case rec.ClaudeVersion == current:
			return g.reuse(rec), allow, nil
		}
		g.say("  The last build has Claude Code %s; %s is now %s.", rec.ClaudeVersion, g.channel, current)
	}
	if lookupErr != nil {
		return "", nil, g.again("couldn't look up the newest Claude Code (%s): %v", g.channel, lookupErr)
	}
	id, err := g.build(runtimes, current)
	if err != nil {
		return "", nil, err
	}
	return id, allow, nil
}

// latest looks up the channel's newest Claude Code version.
func (g *guide) latest() (string, error) {
	if g.e.claudeLatest == nil {
		return "", errors.New("no lookup")
	}
	v, err := g.e.claudeLatest(g.ctx, g.channel)
	if err == nil && !claudever.Valid(v) {
		err = fmt.Errorf("%q is not a Claude Code version", v)
	}
	return v, err
}

// reuse says which build is reused and returns its ID.
func (g *guide) reuse(rec *refimage.Record) string {
	prefix := ""
	if g.rebuild {
		prefix = "already up to date: "
	}
	g.say("  ✓ %scontroller image %s (reference build of %s, Claude Code %s, runtimes: %s)", prefix, rec.ImageID, rec.BuiltAt.UTC().Format(time.DateOnly), rec.ClaudeVersion, runtimeNames(rec.Runtimes))
	return rec.ImageID
}

// again ends a guided init or warden build whose build didn't happen.
func (g *guide) again(format string, a ...any) error {
	cmd := "warden init"
	if g.rebuild {
		cmd = "warden build"
	}
	return fmt.Errorf(format+"; nothing written. Run "+cmd+" again", a...)
}

// build builds the reference image with these runtimes and this Claude
// Code version on "y" and records it. Anything else is an error: init then
// writes nothing.
func (g *guide) build(runtimes []string, claudeVersion string) (string, error) {
	ref, err := images.Describe(images.ControllerDockerfile)
	if err != nil {
		return "", fmt.Errorf("the embedded Dockerfile: %w", err)
	}
	ref.ClaudeVersion, ref.ClaudeChannel = claudeVersion, g.channel
	b, err := refimage.Prepare(g.dirs.State, g.e.getuid(), g.e.rand)
	if err != nil {
		return "", err
	}
	defer b.Remove()
	if err := b.SetClaudeVersion(claudeVersion); err != nil {
		return "", err
	}
	// Every buildx call uses the build's own Docker config, removed with it.
	br, err := b.Runner(g.r, g.e.getuid())
	if err != nil {
		return "", err
	}
	if !refimage.BuildxAvailable(g.ctx, br) {
		return "", fmt.Errorf("%s; nothing written", refimage.BuildxHint)
	}
	dockerfile, err := images.Dockerfile(runtimes)
	if err != nil {
		return "", err
	}
	sum, err := images.DockerfileSHA256For(runtimes)
	if err != nil {
		return "", err
	}
	if err := b.SetDockerfile(dockerfile); err != nil {
		return "", err
	}
	g.say("Reference image: %s.", ref)
	if len(runtimes) > 0 {
		g.say("Runtimes: %s.", runtimeVersions(runtimes))
	}
	g.say("    docker %s", strings.Join(b.Args(), " "))
	ok, err := g.yes("Build it now?")
	if err != nil {
		return "", err
	}
	if !ok {
		return "", g.again("the controller image wasn't built")
	}
	s, ok := br.(docker.Streamer)
	if !ok {
		return "", errors.New("the Docker runner cannot stream output")
	}
	g.say("  building… (a few minutes; output follows)")
	id, err := b.Run(g.ctx, s, g.e.stderr)
	if err != nil {
		return "", g.again("%v", err)
	}
	got, err := refimage.Check(g.ctx, g.r, id, g.e.goarch)
	if err != nil || got != id {
		return "", g.again("the built image %s %v", id, err)
	}
	rec := refimage.Record{ImageID: id, DockerfileSHA256: sum, ClaudeVersion: claudeVersion, ClaudeChannel: g.channel, Runtimes: runtimes, BuiltAt: g.e.now().UTC()}
	if err := refimage.SaveRecord(g.dirs.InstanceStateDir(), rec); err != nil {
		return "", err
	}
	g.say("  ✓ built %s", id)
	g.tag(rec)
	return id, nil
}

// tag names a recorded build warden-controller:<claude_version>-<first 12
// hex of its Dockerfile's sha256>, for people reading docker images.
// Warden never reads the tag (anyone with Docker access can move one), so
// a failure is one warning line and changes nothing else.
func (g *guide) tag(rec refimage.Record) {
	id, name := rec.ImageID, refimage.TagName(rec)
	ctx, cancel := context.WithTimeout(g.ctx, refimage.InspectTimeout)
	defer cancel()
	_, stderr, code, err := g.r.Run(ctx, []string{"tag", id, name}, nil)
	if err == nil && code == 0 {
		g.say("  ✓ tagged %s (for docker images; Warden goes by the ID)", name)
		return
	}
	g.say("  ! could not tag it %s (%s); nothing else changes", name, firstNonEmpty(errString(err), fmt.Sprintf("exit %d: %s", code, strings.TrimSpace(string(stderr)))))
}

// write writes the config with exclusive create. Nothing is shown or asked
// (decided after the first live runs): every value in it is an answer just
// given. It is parsed first, so init never writes what wouldn't load.
func (g *guide) write(cfg config.Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if _, err := config.Parse(data); err != nil { // fail closed: never write what wouldn't load
		return err
	}
	file := g.dirs.ConfigFile()
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	_, err = io.Copy(f, bytes.NewReader(data))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(file)
		return fmt.Errorf("write config: %w", err)
	}
	g.say("  ✓ config written to %s (mode 0600)", file)
	return nil
}

func lastLines(s string, n int) string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// runtimes asks for each runtime in catalog order, skipping one whose
// requirement wasn't chosen (none does today). A runtime the recorded build
// has defaults to yes ([Y/n]), any other to no. Never nil: none chosen is
// recorded as [].
func (g *guide) runtimes(had []string) ([]string, error) {
	chosen := []string{}
	for _, r := range images.Catalog {
		if r.Requires != "" && !slices.Contains(chosen, r.Requires) {
			continue
		}
		ok, err := g.yesDefault(fmt.Sprintf("Add %s (%s)?", r.Title, r.Versions), slices.Contains(had, r.Name))
		if err != nil {
			return nil, err
		}
		if ok {
			chosen = append(chosen, r.Name)
		}
	}
	return chosen, nil
}

// registries offers each chosen runtime's package registry, once per set
// of hosts (two runtimes may share one), and returns allow with the
// accepted hosts added. Without them the agent can run code but not
// install packages.
func (g *guide) registries(runtimes []string, allow []string) ([]string, error) {
	offered := map[string]bool{}
	for _, n := range runtimes {
		r, ok := images.Lookup(n)
		if !ok {
			return nil, fmt.Errorf("unknown runtime %q", n)
		}
		key := strings.Join(r.Hosts, " ")
		if offered[key] || !slices.ContainsFunc(r.Hosts, func(h string) bool { return !slices.Contains(allow, h) }) {
			continue // asked already, or every host is already allowed
		}
		offered[key] = true
		ok, err := g.yes(fmt.Sprintf("Allow %s (%s)?", r.Registry, strings.Join(r.Hosts, ", ")))
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		for _, h := range r.Hosts {
			if !slices.Contains(allow, h) {
				allow = append(allow, h)
			}
		}
	}
	return allow, nil
}

// runtimeNames is "Python, Node.js" for a reused build, or "none".
func runtimeNames(names []string) string {
	var t []string
	for _, n := range names {
		if r, ok := images.Lookup(n); ok {
			t = append(t, r.Title)
		}
	}
	if len(t) == 0 {
		return "none"
	}
	return strings.Join(t, ", ")
}

// runtimeVersions is the summary before a build: "Python (uv 0.13.15,
// Python 3.15.3); Go (Go 1.27.5)".
func runtimeVersions(names []string) string {
	var t []string
	for _, n := range names {
		if r, ok := images.Lookup(n); ok {
			t = append(t, r.Title+" ("+r.Versions+")")
		}
	}
	return strings.Join(t, "; ")
}
