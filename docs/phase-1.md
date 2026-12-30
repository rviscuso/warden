# Phase 1: sandbox, egress proxy, controller

Read `DESIGN.md` first. This file is the spec for phase 1. If anything here is ambiguous or
looks wrong, stop and ask; don't guess.

## Deliverable

A Go module `github.com/rviscuso/warden`, `go 1.27`, with **no `require` lines** in `go.mod`.
One static binary, `warden`, built with `CGO_ENABLED=0`. It runs as the invoking user, never as root.

```
warden version
warden init     [--json]            checks + canary; on success records state
warden check    [--json]            same checks and canary, read-only: re-prove the sandbox holds
warden up                           start the proxy and the controller (asks y/N)
warden down                         stop and remove them (agent home and workspace are kept)
warden status   [--json]            daemon pin, container states
warden logs     proxy|controller [-n N]
warden login                        sign in to Claude and answer its first-run questions
warden build                        rebuild the controller image with the newest Claude Code (asks y/N)
warden egress   list|allow H...|remove H...|open|reset   the allowlist (phase 1b; changes ask y/N)
warden proxy    [flags]             the egress proxy itself; runs inside the proxy container
warden probe    [flags]             the canary probe; runs inside the canary container
```

`warden proxy` is internal: it isn't listed in the main help, and it refuses to run unless
`WARDEN_ROLE=proxy` is set (Warden sets it in the proxy container). `warden probe` is the same with
`WARDEN_ROLE=canary`.

Exit codes: 0 success, 1 a check failed or the operation failed, 2 usage error.

- `--help` (or `-h`) on any command prints usage to stdout and exits 0. A usage error prints the
  error and usage to stderr and exits 2.
- `warden proxy --help` works without `WARDEN_ROLE`; only running the proxy requires it.
- A command whose milestone hasn't landed yet prints `not implemented` to stderr and exits 1.
- `warden version` reads Go's embedded build info (`runtime/debug.ReadBuildInfo`): the module
  version, `vcs.revision`, `vcs.modified` and `vcs.time` (printed as `committed`, in UTC). It also
  prints `built`, the build time, which Go doesn't record (builds are reproducible): the build sets
  it with `-ldflags "-X github.com/rviscuso/warden/internal/cli.buildTime=<RFC 3339 time>"`, the one
  `-ldflags` use (decided in review). Without it, or with a value that isn't an RFC 3339 time,
  `built` says `unknown`. The README's build command and `scripts/e2e.sh` set it.
- Every command except `version` and `--help` refuses to run as root (effective UID 0), at
  startup, before touching anything.

## `init` and `check`

`init`:
1. Creates the config, state and share directories (0700) if missing; an existing one that is
   looser than 0700 or not the user's fails with the exact fix.
2. If `config.json` is missing and stdin is a terminal (and there is no `--json`): the guided
   setup below (milestone 7). Otherwise, if it is missing: fails (exit 1), naming the config path
   on stderr, and prints a valid example config to stdout with a short explanation of each field on
   stderr (so stdout can be redirected straight into the file). JSON has no comments, so none are
   written. The example's `controller.image` is an all-zero placeholder; the explanation says to
   run `warden init` in a terminal to build the reference image.
3. Runs every check except `daemon.pin`. On any fail: exit 1, state unchanged.
4. Pins the daemon. If a pin exists with a different daemon ID or socket, re-pinning is a trust
   change: it prints the old and new values and asks `Re-pin to the new daemon? [y/N]` (on stderr).
   Anything but `y` keeps the old pin and exits 1. This happens only after every other check passes.

`check` runs the same checks plus `controller.image`, `controller.claude-version`, `daemon.pin`, `host.ports` and `egress.open`, read-only: it creates nothing, and fails with
"run warden init" if a directory or the state file is missing. It writes nothing.

`state.json` (0600, written atomically) holds:
`{version: 1, warden_version, daemon: {id, socket, server_version, runc, containerd, compose}, initialized_at}`.
`warden_version` comes from build info. `daemon.pin` compares both the daemon ID and the socket.

On a terminal (stdin is a terminal and no `--json`), `init` prints its checks as one summary line
per group instead of the table (see "Guided init"). `check` always prints the full table.

## Guided init (milestone 7)

Decided with the operator before M7. Interactive only when stdin is a terminal, detected with the
`TCGETS` ioctl (a character-device test would count `/dev/null`). Without a terminal, or with
`--json`, `init` behaves exactly as above: it never prompts, pulls, builds or creates anything
beyond its directories. The guided setup runs only when `config.json` is missing; with a config,
`init` runs the checks as usual.

- **Prompts** go to stderr, one line each, reading one line from stdin. A default is shown in
  `[brackets]`; Enter accepts it. EOF at any prompt stops `init`: exit 1, nothing written.
- **Every answer is validated as entered**, with the same rules as config validation and mount
  validation. A refusal is one line: the reason, and how to write what was meant (for example
  `https://github.com/x` → "write it as github.com"; `*.example.com` → "write it as
  .example.com"; a relative path → "use an absolute path: <cwd>/<input>"). Then the prompt
  repeats.
- **The directories** (config, state, share) are created first, as today: the runner needs
  `<state>/docker-config`.

Order:

1. **Workspace** `[<current directory>]`: the default is shown only if the current directory passes
   mount validation. An existing path must pass mount validation, then the `workspace.git` rule
   (changed after the first live runs, which hit `workspace.git` only after the config was
   written): a real `.git` directory is used as it is; a `.git` file or symlink is refused (use the
   repository's own folder) and the workspace is asked again; with no `.git` at all,
   `<path> is not a git repository. Run git init in it? [Y/n]`. Enter or `y` runs the `git init`
   below in that folder; `n` asks for the workspace again; without git it is refused with
   "install git, or pick a repository". After it, `✓ git init in <path> (branch main); make the
   first commit from your first session`. A failed `git init` stops `init`
   (exit 1), nothing written.
   A path that doesn't exist is checked before anything is created: its parent must exist, be a
   directory and be the user's, and the would-be path (resolved parent plus the last component)
   must pass every forbidden-path rule. Then: `Create it and run git init? [y/N]`. Anything but `y`
   asks for the workspace again. On `y`:
   - `os.Mkdir` of the last component only, mode 0700, which fails if anything is there;
   - `git init -q -b main --template= <path>` on the host, the only time Warden ever runs git on
     the host, and only in a folder with no `.git`. Warden first makes `<path>/.git` itself with
     `mkdir` (0700), which fails if anything is there, even a dangling symlink; so git writes only
     into a directory Warden has just made and never reads a `.git` someone else wrote, and `git
     init` reads nothing else in the folder. If git fails, that `.git` is removed, so a half-made
     repository can't pass `workspace.git`. `git` comes from a fixed path list (`/usr/bin/git`,
     `/usr/local/bin/git`), argv only, 30 s timeout, working directory `/`, with a clean
     environment: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `HOME`, `GIT_CONFIG_NOSYSTEM=1`,
     `GIT_CONFIG_GLOBAL=/dev/null`. So no system or user git config and no hook template applies;
   - mount validation runs again on the created folder;
   - if any step fails, `init` stops (exit 1) with the error and the folder's path; Warden never
     removes a folder.
   Warden never runs git where a `.git` already is.
2. **Allowed domains** (changed after the first live runs: the same entries as `warden egress`):
   - `api.anthropic.com` and `platform.claude.com` are always included and printed as such.
   - `Add domains (Enter to finish):` repeats. A line may hold several entries separated by spaces,
     as `warden egress allow` takes them, each checked by the `egress.allow` rules (a leading dot
     also allows subdomains). If any entry on a line is invalid, the line adds nothing and says
     which entry and why. A duplicate, including either built-in, gets "already included".
   - Then the open-egress warning (`docs/phase-1b.md`, "Open egress") and
     `Open egress to any public HTTPS host? [y/N]`. On `y`, the config gets `egress.allow_all: true`,
     as `warden egress open` sets it; the list is still written and applies after
     `warden egress reset`. Anything else leaves egress closed.
3. **Limits**: `Memory in MB [1536]`, `CPUs [1.5]`, `Process limit [512]`, each with its range.
4. **Remote Control name**, default `w-` and the workspace folder's name (changed after the first
   live runs, was `warden`): lowercased, every other character `remote_control_name` doesn't allow
   becomes `-`, cut to 63 characters, any trailing `-` removed, so `/home/u/code/discogs-chat` offers
   `[w-discogs-chat]`.
5. **Runtime image**: the busybox digest pinned in code (`images.RuntimeImage`). There is no prompt
   for it and no config field. If it is local: one line, `✓ runtime image <ref>`. If not:
   `✗ runtime image not on this machine.`, the command `docker pull <ref>`, then
   `Pull it now? [y/N]`. On `y`: `docker pull <ref>` (10 minutes), then it must be local. On
   anything else, or if the pull fails: `init` continues; the checks will fail `canary.image` with
   the fix. Only that image, only by that digest.
6. **Controller image** (changed after the first live runs: no image question). `init` always
   uses Warden's reference image, with the runtimes chosen here; a user who wants another image
   edits `controller.image` afterwards, and the `controller.image` check holds it to the contract.
   - First (phase 1b) a `y/N` for each runtime and for each chosen runtime's package registry
     (`docs/phase-1b.md`). Each runtime's default is `y` (`[Y/n]`) if the usable reference build
     record (below) has it, otherwise `N`; the registry questions default to `N` as before.
   - **Reuse**: if the record matches the chosen runtimes and the channel's current Claude Code
     version, and is still usable, `init` prints `✓ controller image <ID> (reference build of
     <date>, Claude Code <version>, runtimes: <names or none>)` and uses it. Nothing is built. If the
     version lookup fails, a record that matches otherwise is still reused, with one warning line
     (`couldn't check for a newer Claude Code: <error>`): freshness isn't a security check.
   - **Build** otherwise: requires `docker buildx version` to succeed, run with the build's own
     Docker config (below); if it doesn't, `init` prints the install hint and exits 1, writing
     nothing. Then one line naming the Claude Code version and channel (looked up, see "Claude Code
     version" below), the base image digest, the Debian packages and the runtimes; the exact build command;
     and `Build it now? [y/N]`. Anything but `y`, or a failed build, exits 1 with nothing written
     and the fix: run `warden init` again.
   - **The build**: the Dockerfile compiled into the binary (`go:embed` of
     `images/controller/Dockerfile` in package `images`; the contract test still covers that file)
     is written to a fresh `<state>/build/<random>/context/` (directories 0700) holding nothing else.
     `docker buildx build --progress=plain --build-arg CLAUDE_VERSION=<version> --iidfile <state>/build/<random>/iid <context>`, 20 minutes,
     with the build's own empty Docker config, `<state>/build/<random>/docker-config` (0700), so
     buildx uses its default builder on the pinned daemon. buildx writes its own state there
     (`buildx/`, `.token_seed`); a separate directory keeps the shared `<state>/docker-config` empty,
     which every later docker call requires (see "Docker runner").
     The build cache is allowed. Output: the build output streams to the terminal as it runs (decided in
     review), through `internal/termsafe`: every control character except newline and tab is removed,
     including ESC and the UTF-8 C1 controls, since `RUN` steps print untrusted text. A failed build
     exits 1 with nothing written. The build directory is always removed.
   - **The contract check** (for a built or a reused image), from `docker image inspect`: `Os`
     `linux` and `Architecture` the host's; `Config.User` set and not root (`0`, `root`, `0:…`,
     `root:…`); no `Entrypoint`; `WorkingDir` `/workspace`; `Env` has `HOME=/home/agent` and
     `DISABLE_AUTOUPDATER=1`. Any `Cmd` is allowed, including one inherited from the base image
     (Debian's `CMD ["bash"]`, which the reference image inherits): Docker uses an image's `Cmd`
     only for a container with no entrypoint, and every container Warden runs sets one
     (`compose.Validate` requires it), so the `Cmd` never runs. The live test proves it.
   - **The reference build record**: after a build passes the contract check, `<state>/reference-image.json`
     (0600, atomic) holds `{image_id, dockerfile_sha256, claude_version, claude_channel, built_at}`.
     A later guided `init` reuses it only if the image is still local, passes the contract check,
     `dockerfile_sha256` equals the embedded Dockerfile's, and `claude_channel` is the configured one. A Docker label can't serve: anyone with
     Docker access can set one. The state directory is never mounted.
   - **The tag** (for people only): after the record is written, `docker tag <ID>
     warden-controller:<claude_version>-<first 12 hex of dockerfile_sha256>`, so `docker images`
     names the build and its Claude Code version.
     Warden never reads the tag: reuse, the config and every check go by the recorded ID, since
     anyone with Docker access can move a tag. A failed `docker tag` is one warning line and
     changes nothing else. Older tags are left in place.
7. **Write** (changed after the first live runs: no review and no question; every value is an
   answer just given): the config is parsed as `warden check` would load it, then written with
   exclusive create (if a config appeared meanwhile, `init` fails), and one line says
   `✓ config written to <path> (mode 0600)`. Ctrl-C or EOF at any earlier prompt writes nothing.
   The docker socket is the default and isn't asked. A created workspace, a pulled image or a
   built image stays if `init` stops before the write.
8. **Checks**: every check and the canary, then the daemon pin, as in a normal `init`.

**Summary output** (guided, and any `init` on a terminal): one line per group, in the order
`config` (`config.valid`, `workspace.valid`, `workspace.git`), `host`, `daemon`, `canary`; for example
`✓ host     7 passed` or `✗ canary   1 failed, 15 passed`. Every failing or warning check is then
printed in full with its fix. On success: `All checks passed. Pinned daemon <id> at <socket>.` and
`Next: warden up`.

**Decided in the M7 review** (confirmed as implemented):
- Declining the pull, or a failed pull, doesn't stop `init`: the config is still written, and
  `canary.image` then fails with the `docker pull` fix.
- The config stores the resolved workspace path, the one that was validated.
- A typed `name@sha256:` reference was written to the config as its image ID (moot since the
  image question was removed).
- git is looked for before "Create it and run git init?"; without it nothing is created. If
  `git init` fails after the folder was made, `init` stops and leaves the folder.
- The summary prints any check outside the four groups in full.
- EOF counts as no answer, even after a partial line.
- The live test reports SKIP on a non-default socket (the guided init doesn't ask for one).
- The build output streams as it runs, through `internal/termsafe` (see step 6).

**Config change:** `runtime_image` is removed from config. A config that still has it fails with
"runtime_image was removed: Warden pins it; delete the line". `version` stays 1 (phase 1 hasn't
been released).

**Tests:** unit tests drive the whole flow through the CLI with a fake terminal check, a scripted
stdin, a fake runner and a fake git, including every refusal, EOF at each prompt, `N` at each
question, and the non-terminal path unchanged. **Live test** (`TestGuidedInit`): drives `warden
init` through a pseudo-terminal (`/dev/ptmx`, standard library `syscall` only) with scripted answers:
a workspace that doesn't exist yet (created and `git init`ed), one added domain, defaults
elsewhere, `CONTROLLER_IMAGE` as the controller image, `y` at the review; the checks and canary must
pass, the config must be 0600 with those values, and the workspace must have `HEAD` on `main`.
Nothing is pulled: the pinned busybox must already be local, or the live tests fail with the
`docker pull` command. The build path is opt-in with `WARDEN_E2E_BUILD=1` (time and network): it
answers `build` and `y`, checks the built image against the contract, and that a second guided
`init` offers it as the default; the built image is removed at the end unless it existed before.
SKIP without `CONTROLLER_IMAGE` (unless `WARDEN_E2E_BUILD=1`).

## Directories

Phase 1c gives each workspace its own instance; its per-instance layout is in `docs/phase-1c.md`.

Resolved with the XDG base-directory rules (`$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`,
`$XDG_DATA_HOME`, falling back to the defaults below). Created with mode 0700.

| Purpose | Default | Agent can write? |
|---|---|---|
| Config | `~/.config/warden/config.json` | No, never mountable |
| State | `~/.local/state/warden/` (`state.json`, `compose/`, `docker-config/`, `bin/`, `canary/`, `canary.lock`) | No: never mounted itself (see below) |
| Agent homes | `~/.local/share/warden/agents/<name>/` | Yes: mounted as the agent's `$HOME` |

- The state directory is never mounted. Only two kinds of path under it are: `<state>/bin/warden-<sha256>`
  (mode 0500, verified by hash after copying, mounted read-only, and only into the proxy and the
  canary, never the controller) and `<state>/canary/<random>/` (canary only, removed after every run).
- A relative `XDG_*` value is ignored (per the XDG spec) and the default is used.
- `internal/paths` only works out locations; it creates nothing.
- Commands that need a directory create it (`init`; the Docker runner for `docker-config/`).
  Other commands fail with "run warden init" if it is missing.
- An existing directory with permissions looser than 0700, or not owned by the invoking user, is an
  error with the exact fix (e.g. `chmod 700 <dir>`). Warden never changes permissions silently.

## Package layout

```
cmd/warden/            main: calls cli.Run(os.Args, stdin, stdout, stderr) and exits with its code
internal/cli/          subcommand dispatch, one flag.FlagSet per subcommand, help text
internal/paths/        XDG resolution for the directories above
internal/config/       load + validate config.json (strict JSON)
internal/mounts/       mount validation (security-critical, see below)
internal/state/        state.json: daemon pin, last applied compose, container IDs, incident
internal/docker/       Runner interface + exec implementation with a sanitized environment
internal/hardening/    THE single source of container hardening, used by every container
internal/checks/       host, daemon and canary checks; a Result per check
internal/proxy/        the egress proxy: allowlist, CONNECT handling, connection log
internal/compose/      typed compose file, Render (the only producer of compose JSON) and Validate
internal/canary/       the in-container probe (warden probe), its output format, the canary project
internal/wardenbin/    copy and verify the warden binary under <state>/bin/
internal/netx/         the one way Warden opens a listener: MPTCP off (netx.Listen)
internal/gitinit/      the one host git run: git init, at init, in a folder with no .git
internal/refimage/     build the reference controller image, the image contract check, the build record
internal/termsafe/     strip control characters from untrusted output before it reaches the terminal
internal/controller/   compose generation, up/down/status/logs, post-start verification, RC URL
images/controller/     reference controller image (Dockerfile only)
images/                images.RuntimeImage, the embedded controller Dockerfile, and its contract test
```

Everything that touches the outside world sits behind an interface so tests need no Docker,
no special privileges and no network:
- `docker.Runner`: `Run(ctx, args []string, stdin io.Reader) (stdout, stderr []byte, exitCode int, err error)`.
- A filesystem root for host checks (tests point it at a temp directory with fixture files).
- The current UID, GID and home directory, a clock, and stdin for the y/N prompt.
- For the proxy: a resolver and a dialer, so tests run against local listeners.

## Config

```json
{
  "version": 1,
  "docker": { "socket": "/var/run/docker.sock" },
  "egress": {
    "allow": ["api.anthropic.com", "platform.claude.com"]
  },
  "controller": {
    "image": "sha256:…",
    "workspace": "/home/alice/code/myrepo",
    "remote_control_name": "warden",
    "max_sessions": 2,
    "claude_channel": "stable",
    "resources": { "memory_mb": 1536, "cpus": 1.5, "pids": 512 }
  }
}
```

The **runtime image** is the one stock image Warden's own containers (canary and proxy) run from,
with the `warden` binary mounted read-only: busybox, pinned by digest in code
(`images.RuntimeImage`), with no config field (since M7).

There is no UID field: the agent always runs as the invoking user's UID and GID, taken at runtime.
There is no field for privileged mode, capabilities, host namespaces, devices, extra mounts
or the Docker socket. That is the point. The only ports are `controller.ports` (phase 1b, see
`docs/phase-1b.md`): published by the proxy, on `127.0.0.1` only.

Validation (each rule has a failing test):
- unknown fields anywhere → error;
- a key that differs from a schema field only by case (`"Socket"`, or a Unicode case-fold like `"ſocket"`) → error; `encoding/json` would otherwise accept it;
- a duplicate key in any object, at any depth → error; `encoding/json` would otherwise let the last one win;
- `version` must be 1;
- `docker.socket` is optional and defaults to `/var/run/docker.sock`; if set, it must be an absolute path;
- images must be `name@sha256:<64 hex>` or `sha256:<64 hex>`; tags are rejected;
- `egress.allow`: non-empty; each entry a lowercase hostname, optionally with a leading dot for
  subdomains; no schemes, paths, ports, wildcards or IP addresses. Precisely:
  - labels are LDH only: `a-z`, `0-9` and `-`, with no hyphen at the start or end of a label;
  - at least two labels (`localhost` is rejected); a leading-dot entry needs at least two labels
    after the dot (`.com` is rejected);
  - no trailing dot;
  - punycode (`xn--…`) labels are allowed;
  - at most 253 characters overall and 63 per label;
  - duplicate entries are an error;
- `egress.allow_all` (phase 1b) is optional, a boolean, default `false`; `warden egress open` sets it and `warden egress reset` clears it (`docs/phase-1b.md`);
- `remote_control_name` must match `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` (changed after the first
  live runs, was `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`): it is the controller's hostname, so it is one
  RFC 1123 label, and the argument after `--remote-control-session-name-prefix`, so it never
  starts with `-` (a flag). What the live runs showed the Claude app doing with it:
  - the app's folder label is the git remote's repository name if the workspace has one, otherwise
    the server's folder name (`workspace`, Warden's mount target); when two labels would be the
    same, it adds the hostname: `workspace · w-discogs-chat` (before, a random container ID);
  - a session not yet titled is `<name>-<two words>` (the prefix; Claude Code's default is the
    hostname). Claude Code titles each session from its first message. Warden doesn't pass `--name`:
    it would give the first session a fixed name instead;
- `claude_channel` is optional, `stable` (the default) or `latest`: which Claude Code release a
  build installs ("Reference controller image"). `stable` is typically about a week old and skips
  releases with major regressions; `latest` is every release as it ships;
- `max_sessions` is optional, 1 to 8, default 2: how many Claude Code sessions run at once, the one
  the server starts in `/workspace` included (seen on a real server: "2 of 2"). They share the
  container's `resources` and the user's Claude plan limits;
- resources: `memory_mb` 256 to 65536; `cpus` 0.25 to 64 (fractions allowed); `pids` 64 to 32768;
- `workspace` must be an absolute path.

`internal/config` validates format only. The workspace is checked by `internal/mounts`; the command
layer runs both (and `up` re-runs mount validation anyway).

## Mount validation (`internal/mounts`, security-critical)

The agent runs with the user's UID, so file permissions don't protect the user's files: anything
mounted is writable to it. Only what is mounted is reachable, so this validation is what enforces
"repo only" (see `DESIGN.md`, section 6). Every path is made absolute and resolved with
`filepath.EvalSymlinks` before any comparison. A workspace is refused if it:
- doesn't exist, isn't a directory, or isn't owned by the invoking user;
- is `/`, the user's home directory, or an ancestor of the home directory;
- is, is inside, or contains Warden's config, state or agent-home directories;
- is, is inside, or contains any of: `~/.ssh`, `~/.config`, `~/.local`, `~/.aws`, `~/.azure`, `~/.docker`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.bashrc`, `~/.profile`, `~/.zshrc`;
- is, is inside, or contains a system directory (`/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/var`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, `/root`, `/tmp`, `/snap`) or the Docker socket.
- contains the running `warden` binary (resolved), so the agent can't replace the program the user runs on the host. A workspace beside the binary or inside its folder is allowed: the agent can't reach a parent folder.

Each forbidden path (Warden's directories, the home directory, the dotfile list, the system
directories, the Docker socket, the warden binary) is compared in every one of these forms:
- as written (cleaned);
- when it exists, as resolved by `filepath.EvalSymlinks` (so `~/.config -> /data/dotfiles/config`
  or `/var/run -> /run` can't be bypassed);
- partially resolved: walked one component at a time, following every symlink (including a
  dangling one) and keeping missing components as written. This is where the path would land if it
  were created now: a dangling `~/.ssh -> /data/ssh` yields `/data/ssh`, so a workspace `/data` is
  refused. For an existing path it equals the `EvalSymlinks` form.

A forbidden path that doesn't exist is not a failure. Any other resolution error (a symlink loop,
permission denied) refuses the workspace. `/opt`, `/srv`, `/mnt` and `/media` are allowed; the
ownership rule covers them.

The same checks run on every `up`, not only at config load, because the filesystem can change.
Tests cover each rule, symlinks pointing into a forbidden path, `..` segments, and trailing slashes.

## Docker runner

- Finds the `docker` binary at a fixed path list (`/usr/bin/docker`, `/usr/local/bin/docker`), not `$PATH`.
- Runs it with a clean environment: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `HOME` (the user's),
  `DOCKER_HOST=unix://<socket from config>`, `DOCKER_CONFIG=<state>/docker-config` (created empty, 0700).
  Nothing else is inherited.
- The runner creates `<state>/docker-config` with mode 0700 if it is missing. It must be empty when
  the runner is created (a `config.json` can name credential helpers, a `cli-plugins/` can shadow
  `docker compose`); otherwise the runner fails with the exact fix. If it exists with
  looser permissions or another owner, the runner fails with the exact fix; it never changes
  permissions silently.
- The reference build (and its `buildx version` check) is the one exception to the shared
  `docker-config`: it runs with its own empty directory under `<state>/build/<random>/`, checked the
  same way and deleted with the build, because buildx writes its state into `DOCKER_CONFIG`.
  Allowing buildx's files in the shared directory was rejected: `buildx/` can select the builder,
  including a remote one.
- argv only. Never `sh -c`.
- Every call has a timeout: 30 seconds by default; callers override it (`docker compose up`/`down`: 5 minutes).
  A caller overrides it by passing a context with a deadline.
- stdout and stderr are each capped at 16 MiB per call. Exceeding either stops docker and fails the
  call with an error; output is never silently truncated.

## Hardening (`internal/hardening`)

One function produces every container's security settings, with no exceptions in phase 1:
`user: <uid>:<gid>`, `cap_drop: [ALL]`, `no-new-privileges`, default seccomp, `read_only: true`
with a `tmpfs` for `/tmp`, memory, CPU and PID limits, and `init: true`.

A unit test asserts that no code path can produce `privileged`, any `cap_add`, `user` 0 or empty,
`pid`/`ipc`/`network: host`, `devices`, or a mount of the Docker socket.

Note: `read_only` may break an image that writes outside its mounts. If the controller image can't
run read-only, stop and ask; don't silently turn it off.

Precisely:

- `hardening.Settings(uid, gid, resources)` returns a typed set of compose service fields, and it is
  the only producer of them: `user: "<uid>:<gid>"` (UID 0 and GID 0 are refused), `cap_drop: [ALL]`,
  `security_opt: ["no-new-privileges:true"]`, `read_only: true`,
  `tmpfs: ["/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777"]` (exec allowed: the agent runs builds and
  tests from `/tmp`, and `noexec` adds nothing when the workspace is writable and executable),
  `mem_limit` and `memswap_limit` both the memory limit (no swap), `cpus`, `pids_limit`,
  `init: true`, and, so daemon defaults (`default-ipc-mode`, `default-cgroupns-mode`) can't weaken
  them, `ipc: private` and `cgroup: private`; `sysctls: {"net.mptcp.enabled": "0"}` when the
  host has MPTCP (MPTCP is a separate kernel protocol stack the agent has no use for; the sysctl is
  per network namespace, so each container gets it whatever the host has); plus `restart: "no"` and `pull_policy: never`.
  Seccomp and AppArmor are left at Docker's defaults, not named: naming `apparmor=docker-default`
  would stop containers starting on a host without AppArmor. The canary verifies both.
- MPTCP in Warden's own binary (see `DESIGN.md` §2, CVE-2026-98432): `go.mod` has
  `godebug multipathtcp=0`, so every listener and dialer defaults to plain TCP, and every listener
  Warden opens goes through `netx.Listen`, whose `net.ListenConfig` has `SetMultipathTCP(false)`
  explicitly: the proxy's (`warden proxy`) and the canary's `no-host` listener on the host. A test
  refuses any other listener in non-test code. Tests: the config reports `MultipathTCP() == false`;
  a client dialing with `SetMultipathTCP(true)` gets a connection whose `MultipathTCP()` is false
  (SKIP, never pass, where the kernel can't do MPTCP, which a control listener with MPTCP on shows);
  and the build info's `DefaultGODEBUG` contains `multipathtcp=0`.
- MPTCP: the goal is no MPTCP in the sandbox, and a kernel without MPTCP meets it, so Warden runs on
  one. `hardening.HostMPTCP` looks for `/proc/sys/net/mptcp` on the host: present, the sysctl is set;
  absent (`CONFIG_MPTCP` is built in, never a module, so the kernel has no MPTCP), no `sysctls` key
  at all; any other error fails closed. `compose.Validate` requires exactly the form that matches
  the host (`compose.Policy.MPTCP`). The field's type still can't express any other sysctl.
- Resources: the controller and the canary use `controller.resources`; the proxy uses constants,
  256 MiB, 0.5 CPU and 128 PIDs.
- Compose files are produced only by `compose.Render` (`internal/compose`), which marshals the typed
  file and then runs `compose.Validate` on the bytes it will hand to Docker. The typed service has no
  field for privileged mode, capabilities to add, devices, host namespaces or arbitrary
  volumes. Its one port field is for `controller.ports` (phase 1b): `Validate` accepts published
  ports only on the proxy, only exactly the declared list, each bound to `127.0.0.1` over TCP. `Validate` checks the rendered JSON against an allowlist of keys and the exact hardened
  values above, refuses `user` 0 or empty, and refuses any bind mount whose source is, is inside, or
  contains the Docker socket. It also refuses a `$` anywhere in the file, key or value: Docker
  Compose substitutes `$VAR` and `${VAR}` after `Validate` has seen the bytes, so a workspace
  `/srv/a$b` would be shown and approved as written and mounted as `/srv/a`. `$$` would escape it,
  but the approved file must mean what it says to a reader, so `$` is refused, not escaped. Each
  rule has a failing test.
- Every service runs with an explicit `entrypoint`, so an image's own entrypoint never wraps it.

## Networks

Created by Warden, project-scoped, removed by `down`:
- `warden-sandbox`: `internal: true`. The controller joins only this one.
- `warden-egress`: a normal bridge network. Only the proxy joins it.

## Egress proxy (`internal/proxy`, `warden proxy`)

A working prototype of this design was tested on a real host (see "Prototype results" below).

- Accepts only `CONNECT`. Anything else gets 405.
- Destination port must be in the allowed set (default: 443).
- The target must be a hostname on the allowlist (exact match, or a leading-dot entry matching the
  domain and its subdomains, case-insensitive, trailing dot ignored). IP literals are refused.
- Resolves the name itself and dials only public unicast addresses: refuses private, loopback,
  link-local, multicast, unspecified and carrier-grade NAT (`100.64.0.0/10`) ranges.
- Splices bytes both ways; half-closes correctly; includes any bytes already buffered by the HTTP server.
- **No idle timeout on tunnels.** Remote Control holds connections open for over an hour.
- Header read timeout, a dial timeout, and a cap on concurrent tunnels.
- **Logs one JSON line when a tunnel opens and one when it closes** (time, event, client, host, port,
  decision, reason, bytes up and down, duration), to stdout. A deny is one line with its reason.
- Takes its allowlist and ports from flags that Warden passes; it reads no config file.

Precisely:

- **Flags.** `--listen` (default `:3128`); `--allow <entry>`, repeated, at least one; `--ports`,
  comma-separated (default `443`), each 1 to 65535, no duplicates. Allow entries are validated with
  the same rules as `egress.allow` in the config, duplicates included: the proxy doesn't trust its
  flags because Warden wrote them. A bad flag is a usage error (exit 2). The `WARDEN_ROLE` check
  comes first.
- **`--forward <listen port>=<container>:<port>`** (phase 1b), repeated, at most 8: listens on the
  port and splices plain TCP to the named container, and nowhere else. The target must be a container
  name (no IP or dotted name) that resolves only to private addresses; the listen port can't be the
  egress port or repeat. Each connection logs an `open` and a `close` line with reason
  `forward from port <n>`.
- **Limits are constants, not flags:** 10 s to read the request headers, 8 KiB of headers (`net/http`
  adds its own small allowance on top), 5 s to resolve, a 10 s total dial budget with at most 5 s per
  address, and at most 256 concurrent tunnels. At the cap a request is refused at once, never queued.
  Writing a refusal to a slow client may take 25 s (header + resolve + dial budget, so the slowest
  502 or 504 still gets out); that deadline is cleared after `Hijack`.
- **Built on `net/http.Server`** with `Hijack` for the tunnel. Requests that `net/http` itself rejects
  before the handler runs (malformed request line, oversized or slow headers) get its own 4xx and no
  log line.
- **Target.** Only the CONNECT request target counts; it must be `host:port` with an explicit,
  canonical decimal port. The `Host` header is ignored. The host is lowercased and one trailing dot
  removed. IP literals are refused with their own reason before the allowlist: anything
  `netip.ParseAddr` accepts (including bracketed IPv6 and zones), and numeric forms resolvers may
  accept (`2130706433`, `0x7f.1`, `127.1`: the last label is all digits or `0x` hex). Anything else
  that isn't LDH labels is `invalid host`.
- **Leading dot.** `.claude.com` matches `claude.com` itself and every subdomain.
- **Order of checks:** method, target, port, IP literal, host syntax, allowlist, tunnel cap, resolve,
  address policy, dial. Every refused request gets `Connection: close`.
- **Status codes:** 405 not `CONNECT`; 400 malformed target or invalid host; 403 port, IP literal,
  host not allowed, or a non-public address; 503 at the tunnel cap; 502 the name doesn't resolve or
  every dial failed; 504 every dial timed out or the dial budget ran out.
- **Address policy.** IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unmapped and checked as IPv4. An address
  with a zone is refused. IPv4 is refused in: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
  `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`,
  `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`
  (which includes broadcast). IPv6 must be inside global unicast `2000::/3` (that alone refuses
  `::`, `::1`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, discard `100::/64`, ULA `fc00::/7`,
  link-local `fe80::/10`, site-local `fec0::/10` and multicast `ff00::/8`; each still gets its own
  reason) and outside `2001::/23` (IETF protocol assignments, including Teredo `2001::/32`),
  `2001:db8::/32` and `3fff::/20` (documentation) and 6to4 `2002::/16`. Anything that can't be
  classified is refused.
- **Mixed answers.** If a name resolves to any non-public address, the whole request is refused,
  even if other addresses are public. No addresses at all is a resolve failure.
- **Dialing.** The name is resolved once; the proxy dials `IP:port` only, never the name. IPv4
  addresses are tried before IPv6 (Docker bridge networks are IPv4-only by default), in resolver
  order within each family, each with its own 5 s timeout inside the 10 s total.
- **Tunnel.** The proxy writes the `open` log line, then `200 Connection Established`, then splices.
  Bytes the client sent after the request (already buffered by `net/http`) are forwarded first. Any
  read or write deadline left by `net/http` is cleared after `Hijack`. On EOF in one direction the
  other side gets `CloseWrite` (half-close); the tunnel ends when both directions are done. An error
  in either direction closes both sides. TCP keepalive stays on for both connections, so dead peers
  are still detected; there is no idle timeout.
- **Shutdown.** On SIGTERM or SIGINT the proxy stops accepting, closes every open tunnel, writes
  their `close` lines and exits 0.
- **Log lines.** One JSON object per line on stdout:
  `time` (RFC 3339, UTC), `id` (per-request counter, joins `open` and `close`), `event` (`start`,
  `open`, `close` or `deny`), `client`, `host`, `port`, `decision` (`allow`, `deny` or `error`),
  `reason`, `bytes_up` (client to server), `bytes_down`, `duration_ms`. Every field is present on
  `open`, `close` and `deny` lines. `host` is the normalized host once it parses, otherwise the raw
  target cut to 255 bytes. `open` is written only after a successful dial, and if it can't be written
  the tunnel is not opened (502). A request that is allowed but fails to resolve or dial is one
  `deny` line with `decision: error`. The `start` line carries `listen` (the bound address), `allow`
  and `ports`. Nothing from inside a tunnel is ever logged.
- **Reasons.** `open`: `allowlist: <entry>`, the entry that matched. `close`: `closed`, `shutdown`,
  `client to server: <error>` or `server to client: <error>`. `deny`: `method not allowed`,
  `invalid target: …`, `port not allowed`, `ip literal`, `invalid host`, `host not allowed`,
  `too many tunnels`, `shutting down`, `non-public address: …`, `resolve failed: …`,
  `dial failed …` or `dial timed out …`.
- Domain fronting is not checked (no SNI inspection); see `DESIGN.md` §2.

Proxy container: the runtime image, the `warden` binary bind-mounted read-only, command
`warden proxy --listen :3128 --allow … --ports 443` (plus one `--forward` per declared port, phase 1b),
`WARDEN_ROLE=proxy`, hardening from
`internal/hardening`, on both networks, container name `warden-proxy`.

Tests: allowlist matching (exact, subdomain, case, trailing dot, near-misses like
`evilapi.anthropic.com` and `api.anthropic.com.evil.org`), every deny path, private-address
refusal, a full tunnel against a local listener, and log lines for open and close. Tests inject a
resolver and a dialer: the resolver answers with well-known public addresses (`1.1.1.1`,
`2606:4700:4700::1111`; each use carries a comment saying why), and the dialer records the address
it was asked for and connects to a local listener. The address policy itself is never relaxed for
tests.

## Checks

Each check returns `{id, title, status: pass|warn|fail, detail, fix}`. `fix` is an exact command
or instruction for the user. Output is one table (or JSON with `--json`). Any `fail` → exit 1;
otherwise exit 0 (warnings don't change the exit code).

- Table: columns `STATUS ID DETAIL`, with the fix on an indented line below each failing or
  warning check. JSON: `{"ok": bool, "checks": [{id, title, status, detail, fix}]}`.
- A check that can't run because a check it depends on failed is itself a **fail**, with detail
  `not run: depends on <check id>`. Fail closed.

**Config**

| ID | Check | Fail or warn |
|---|---|---|
| config.valid | `config.json` exists and passes every config rule | fail, with each error |
| workspace.valid | The workspace passes mount validation | fail, naming the rule |
| workspace.git | The workspace is the root of a git repository: `<workspace>/.git` is a real directory (`lstat`), not a file or a symlink. Warden never runs git to find out | fail: "point controller.workspace at the repository itself, or run git init in it" |

**Host**

| ID | Check | Fail or warn |
|---|---|---|
| host.not-root | Effective UID is not 0 | fail: "run Warden as your own user, not root or sudo" |
| host.os | Linux, amd64 or arm64 | fail |
| host.cgroup2 | `/sys/fs/cgroup/cgroup.controllers` exists | fail |
| host.docker-cli | `docker` found at a fixed path | fail |
| host.compose | `docker compose version --format json` exits 0 with a non-empty `version` | fail |
| host.docker-access | The configured socket is accessible to the user | fail, with the fix (add the user to `docker`, log in again); always also prints: "Docker socket access is root-equivalent on this host" |
| host.shared-mounts | No other container mounts the workspace or a Warden directory | fail, naming each container and mount, with the fix: stop that container or remove the mount |
| egress.open | On `check` (phase 1b): `egress.allow_all` is off. Passes with "egress.allow_all is off" | warn: "EGRESS OPEN", with the fix: run `warden egress reset` |
| host.ports | On `check`/`up` (phase 1b): every `controller.ports` `host_port` is free on `127.0.0.1` (Warden listens on it briefly and closes), unless Warden's running proxy publishes it on `127.0.0.1` (`docker inspect` of the recorded proxy ID). Passes with "no ports declared" when there are none | fail: "in use", with the fix: stop what listens there, or choose another `host_port` |

`host.shared-mounts` works like this: list every container, running or stopped
(`docker ps -aq`), and `docker inspect` their mounts. For each bind mount, resolve the source
the same way mount validation resolves paths, and fail if it is, is inside, or contains the
workspace or any Warden directory (config, state, share). A named volume whose options are
`o=bind` (among its comma-separated `o` options) with a `device` path (`docker volume inspect`)
exposes a host path too and is treated exactly like a bind mount of `device`.

No container is skipped by name, label or compose project: those can be set by anyone with Docker
access. In milestone 2 nothing is skipped at all. Skipping Warden's own containers by the container
IDs Warden recorded (in state, and from the current canary run) arrives in milestones 4 and 6 (M6: see "Controller" below).
Unit tests use recorded `docker inspect` fixtures.

Version strings are compared by their leading `major.minor.patch` (distribution builds add
suffixes such as `2.40.3+ds1-0ubuntu1`). The engine, runc, containerd and Compose versions are
shown in check details and recorded in state; only the engine version can warn.

**Daemon** (parsed from `docker info --format '{{json .}}'` and `docker version --format '{{json .}}'`)

| ID | Check | Fail or warn |
|---|---|---|
| daemon.reachable | The configured socket answers | fail |
| controller.image | On `check`/`up` (phase 1b): `controller.image` is local and passes the controller image contract, the same check the guided `init` runs. Not on `init`, whose example config holds a placeholder image | fail |
| controller.claude-version | On `check`/`up` (an update notice, decided in review): when `controller.image` is the recorded reference build, its Claude Code version equals the configured channel's current one, from the lookup in "Reference controller image". Passes with "Claude Code <version> (<channel>), up to date", or "not Warden's reference build; not checked" for any other image. Never fails: it says nothing about the sandbox | warn: "Claude Code <new> (<channel>) is available; the image has <old>", with the fix: run `warden build`, then `warden up`. Also warn when the build is from another channel than `claude_channel` (same fix), and, with the error, when the lookup fails |
| daemon.mode | `SecurityOptions` has no `name=rootless` and no `name=userns` | fail: "not supported in v1" |
| daemon.cgroup | `CgroupVersion` is `2` | fail |
| daemon.seccomp | `SecurityOptions` has `name=seccomp` | fail |
| daemon.apparmor | `SecurityOptions` has `name=apparmor` | warn: weaker isolation |
| daemon.version | Server version recorded; warn if older than Docker Engine 25.0. The detail says whether the version is on the list of tested versions kept in the code (today: 29.1.3, verified live) | warn |
| daemon.pin | On `check`/`up`/`status`: daemon `ID` equals the pinned ID | fail: "daemon changed; re-run init" |

Parsing is tested against recorded `docker info` JSON fixtures: rootful, rootless, userns-remap,
cgroup v1, no AppArmor, unreachable.

**Canary** (`init` and `check` only)

- The runtime image is `images.RuntimeImage`, pinned by digest in code.
- Warden creates temporary `warden-canary-sandbox` (internal) and `warden-canary-egress` networks,
  starts a temporary proxy exactly as `up` would (allowlist from config), and starts the canary as the
  user's UID:GID with `hardening.Settings(...)` on the sandbox network, with a temporary directory from
  Warden's state directory bind-mounted. One probe prints `key=value` lines; Warden parses them.
  Everything is always removed, even on failure.

Precisely:

- `canary.image` checks that the runtime image is local (`docker image inspect`). Warden pulls
  it only in the guided `init`, on `y`; no service ever pulls
  (every service has `pull_policy: never`). The fix is `docker pull <ref>`, or `warden init` on a terminal.
- The canary runs only if every earlier check passed or warned; otherwise every `canary.*` check is
  `not run: depends on <first failed check>`. If setup fails, every remaining `canary.*` check fails
  with that error.
- **The probe is `warden probe`**, a hidden subcommand that refuses to run unless
  `WARDEN_ROLE=canary`. It runs from the same mounted binary as the proxy, so the runtime image needs
  no shell and no `nc`. It only reports what it observes; Warden decides on the host. Its output is
  strict: an unknown, missing or duplicate key fails the canary.
- **The binary.** `init` copies the running binary (`os.Executable`) to `<state>/bin/warden-<sha256>`,
  mode 0500, and verifies it by hash after copying; it must be a static ELF for the host's
  architecture (no `PT_INTERP`). `check` creates nothing: it verifies that copy for the running
  binary's hash, or fails with "run warden init".
- **A compose project**, `warden-canary`, rendered by `compose.Render` and passed on stdin
  (`docker compose -p warden-canary -f -`). Services `warden-canary-proxy` (both networks; the binary
  read-only at `/warden`; `warden proxy --listen :3128 --allow … --ports 443 --forward 8000=warden-canary:8000`, not
  published; proxy limits) and
  `warden-canary` (sandbox network only; the binary read-only at `/warden` and
  `<state>/canary/<random>/mnt` read-write at `/canary`; `controller.resources`). The names differ
  from `up`'s, so the canary can run while Warden is up.
- **One canary at a time:** `init` creates `<state>/canary.lock`; `init` and `check` take an
  exclusive `flock` on it and fail at once if another run holds it. `check` fails with "run warden
  init" if it is missing.
- **Leftovers** from a crashed run (a container or network with a canary name) fail the canary
  with the exact `docker rm -f …` / `docker network rm …` fix. They are never removed automatically:
  anyone with Docker access can create a container with that name.
- **Sequence:** create (networks and containers, not started); read the sandbox network's gateway
  from `docker network inspect`; open the `no-host` listener; write the control file into the
  mounted directory; start; `docker wait warden-canary`; read both containers' logs; stat the
  owner file; tear down with `docker compose … down` (never `-v`), falling back to `docker rm -f`
  and `docker network rm` by the recorded IDs; remove `<state>/canary/<random>/`. A failure to
  remove anything is the `canary.cleanup` check, with the exact commands.
- **Timeouts:** 90 s for the whole canary, cleanup included; the probe waits up to 10 s for the
  control file and for the proxy port; each probe connection or lookup has 3 s.
- **Interrupts:** while the checks run (`init`, `check` and the checks `up` runs first), the first
  SIGINT or SIGTERM cancels them instead of ending Warden: the canary stops, its cleanup still runs
  (it ignores the cancellation and keeps its own 20 s), the report is printed, and the command exits
  1 with "interrupted". `init` never pins after an interrupt. A second signal ends Warden at once.
  The handling covers only the checks: at a prompt, Ctrl-C ends Warden as before.
- `host.shared-mounts` runs before the canary and the canary is gone afterwards, so nothing is
  skipped in M4.

| ID | Assertion |
|---|---|
| canary.image | The runtime image is local; never pulled by the canary |
| canary.caps | `CapEff` and `CapBnd` are `0000000000000000` |
| canary.nnp | `NoNewPrivs` is `1` |
| canary.seccomp | `Seccomp` is `2` |
| canary.uid | `Uid` and `Gid` (all four fields) equal the user's, and there are no supplementary groups other than the GID |
| canary.memory | `/sys/fs/cgroup/memory.max` equals the requested bytes and `memory.swap.max` is `0`. If `memory.swap.max` doesn't exist (no swap accounting in the kernel), it passes only if the host has no swap at all (`SwapTotal: 0 kB` in the host's `/proc/meminfo`), saying so in the detail; otherwise it fails with "cannot prove" |
| canary.pids | `/sys/fs/cgroup/pids.max` equals the requested limit |
| canary.cpu | `/sys/fs/cgroup/cpu.max` matches the requested quota (period 100000, quota within 0.1% of `cpus` × period) |
| canary.apparmor | `/proc/self/attr/current` is `docker-default (enforce)` (warn if the daemon has no AppArmor) |
| canary.rootfs | Writing to `/` fails with `EROFS` |
| canary.tmp | Writing to `/tmp` works, and `/tmp` is a `tmpfs` mounted `rw,nosuid,nodev` without `noexec`, `size=512m` and mode 1777 (the kernel omits `mode=` when it is 1777) |
| canary.mptcp | The probe opens an MPTCP socket (`socket(AF_INET, SOCK_STREAM, IPPROTO_MPTCP)`) and reads `/proc/sys/net/mptcp/enabled`. Host with MPTCP: the sysctl must be `0` and the socket must fail with `ENOPROTOOPT`. Host without: the sysctl must be absent and the socket must fail with `EPROTONOSUPPORT`. Anything else fails, including the host and the container disagreeing |
| canary.no-route | A TCP connection to `1.1.1.1:443` fails within 3 s. Control: Warden first dials it from the host; if the host can't reach it, the check fails with "cannot prove: host has no route to the control address" |
| canary.no-dns | The first allowlisted host doesn't resolve inside the sandbox. Control: the host must resolve it, or the check fails with "cannot prove" |
| canary.no-host | Warden listens on the sandbox network's gateway IP (from `docker network inspect`), on a random port, only while the probe runs; the canary's connection must fail and the listener must receive nothing. If the host has no such address (`EADDRNOTAVAIL`), it passes with "host has no address on the sandbox network". No port is ever open on the LAN |
| canary.proxy-allow | `CONNECT` to the first exact allowlist entry (or the domain of the first leading-dot entry) through the proxy returns `200` |
| canary.proxy-deny | `CONNECT` to `warden-canary.invalid` returns `403`, and the proxy logged `host not allowed` for it |
| canary.forward | The probe listens on port 8000 in the canary and connects to `warden-canary-proxy:8000`; its own listener's random token must come back, and the proxy must have logged the forward's `open` line. A connection to `warden-canary-proxy:8001`, which has no forward, must fail. It runs whether or not `controller.ports` declares any, since the proxy is the same either way |
| canary.owner | A file the canary writes to the bind mount is owned by the user's UID and GID on the host |
| canary.cleanup | Every canary container, network and directory was removed |

## Reference controller image (`images/controller/Dockerfile`)

Built by the guided `init` from the copy compiled into the binary (see "Guided init"), or by the user, then referenced in config by image ID. It follows the
image contract in `DESIGN.md`:
- `debian:trixie-slim` base (Debian 13, the current stable release; bookworm is past its regular
  security support), pinned by digest (`sha256:f6b08b09…3ec4`, recorded on the operator's host on
  2026-11-02; the contract test refuses the all-zero placeholder); `ca-certificates`, `git`, `ripgrep`, `less`, `procps`, `libatomic1` (Node.js needs it, phase 1b);
- Claude Code installed **outside `$HOME`**;
- no `USER root` entrypoint, no firewall, no `iptables`: the image runs as whatever UID Warden passes;
- `HOME=/home/agent`, `WORKDIR /workspace`.

Open question to verify, not assume: whether Claude Code's native installer supports installing
outside `$HOME`. If it doesn't, stop and present the alternatives.

Answer (M5): it doesn't. `install.sh` downloads to `~/.claude/downloads` and runs `claude install`,
which puts the launcher and versions under `~/.local`; the script says "This installer puts
everything under $HOME". The alternatives are in the M5 pull request. **Decided in review:**
skip the installer and fetch the native binary itself, the way `install.sh` does, at a pinned
version, verified against a SHA-256 pinned in the Dockerfile (alternative A). We may switch later to
running the official installer at build time (alternative B), to keep a standard Claude Code install.

Precisely (decided in the M5 review):

- **Claude Code version** (changed after the first live runs: the newest release, verified, instead
  of a pinned one; Claude Code releases too often to pin by hand). Warden builds the newest release
  of a channel, `stable` by default (`controller.claude_channel`, below).
  - **Lookup**: before a build, Warden reads `https://downloads.claude.ai/claude-code-releases/<channel>`
    over HTTPS (10 s; Go's standard client, ignoring proxy environment variables; the first HTTP request
    the `warden` binary makes on the host). The body must be exactly a version, `^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}\n?$`; anything else, or a
    failure, means no build. It is passed to the build as `--build-arg CLAUDE_VERSION=<version>` and
    named in the build summary.
  - **Verification**, in a build stage of its own (`claude-verify`) that the final image never
    inherits from:
    - Anthropic's release signing key, `https://downloads.claude.ai/keys/claude-code.asc`, through
      `ADD --checksum=sha256:<hex>`, a literal in the Dockerfile; the stage also requires its
      fingerprint to be `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`, the one Claude Code's
      documentation publishes.
    - `<version>/manifest.json`, `<version>/manifest.json.sig` and `<version>/<platform>/claude`
      through plain `ADD` (their checksums can't be literals). `gpgv` checks the detached signature
      against that key only; then `sha256sum` checks the binary against
      `platforms.<platform>.checksum` in the manifest. Any failure fails the build. `gpg`, `gpgv`
      and the JSON parsing run in this stage only; the apt packages they need are not in the final
      image.
    - The final image copies the verified binary to `/usr/local/bin/claude`, owned by root, 0755.
  - What this changes: a build no longer installs a version someone reviewed, and two builds can
    get different versions. The build record and the summary name the version, `docker images`
    shows the tag, and the config still pins the image ID, so a change is visible, never silent.
  - No `# syntax=` line, since that would pull a frontend image. Building needs BuildKit, which
    `docker build` uses only when the buildx plugin is installed (`docker-buildx` for Debian and
    Ubuntu's `docker.io`, `docker-buildx-plugin` for Docker's `docker-ce`); the legacy builder has no
    `ADD --checksum`, `ADD --chmod` or `TARGETARCH`. Warden itself doesn't need buildx.
- **Update notices**: `check` and `up` run `controller.claude-version` (see "Checks"); `up`
  prints its warning on stderr before the compose file, and goes on. It is the only check that uses
  the network from the host besides the canary.
- **`warden build`** rebuilds without deleting the config. It needs the config and the pin, runs
  guided `init`'s step 6 against them (the runtime and registry questions with the record's
  defaults, the lookup, the summary and `Build it now? [y/N]`, or "already up to date" when the
  record matches and is usable), then prints the config with a diff (`controller.image`, and any
  registry hosts added) and asks `Write it? [y/N]`. Anything but `y` writes nothing; the built image
  and its record stay. It changes nothing in Docker except the build and the tag: `warden up`
  starts the new image, and its own diff shows the new ID. It needs a terminal.
- **Tests** for the version: the lookup accepts exactly the version pattern (each malformed body,
  an HTTP error and a timeout refuse to build); the build arguments; reuse and the warning when the
  lookup fails; `warden build`'s diff, `n` writing nothing, and "already up to date"; `controller.claude-version`
  passing, warning for a newer version and for a failed lookup, and not checking a non-reference
  image. The live build
  test (`WARDEN_E2E_BUILD=1`) then requires `claude --version` in the built image to report the
  looked-up version, and a build with a wrong key checksum or a corrupted manifest signature to fail.
- **No `curl` or installer script** in the image; `ca-certificates`, `git`, `ripgrep`, `less`,
  `procps` and `libatomic1` from Debian, with the apt lists removed.
- **`ENV HOME=/home/agent DISABLE_AUTOUPDATER=1`** (Warden sets `DISABLE_AUTOUPDATER` too; the image
  is safe on its own). `/home/agent` exists, root-owned 0755: Warden mounts the agent home over it.
- **`USER 65534:65534`** (nobody), so a plain `docker run` of the image isn't root. Warden always
  passes its own `user`.
- **No `ENTRYPOINT` or `CMD`** in the Dockerfile. Warden sets the entrypoint of every service;
  `claude` is on `PATH`. The image still has the `CMD ["bash"]` it inherits from Debian, which the
  contract check allows (above) because it never runs.
- **A contract test** (`images/images_test.go`, standard library only) parses the Dockerfile and
  requires each rule above: the base pinned by digest, no `USER root` or `USER 0`, a final non-root
  `USER`, no firewall tools (`iptables`, `nft`, `ufw`), no `sudo`, `setcap` or setuid, no `curl` or
  `install.sh`, a checksum on every `ADD` except the three `claude-verify` downloads above, the
  pinned key checksum and fingerprint, no stage that inherits from `claude-verify`, Claude Code
  outside `/home`, `HOME`,
  `WORKDIR`, `DISABLE_AUTOUPDATER`, and no `ENTRYPOINT`.
- **Live test** (`TestControllerImage`): if `CONTROLLER_IMAGE` is given to `scripts/e2e.sh` (an image
  ID or digest; it must be local, nothing is built or pulled), the image's config must have a
  non-root `User`, `HOME=/home/agent`, `WorkingDir` `/workspace` and no entrypoint. Then
  `claude --version`, `git --version`, `rg --version`, `less --version` and `ps --version` must
  each succeed with `--user <uid+1>:<gid+1> --cap-drop ALL --security-opt no-new-privileges
  --read-only --network none`, a 1777 tmpfs at `/tmp` and at `/home/agent`. Finally, without
  `--read-only`, `/usr/local/bin` and `/usr/local/bin/claude` must not be writable by that UID.
  Without `CONTROLLER_IMAGE` it reports SKIP. Containers follow the e2e rules: `warden-e2e-`
  names, `--rm`, recorded for the trap, never pulled.

## Controller

`up`:
1. Load config, check the daemon pin, re-run mount validation.
2. Create the agent home `~/.local/share/warden/agents/controller/` (0700) if missing.
3. Generate `<state>/compose/warden.json`: project `warden` with
   - the two networks;
   - the proxy service (see above);
   - the controller service, container name `warden-controller`: the workspace bind-mounted at
     `/workspace` and the agent home at `/home/agent`; no terminal and no stdin; network
     `warden-sandbox` only; command `claude remote-control` (see "Server mode" below); hardening
     from `internal/hardening`; no ports; no restart policy; `depends_on` the proxy.
   - Controller environment is fixed, not configurable:
     `HTTPS_PROXY` and `https_proxy` (both set, since some tools read only one) `=http://warden-proxy:3128`, `CLAUDE_CONFIG_DIR=/home/agent/.claude`,
     `DISABLE_AUTOUPDATER=1`, `ENABLE_CLAUDEAI_MCP_SERVERS=false`, `DISABLE_TELEMETRY=1`,
     `DISABLE_ERROR_REPORTING=1`, `NODE_USE_ENV_PROXY=1` (added after the first live runs: Node.js
     24 and later ignore the proxy variables for the built-in `fetch` and `https` without it, and
     the sandbox has no DNS of its own, so those calls failed; with it they go through the proxy
     and its allowlist like every other tool. It does nothing for a Node.js that doesn't know it).
4. If the generated file differs from the last applied one, show the diff and ask `Apply? [y/N]`;
   anything but `y` stops. The first `up`, and an `up` with nothing changed, don't ask (see
   "Approval").
5. `docker compose -p warden -f <file> up -d`.
6. **Post-start verification** for the controller and the proxy: read each container's main PID from
   `docker inspect`, find the main process (the child of the container's init), and read
   `/proc/<pid>/status` on the host. `Uid` and `Gid` must equal the user's, `CapEff` and `CapBnd` must
   be zero, and `NoNewPrivs` must be 1. If not, stop everything and fail.
7. Check that Claude Code is still running, say where the sessions appear, and exit 0 (see
   "Session" below), with the start session's link if the log shows one that matches the strict
   pattern.

`down`: `docker compose -p warden down` (never `-v`). `status`: daemon pin, container states, image,
start time, and where the sessions appear while Warden's controller runs. `logs proxy|controller`: the last N lines of that container's log.

Precisely (decided in the M6 review):

- **One proxy definition.** `controller.ProxyService` builds the proxy service; `up` and the canary
  both use it, so the canary's proxy is the one `up` runs by construction (only the names differ).
- **The controller service:** `entrypoint: ["claude"]`, `command: ["remote-control",
  "--remote-control-session-name-prefix", <name>, "--spawn=worktree", "--capacity", <max_sessions>]`,
  `hostname: <name>` (`entrypoint` is required in every service since M4; `claude` is on the
  image's `PATH`). The sign-in container of `warden login` gets the same hostname;
  `compose.Validate` accepts `hostname` on any service only as one lowercase RFC 1123 label. The
  workspace bind is the path `mounts.ValidateWorkspace` resolved, never the configured string. It
  sets neither `tty` nor `stdin_open`; `compose.Validate` allows them (only with the value `true`) on the `login` service
  alone.
- **The proxy binary** is `init`'s verified copy, found with `wardenbin.Find`: `up` never installs
  it and fails with "run warden init" if it's missing.
- **`up` runs every check first, the canary included**, exactly as `check` does, read-only, before
  anything is shown: config, workspace, host and daemon checks, `controller.image`, `daemon.pin`, `host.shared-mounts`
  (which is what catches a shared folder), `host.ports` and the canary. Any failure stops `up` with the check
  table. No canary result is ever recorded: a record could only say the sandbox was safe when it
  was recorded, and the kernel, AppArmor or the daemon can change before `up`. A canary takes about
  6 s on the operator's host, small next to the rest of `up`.
- **Before anything is shown**, after the checks: mount validation re-run; the binary copy
  verified; the agent home created (`agents/` and `agents/controller/`, 0700) or, if it exists,
  required to be a private directory of the user. `down`, `status` and `logs` check the pin too: a
  different daemon's containers mean nothing to Warden.
- **`down`, `status` and `logs` don't need the config.** They work from state: the pinned socket
  and the recorded containers. If `config.json` is missing or doesn't load, they print one note on
  stderr and go on, so a typo made while the sandbox is up never leaves the user without a way to
  stop it. `up` still refuses. A config that does load is still held to the pin: if its
  `docker.socket` is not the pinned one, all four refuse as before.
- **MPTCP status is three-state.** `hardening.MPTCP` is `MPTCPUnknown` (the zero value),
  `MPTCPPresent` or `MPTCPAbsent`; `hardening.HostMPTCP` returns one of the last two or an error.
  `hardening.Settings`, `compose.Validate` and the canary's evaluation refuse `MPTCPUnknown`, so a
  caller that forgets to set it fails instead of silently dropping the sysctl. `up` reads the
  host's status exactly as the canary does.
- **Last applied file.** `state.json` gains an optional `controller` object: `applied_compose`
  (the exact bytes applied, as a JSON string, so the diff compares bytes), `applied_at`,
  `proxy_id` and `controller_id` (full container IDs), and `incident`. Older versions also
  wrote `remote_control_url` and `url_found_at`; they are still accepted when state is read, never
  written, and the next `up` drops them. `version` stays 1: optional fields are backward compatible. `init` keeps the object
  when it re-pins the same daemon and drops it when the daemon changes.
- **Approval** (changed after the first live runs: the file was printed in full and `up` always
  asked). `up` never prints the whole file; the path of the applied one is always named. It
  compares the generated bytes with the last applied file in state:
  - none (the first `up`, or after `init` re-pinned to another daemon): `First up: applying <file>.`
    and no question;
  - the same: `No changes since the last up (<file>).` and no question;
  - different: `The sandbox changed since the last up (<file>):`, a line diff (unified style, 3
    lines of context, `--- applied` / `+++ new`), then `Apply? [y/N]` on stderr. Anything but `y`
    exits 1 with "nothing applied": the running containers, the applied file and state stay as
    they were.

  `down` keeps the last applied file, so a change made while Warden is down (a `warden egress`
  change, a hand edit of the config, a new controller image) is still asked about. Every change to
  the sandbox is still approved at `up` (DESIGN.md: an allowlist change "applies on the next `up`,
  whose diff shows it"); what is dropped is approving the same sandbox again.
- **Apply.** The generated bytes are written atomically to `<state>/compose/warden.json` (0600;
  `compose/` 0700) and passed to `docker compose -p warden -f <file> up -d` (5 minutes). The
  file, the time and both container IDs (`docker inspect --format '{{.Id}}'`) go into state right
  after `up -d` succeeds, before verification, so a later `check` or `down` knows them.
- **A failure before verification stops what was started** (fail closed). `up -d` can fail part-way
  (the proxy up, the controller not), and reading the container IDs or saving state can fail after
  it. In each case `up` runs `docker compose -p warden -f <file> stop -t 0`, with its own 5 minutes
  (the first budget may be spent), and exits 1 with the fix: `warden down`, then `warden up`. It is
  not an incident: no evidence file, nothing recorded. If the stop fails too, the fix is the stop
  command itself.
- **An interrupt during the apply** (SIGINT or SIGTERM, from the `y` on) is handled the same way:
  during `up -d` or during verification it stops what was started and exits 1, and is never
  recorded as an incident. After verification has passed, an interrupt only ends the wait
  described under "Session": the containers are verified and keep running, and the message says to run `warden status`
  or `warden down`.
- **Post-start verification**, for `warden-proxy` and `warden-controller`:
  - `docker inspect --format '{{.State.Running}} {{.State.Pid}}'` must be `true` and a PID > 0;
  - that PID is `docker-init`; its children are found by reading `/proc/*/status` for `PPid`
    (no dependency on `CONFIG_PROC_CHILDREN`); there must be at least one, waited for up to 10 s;
  - for the init process and every child of it: `Uid` and `Gid` (all four fields) equal the user's;
    `CapEff`, `CapBnd`, `CapPrm` and `CapAmb` are zero; `NoNewPrivs` is 1; `Seccomp` is 2;
  - more than one child is not a failure (it was "exactly one" until a review found the problem):
    `up` verifies a container that is already running whenever it is run again, and by then init
    has adopted any process whose parent exited, such as a background job the agent left;
  - a process that exits while `/proc` is being read (`ENOENT` at the open, `ESRCH` at the read) is
    skipped; any other read error fails.
- **A verification failure is a security event: the evidence is kept.**
  - `docker compose -p warden -f <file> stop -t 0`, so the agent stops running at once.
  - `docker inspect` of both containers is saved to `<state>/incidents/<UTC time>.json` (0600;
    `incidents/` 0700).
  - The details and that path are printed, and `up` exits 1. The stopped containers stay in place,
    and state records the incident.
  - While an incident is recorded, `up` refuses, with the fix: inspect the containers and the
    incident file, then `warden down`. `down` removes the containers as usual and clears the
    incident.
- **Server mode** (replaces `claude --remote-control`, after the first live runs). The controller
  runs `claude remote-control`: a server with no chat screen, whose sessions the user drives from
  the Claude app or claude.ai/code. Each is a full Claude Code session inside the sandbox.
  - **Worktrees.** The server starts one session in `/workspace` itself. Each further session, up
    to `max_sessions` in total, gets its own git worktree under `/workspace/.claude/worktrees/`, on
    its own branch, so two sessions don't edit the same files. They share `/workspace/.git`. That
    is why the workspace must be a repository root (`workspace.git`).
  - **No terminal.** A question nobody has answered then ends the server with an error, where with
    a terminal it would wait forever in a container that looks healthy. Fail closed. Without a
    terminal the server writes plain timestamped lines ("Connected · <session link>", "Session
    disconnected", "Shutting down"), with no escape codes: under 1 KB in a 10-minute live run, so
    Docker's log stays small and readable.
  - **Its sessions come back.** On start the server brings back the session it last served from
    `/workspace`, so the first session can be an earlier one with an earlier name. Claude Code
    records that session in the agent home (`.claude/projects/-workspace/bridge-pointer.json`), so
    the record survives `down` and a recreated container.
  - **After a crash `warden up` brings the session back** (required). `up` runs the server with
    the same flags as always, never `--continue` or `--session-id`: both refuse `--spawn` and
    `--capacity`, and `--continue` alone runs one session only. A live test (Claude Code 2.1.348
    and 2.1.352, outside Warden) showed a plain restart reattaching the same session both after
    SIGKILL to the server and after SIGTERM, which logs "Environment preserved. Restart `claude
    remote-control` to reconnect existing sessions." Not yet shown: that the conversation is kept,
    that sessions started from the app come back, a recreated container, and how long the record
    lasts (a restart after about 25 hours got a new session).
  - **Restarts.** Per Claude Code's documentation, the server exits after about 10 minutes without
    network, and starting it again within about four hours brings its sessions back. Warden doesn't
    restart it (no restart policy; the operator's decision, for now): `status` shows it exited, and
    `warden up` starts it again, through every check and post-start verification.
  - Warden doesn't set a permission mode. Claude Code's own default applies, and its permission
    questions are answered in the app.
- **Session.** After verification `up` waits 10 s, then requires the recorded controller to be
  running still.
  - Running: it prints `Claude Code is running as "<name>". Start or open its sessions in the
    Claude app or at claude.ai/code.` and exits 0. That proves the server started and didn't
    give up; it doesn't prove that it is connected, and the message doesn't claim it.
  - **The session link.** `up` then reads the last 200 lines of the controller's log through
    `controller.StripTerminal` and `termsafe`, and takes the first line after the last `Serving
    /workspace` line that has the form `[<time>] Connected · <link>`. That is the start session.
    The link must match `state.RemoteControlURL` (the strict pattern from `DESIGN.md` §2), or it
    isn't printed. A match prints `Session: <link>` (on a terminal, an OSC 8 hyperlink Warden builds
    from the validated string; otherwise plain text). No match prints nothing more: the line above
    already says where the sessions are, and `warden logs controller` shows the log. The link is
    never written to state; `status` reads it the same way each time.
  - Exited: it prints the last 20 lines of the controller's log (through `controller.StripTerminal`
    and `termsafe`), stops the project as in "A failure before verification", and exits 1 with the
    fix: run `warden login` if the log asks for a login, for trust in `/workspace` or to enable
    Remote Control. It isn't an incident.
- **Signing in (`warden login`).** Claude Code needs three things from the user, once: a claude.ai
  login, trust in `/workspace`, and a yes to "Enable Remote Control?". It keeps all three in the
  agent home. There is no documented flag that accepts the last two, and Warden doesn't answer them
  for the user.
  - **Where:** a separate compose project, `warden-login`, with its own networks and its own proxy
    from `controller.ProxyService`, as the canary has. Its one other service, `login`, has the
    controller's image, mounts, environment and hardening, plus `tty` and `stdin_open`. It publishes
    no ports.
  - **Login check:** `claude auth status`, without a terminal. Exit 0 with `"loggedIn": true` and
    `"authMethod": "claude.ai"` is signed in; exit 1 with `"loggedIn": false` is not. Anything else
    is an error, never "signed in".
  - **`warden login`**: stdin and stdout must be a terminal. It runs every check first, as `up`
    does, then:
    1. `claude auth login`, on the user's terminal. The user opens the link in their own browser.
    2. The login check, which must now say signed in.
    3. `claude remote-control` with the controller's own flags plus `--no-create-session-in-dir`,
       on the user's terminal, so Claude Code asks its two questions. Warden first prints:
       `Answer Claude Code's questions with y. When it shows a link, press Ctrl-C.`
    4. The project is removed with `docker compose -p warden-login down` (never `-v`), also after a
       failure or an interrupt.
  - It refuses while the controller is running ("run warden down first"): two servers in one
    directory share one record of their sessions. A live run showed it: a second server took the
    first one's session and the first reported "Session failed".
  - **`up`** runs the login check after its other checks and before it applies anything. Not
    signed in: on a terminal it asks `Sign in to Claude now? [y/N]` and on `y` runs the steps above;
    otherwise it exits 1 with the fix `warden login`. The login check can't see the two questions;
    if they are unanswered, the server exits and "Session" above reports it.
  - While Claude Code has the terminal, its output reaches it unfiltered: the one exception in
    `DESIGN.md` §2, approved by the operator. Afterwards Warden writes `controller.TerminalReset`,
    which switches off the terminal modes Claude Code may have left on.
- **`status [--json]`:** the pin (if it fails: printed, exit 1, nothing else queried); for each of
  `warden-proxy` and `warden-controller`: state (or `not found`), image, start time, ID, and whether
  the ID is the one Warden recorded ("not started by Warden" otherwise); a recorded incident; and,
  while the recorded controller is running with no incident, the same session line as `up`
  (without the name if the config can't be loaded) and the session link, read as `up` reads it
  (`session_link` in JSON, omitted when there is none). Containers not running is not a failure: exit 0.
- **`down`:** pin check, then `docker compose -p warden down` (5 minutes; never `-v`, never `-f`).
  The container IDs and any incident are cleared from state; the last applied file is kept
  (the next `up` diffs against it).
- **`logs proxy|controller [-n N]`:** pin check, then `docker logs --tail N <container>`, stdout to
  stdout and stderr to stderr. A non-zero docker exit is exit 1.
- **`attach` is removed.** Server mode has no chat to attach to. `warden logs controller` shows what
  the server prints.
- **Container output is never printed raw** (`DESIGN.md` §2: the agent controls what its container
  prints). `logs`, the log lines `up` prints and the process names in a failed
  verification all go through `internal/termsafe`: every control character except newline and tab
  is removed. The controller's log can carry escape sequences, so they are removed whole first
  (`controller.StripTerminal`, CR LF as one newline) and it reads as text rather than as `[31m`
  leftovers; `termsafe` then removes whatever that one pass left. There is no raw mode:
  `docker logs warden-controller` is the raw log, for a user who wants it.
- **`host.shared-mounts` and Warden's own containers.** A container whose full ID is recorded in
  state is skipped only if every one of its mounts is one Warden gave it: for the controller, the
  resolved workspace at `/workspace` and the agent home at `/home/agent`; for the proxy, a
  `<state>/bin/warden-<sha256>` copy at `/warden`. Any other mount on it is a finding as usual.
  Never by name or label.
- **Tests:** a golden file for the generated compose JSON
  (`internal/controller/testdata/warden.golden.json`, regenerated with `go test
  ./internal/controller -update`); `up`, `down`, `status` and `logs` end to end against the fake
  runner with a fixture `/proc`.
- **Live test** (`TestUpDown`): with `CONTROLLER_IMAGE` given to `e2e.sh`, `warden up` with `y` and
  no terminal. The test's agent home is never signed in, so `up` must exit 1 naming `warden login`,
  before it applies anything, and leave no container or network of `warden` or `warden-login`.
  Post-start verification, `check` while up and `status` with both running are not tested live:
  they need a signed-in agent home (the operator chose this for now; a test-only image could cover
  them later). It reports SKIP without `CONTROLLER_IMAGE`, and also if any of those containers or
  networks already exists: `up` uses the real project name, so the test never touches a Warden
  that is up. Its containers are recorded for the script's trap and `down` always runs at the end.
- **Manual live check** (once, on the first live run of M8; it needs the Claude app): after
  `warden up`, start two sessions on the server in the app and ask each for `pwd` and its git
  branch. The first must be in `/workspace` on the checked-out branch, the second under
  `/workspace/.claude/worktrees/` on a new branch, and a third must be refused. Then
  `warden logs controller` must show the session links as plain lines, and `up` must have printed
  the first session's link.
- **Manual crash check** (same run): send a message in each session, then `docker kill
  warden-controller`. `warden up` must print the same session link as before, and the first
  session must still show its conversation in the app. Record whether the second session came back.
  Then `warden down` and `warden up` (a new container): the same checks.

## Prototype results

A standalone prototype of the proxy was run on a real rootful Docker host:
- With the controller only on an internal network, direct connections failed, outside names didn't
  resolve, the proxy allowed listed hosts and refused others.
- The internal network had no default route, and the host was unreachable on its gateway address,
  including on a port the host listens on for all addresses.
- Claude Code logged in, ran commands and worked over **Remote Control** with the proxy as its only exit.
- Tunnels stayed open for over an hour (Remote Control), so the proxy must not time out idle tunnels.
- Hosts actually used: `api.anthropic.com` (API and Remote Control), `platform.claude.com` (login),
  plus `downloads.claude.ai` (auto-updater: disabled above), `mcp-proxy.anthropic.com` (claude.ai
  connectors: disabled above) and `raw.githubusercontent.com` (release notes: optional).
- The prototype logged only on close, so long tunnels were invisible while open. Hence open and close logging.

## Tests

- No test needs Docker, root or the network.
- Every check, every mount rule and every proxy deny path: at least one passing and one failing test.
- Golden-file test for the generated compose JSON.
- The hardening invariants test above.
- `cli` tests run commands end to end against a fake runner and temp directories.

## Live tests (`test/e2e`, `scripts/e2e.sh`)

Live tests run on the user's host, against the real daemon, at a reviewed commit. They are the
only tests that touch Docker. Only run them on commits that have been reviewed: the e2e binary runs
on the host with Docker access, which is root-equivalent.

- `test/e2e/` builds only with the build tag `e2e`.
- `scripts/e2e.sh <40-char commit SHA> [repo-url]` (default `https://github.com/rviscuso/warden`):
  refuses to run as root; refuses a branch name or short SHA, so the commit can't move between
  review and test; prints the SHA being tested.
- It creates a temp root under `${XDG_CACHE_HOME:-$HOME/.cache}` (outside `/tmp`, which mount
  validation forbids), with siblings `ws/`, `config/`, `state/` and `share/`, never nested, and
  deletes the whole root on exit, including on failure (`trap`).
- `TestCheckIsReadOnly` compares every path under the temp root before and after `check`: mode,
  size, owner and mtime. The one exception is the mtime of `<state>/canary` itself, which changes
  when the canary creates and removes its run directory; that directory must still be empty
  afterwards, with the same mode and owner.
- It clones the repo fresh into the temp root and checks out the SHA, and stops unless the script
  itself is byte-identical to that commit's `scripts/e2e.sh` (so the script that runs is the reviewed
  one, and knows what that commit's tests need), then builds and runs the unit
  tests in a Go container: image pinned by digest in the script (overridable with `GO_IMAGE`; tags
  refused either way), `--network none --user <uid>:<gid> --cap-drop ALL --security-opt
  no-new-privileges --read-only --tmpfs /tmp:exec --pids-limit 512 --memory 1g`, `GOCACHE` inside the
  temp root. It compiles the e2e test binary there, then runs it on the host as the normal user.
- E2e tests never change anything outside the temp root, with one exception: the
  `host.shared-mounts` test may `docker create` (never start) one container from the Go build image
  (already local), named `warden-e2e-<random>` with label `warden.e2e=1`, mounting the e2e
  workspace read-only, and always removes it (defer plus trap). Nothing is ever pulled: if the image
  isn't local, that test reports SKIP.
- The proxy live tests run the real `warden proxy` on the host, listening on `127.0.0.1`, and change
  nothing. The tunnel test first connects directly with TLS to `api.anthropic.com:443`: if that
  fails there is no network and it reports SKIP; if it works and the proxied connection fails, it
  fails. It also checks a deny and the log lines. The private-address test allows `localtest.me`, a
  public name that resolves to `127.0.0.1`, and expects the non-public-address refusal; if the name
  doesn't resolve only to loopback addresses at test time, it reports SKIP, never a pass.
- The canary live tests run `warden init` and `warden check` with the real canary, using
  the runtime image pinned in code (it must already be local), and
  check afterwards that no canary container, network or directory is left. A **negative control**
  runs `warden probe` in a deliberately unhardened `docker run` (no `--cap-drop`, no
  `no-new-privileges`, writable root, no `sysctls`, as another non-root UID and GID) and requires
  `canary.caps`, `canary.nnp`, `canary.rootfs`, `canary.uid` and, on a host with MPTCP, `canary.mptcp` to fail, so the canary is shown not to pass vacuously. These tests
  extend the exception above to their networks and containers, under the same rules: `warden-e2e-`
  or canary names, always removed, never pulled, SKIP if the image isn.t local.
- The ports live test (phase 1b, needs `CONTROLLER_IMAGE`) runs `up` with one declared port on a
  free host port. Since M8 the test's agent home isn't signed in, so it requires what `TestUpDown`
  requires and that nothing answers on `127.0.0.1:<host_port>` afterwards. The port's path through
  the proxy into the controller is not tested live until a signed-in agent home or a test-only
  image is available.

## Milestones (one pull request each, reviewed before the next starts)

1. Skeleton: module, `cmd/warden`, `internal/cli` with help for every command, `version`, `internal/paths`, `internal/config`, `internal/mounts`, `internal/docker`.
2. Host and daemon checks (including `host.shared-mounts`), `config.valid` and `workspace.valid`, `init` (without canary) and `check`, state file with the daemon pin, root refusal, and the live-test harness (`test/e2e`, `scripts/e2e.sh`).
3. `internal/proxy` and `warden proxy`.
4. `internal/hardening` and the canary (uses the proxy).
5. Reference controller image in `images/controller/`.
6. Controller: `up` (with approval prompt, post-start verification), `down`, `status`, `logs`.
7. Guided `init` (interactive only on a terminal): workspace creation with `git init`, the runtime image pinned in code and pulled on approval, the reference controller image built from the binary on approval.
8. Server mode (`claude remote-control`, `max_sessions`, `workspace.git`), Claude sign-in on `up`, `warden login`, `attach` removed.

## Done means

- `gofmt -l .` prints nothing; `go vet ./...` and `go test ./...` pass; `CGO_ENABLED=0 go build ./cmd/warden` succeeds.
- `go.mod` has no `require` lines.
- `warden --help` and every `warden <cmd> --help` print usage.
- Nothing is claimed as working against a real daemon. Real runs happen on the user's host, later.
