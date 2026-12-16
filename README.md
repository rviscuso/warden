# Warden

**The agent gets the repo. Warden guards the rest.**

Warden is a control plane for sandboxed agentic development. One CLI puts a coding agent
such as Claude Code in a hardened container where it can change the repository and nothing
else, reach only pre-approved domains, and expose no port Warden hasn't declared.

No more hand-maintained compose files, firewall scripts and Docker flags: declare the
sandbox, and Warden builds it, proves it holds, and keeps it that way. Warden itself is
deterministic: no AI runs in the control plane, and every change to the sandbox needs
human approval.

Written in Go with no third-party dependencies.

**Status: early development.** See [DESIGN.md](DESIGN.md) for the design and threat model.

| Phase | Scope | Status |
|---|---|---|
| 1 | `init` / `check` (prerequisites + canary isolation checks), egress proxy with domain allowlist, controller `up` / `down` / `status` / `logs` | In progress |
| 1b | Runtimes in the controller image (Python, Node.js, pnpm, Go, Rust), declared ports on `127.0.0.1`, egress learning mode | Spec in review |
| 2 | Direct push with a machine-account token | Not started |
| 3 | Services: MCP servers and apps, declared ports, per-service egress | Not started |
| 4 | Approved actions that need secrets, extra egress or another image | Not started |
| 5 | `publish` via bundles into a clean clone | Not started |

Nothing is verified against a real Docker daemon yet. This table will say when it is.

## Build

You need Go 1.27 or later. Warden has no third-party dependencies, so the build downloads nothing.

```
git clone https://github.com/rviscuso/warden
cd warden
CGO_ENABLED=0 go build -o warden \
  -ldflags "-X github.com/rviscuso/warden/internal/cli.buildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  ./cmd/warden
./warden version
```

`warden version` shows the commit, whether the code had uncommitted changes, the commit time
and the build time. Go doesn't record a build time itself, so the `-ldflags` line sets it. Without
that line the build still works, and `built` says `unknown`.

Put the binary in a folder you will never use as a workspace, such as `~/.local/bin`. The agent
can change everything in its workspace, including a `warden` binary stored there.

If an older `warden` is also on your `PATH`, `warden` and `./warden` may be different builds.
Run `./warden version` and `which warden` to see which one you are using.

## Run

Warden runs on Linux (amd64 or arm64) with Docker installed. Run it as your normal user, not
as root.

```
./warden init              # asks a few questions, writes the config, runs every check, pins the daemon
./warden check             # runs the checks again; changes nothing
./warden up                # shows what it will start and asks y/N
./warden status            # shows the containers
./warden logs controller   # or proxy; -n N for the last N lines
./warden attach            # your terminal on Claude Code; detach with Ctrl-P then Ctrl-Q
./warden down
```

On a terminal, `init` asks for the workspace, extra allowed domains, the Remote Control name,
resource limits and the controller image. Answer `build` to the image question to build
Warden's reference image (this needs `docker buildx`). The config goes to
`~/.config/warden/config.json` and the state to `~/.local/state/warden/`.

### First run: log in to Claude Code

After `up`, Claude Code's session appears in the Claude app and at claude.ai/code under the
Remote Control name. Warden doesn't print a link to it. On a first run the session isn't there
yet, because Claude Code is waiting for you to log in:

1. Run `./warden attach`. If the screen is blank, press Enter.
2. Answer Claude Code's first-run questions. Log in with your Claude account (a claude.ai
   subscription): Remote Control doesn't work with an API key.
3. Open the login link in any browser, sign in, and paste the code back.
4. When Remote Control has started, detach with Ctrl-P then Ctrl-Q. Don't press Ctrl-C: it
   stops Claude Code.

The login is kept in Warden's agent home, so later runs of `up` skip this. If your terminal
still misbehaves after you detach (for example, if you used `docker attach` instead of
`warden attach`), run `reset`.

## Unit tests

The unit tests need no Docker daemon or network. Docker is replaced by a scripted fake.

```
gofmt -l .        # prints nothing when the code is formatted
go vet ./...
go test ./...
```

A few tests report `SKIP` when the host lacks something they need, such as a pseudo-terminal
(`/dev/ptmx`) or `git`.

## Live tests

The live tests in `test/e2e` run against a real Docker daemon. They start containers and run
the `warden` binary on your host with Docker access, which is equivalent to root, so run them
only at a commit you have reviewed. `scripts/e2e.sh` takes a full commit SHA, clones that
commit into a temporary folder, runs `gofmt`, `go vet` and the unit tests in a pinned Go
container with no network, builds Warden, then runs the live tests on the host. It deletes the
temporary folder when it exits, including on failure.

Nothing is pulled during the run, so pull the two pinned images first. The Go image digest is
`GO_IMAGE_PINNED` in `scripts/e2e.sh`, and the runtime image is `RuntimeImage` in
`images/images.go`:

```
docker pull golang@sha256:<digest from scripts/e2e.sh>
docker pull busybox@sha256:<digest from images/images.go>
```

Then run the commit's own copy of the script (it refuses any other copy):

```
git checkout --detach <sha>
scripts/e2e.sh <sha>
```

Optional settings:

| Variable | Effect |
|---|---|
| `CONTROLLER_IMAGE=sha256:<id>` | Also run the tests that need a controller image. It must already be local. Without it, those tests report `SKIP`. |
| `WARDEN_E2E_BUILD=1` | Also test the guided init's reference build. It takes minutes and needs network. |
| `WARDEN_E2E_RUNTIMES=all` | Also build the controller image with runtimes (`all`, or a list such as `python`) and run each tool under the hardening with no network. It takes minutes and needs network. |
| `WARDEN_E2E_SOCKET=<path>` | Use a Docker socket other than `/var/run/docker.sock`. |
| `GO_IMAGE=golang@sha256:<digest>` | Use another Go image. It must be pinned by digest. |

See [docs/phase-1.md](docs/phase-1.md#live-tests-teste2e-scriptse2esh) for exactly what the
live tests check and change.

## Contributing with a coding agent

An agent working on this repository (see [CLAUDE.md](CLAUDE.md)) pushes only `agent/<topic>`
branches and opens pull requests, and a person reviews and merges them. Give the agent its own
GitHub account and a token that can do only that.

1. Create a separate GitHub account for the agent. Invite it to the repository as a collaborator
   with the **Write** role, not Maintain or Admin. Give it access to nothing else.
2. Protect `main` so nothing reaches it without a pull request. In the repository, go to
   Settings → Rules → Rulesets → New branch ruleset, target the default branch, and turn on
   "Restrict deletions", "Block force pushes" and "Require a pull request before merging". Don't
   add the agent account to the bypass list.
3. Signed in as the agent account, go to Settings → Developer settings → Personal access tokens →
   Tokens (classic) → Generate new token (classic):
   - Expiration: 30 days or less.
   - Scopes: only `public_repo`. Don't select `repo`, `workflow` or anything else. Without
     `workflow`, GitHub rejects any push that changes `.github/workflows/`.

   A fine-grained token would be narrower, but it can select only repositories owned by the
   token's own account or its organizations, and this repository is owned by another account.
4. Put the token in a file that the agent reads each time it needs it (CLAUDE.md expects
   `/run/secrets/gh_token`). Never put it in an environment variable, git config or the
   repository. To write it without it showing on screen or in your shell history, run this,
   then paste the token and press Enter:
   ```
   umask 077
   read -rs TOKEN && printf '%s' "$TOKEN" > /path/to/gh_token && unset TOKEN
   ```
   If the file is bind-mounted into a container, write it in place like this, or restart the
   container afterwards. An editor that saves by replacing the file leaves the container with
   the old token.
5. From the agent's environment, check the token. This should print `200`:
   ```
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $(cat /run/secrets/gh_token)" https://api.github.com/repos/rviscuso/warden
   ```

When the token expires, repeat steps 3 to 5 and delete the old token.

Warden itself needs no GitHub token in phase 1.
