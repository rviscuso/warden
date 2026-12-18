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
| 1b | Runtimes in the controller image (Python, Node.js, Go, Rust), declared ports on `127.0.0.1`, `warden egress` to manage the allowlist | In progress |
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
./warden status            # shows the containers and the port URLs
./warden egress list       # the hosts the agent may reach; see "Allowed hosts"
./warden logs controller   # or proxy; -n N for the last N lines
./warden attach            # your terminal on Claude Code; detach with Ctrl-P then Ctrl-Q
./warden down
```

On a terminal, `init` asks for the workspace, extra allowed domains (several per line), whether
to open egress, resource limits, the Remote Control name and the runtimes to add. It reuses
Warden's last reference image build when the runtimes match, and otherwise builds it, which
needs `docker buildx`; declining the build ends `init` with nothing written. To use another
image, edit `controller.image` afterwards. The config goes to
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

## Allowed hosts

By default the agent reaches only the Anthropic hosts (`api.anthropic.com`,
`platform.claude.com`), plus any package registries you allowed in `init`. Manage the list with
`warden egress`:

```
./warden egress list                          # the list, and whether egress is open
./warden egress allow pypi.org .example.com   # a leading dot also allows subdomains
./warden egress remove pypi.org
./warden egress open                          # any public HTTPS host, until reset
./warden egress reset                         # back to the Anthropic hosts only, egress closed
```

Each change shows the new `config.json` with a diff and asks y/N. It takes effect at the next
`./warden up`, whose diff shows it. Warden writes `config.json` in its own format, so comments and
key order you added by hand are not kept. The Anthropic hosts can't be removed.

`open` lets the agent send anything it can read (the workspace, its Claude login) to any public
HTTPS host. Even then the proxy refuses IP addresses, private and internal addresses (your LAN,
the Docker host, cloud metadata) and ports other than 443. It stays open until
`./warden egress reset`, which also drops every host you added. While it's open, every `up`
warns, `status` says `EGRESS OPEN`, and `check` warns.

## Ports

To open a page the agent serves, such as a dev server, declare its port in
`~/.config/warden/config.json`:

```json
"controller": {
  "ports": [ { "port": 3000 }, { "port": 5173, "host_port": 8080 } ]
}
```

- `port` is where the agent's server listens inside the container; `host_port` (default: the
  same) is where you open it. At most 8 ports.
- Every port is bound to `127.0.0.1` only, never to your network. There is no setting for it.
- The agent's server must listen on all interfaces inside the container, not only on
  `localhost`: `next dev` does by default; Vite needs `--host`.
- `up` shows the change in its diff and asks `y/N`, as for any other change. Then `up` and
  `status` print each port as `http://warden.localhost:<host_port>`. Warden never opens it.

**Why `warden.localhost`.** Chrome and Firefox send every `*.localhost` name to your own machine
with no DNS entry, and the browser treats it as a separate site from `localhost`, so the page
can't read the cookies of other apps you run on `localhost`. Safari may not resolve it; add this
line to `/etc/hosts`:

```
127.0.0.1 warden.localhost
```

Most dev servers accept `*.localhost` (Vite does). If yours answers "invalid host" or "blocked
host", add `warden.localhost` to its allowed-hosts setting.

**From another machine,** forward the port over SSH and open the same URL there:

```
ssh -L 3000:127.0.0.1:3000 <server>
```

### Opening the agent's page is not sandboxed

The page is code the agent wrote, and your browser runs it with your browser's network access,
not the sandbox's:

1. **It can send data anywhere.** The page can send anything it was given, such as files from
   the workspace, to any website. That traffic leaves from your browser; Warden's proxy never
   sees it.
2. **It shares `localhost`.** Cookies are scoped by host name, not port: a page on
   `http://localhost:<port>` can read and set the cookies of every other app on `localhost`, and
   can send requests to other local ports. `warden.localhost` avoids the cookie part.
3. **It can reach your networks.** The page can send requests to anything your browser can
   reach: devices on your LAN or on a VPN such as a tailnet. The browser hides most responses,
   but the requests arrive.

So:

- **Open these pages in a separate browser profile.** It is the only advice that covers all
  three.
- Don't run sensitive services on `localhost` on the machine you view them from.
- For remote access, use `ssh -L` (only you get the port). `tailscale serve` shares it with your
  whole tailnet, and `tailscale funnel` makes it public: never use funnel for these pages.

Warden can't fix points 1 and 3 from the host side, and doesn't claim to.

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
| `CONTROLLER_IMAGE=sha256:<id>` | Also run the tests that need a controller image. It must already be local. They include `up` with a declared port on a free host port. Without it, those tests report `SKIP`. |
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
