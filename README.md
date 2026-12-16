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
CGO_ENABLED=0 go build -o warden ./cmd/warden
./warden version
```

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
./warden status            # also shows the Remote Control URL
./warden logs controller   # or proxy; -n N for the last N lines
./warden down
```

On a terminal, `init` asks for the workspace, extra allowed domains, the Remote Control name,
resource limits and the controller image. Answer `build` to the image question to build
Warden's reference image (this needs `docker buildx`). The config goes to
`~/.config/warden/config.json` and the state to `~/.local/state/warden/`.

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
| `WARDEN_E2E_SOCKET=<path>` | Use a Docker socket other than `/var/run/docker.sock`. |
| `GO_IMAGE=golang@sha256:<digest>` | Use another Go image. It must be pinned by digest. |

See [docs/phase-1.md](docs/phase-1.md#live-tests-teste2e-scriptse2esh) for exactly what the
live tests check and change.
