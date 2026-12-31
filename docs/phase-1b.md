# Phase 1b: runtimes, declared ports and egress commands

Read `DESIGN.md` and `docs/phase-1.md` first. This file is the spec for phase 1b, which builds on
phase 1 and lands after it. It moves declared ports forward from phase 3. If anything here is
ambiguous or looks wrong, stop and ask; don't guess.

Three features:

1. **Runtimes.** The guided `init` can add language runtimes (Python, Node.js, Go, Rust)
   to the controller image it builds, so the agent can run, build and test projects in those
   languages inside its sandbox (`DESIGN.md` §9: "Ordinary builds and tests run inside the agent's
   own sandbox").
2. **Declared ports.** The user can declare controller ports to open on the host, bound to
   `127.0.0.1` only, so they can see what the agent runs (a Next.js dev server, for example).
3. **Egress commands.** `warden egress` lists, adds and removes allowlist entries, can open egress
   to any public HTTPS host as a saved setting, and resets to the Anthropic hosts.

Decided in review (2026-12-16):

| Decision | Choice |
|---|---|
| Runtime sources | Official releases, pinned by version and SHA-256 in the Dockerfile; Python through uv, Rust through rustup |
| Runtimes offered | Python, Node.js, Go, Rust |
| pnpm | Not in the image. pnpm 12 on npm is a launcher whose install script fetches the real binary, so an offline install from a checked file fails. The agent runs `npm install -g pnpm` when a project needs it (npm registry allowed) |
| Package registries | Offered per runtime as a separate `y/N`, default no |
| Build | One Dockerfile: the reference Dockerfile unchanged (its final stage named), then the runtime steps. A second build `FROM` the reference image ID doesn't work under BuildKit (tested on a real host) |
| Next.js | Not a runtime: it is a project dependency. Node.js and the npm registry are enough |
| Ports | Moved forward from phase 3 into this phase |
| Egress commands | `warden egress` with `list`, `allow`, `remove`, `open` and `reset`; learning mode dropped. Changes apply on the next `up` |
| Open egress | A saved setting (`egress.allow_all`), set by `warden egress open`, cleared only by `warden egress reset`. The proxy still refuses IP literals, non-public addresses and other ports. The allowlist stays the default |
| Reset | Back to `api.anthropic.com` and `platform.claude.com` only, egress closed |
| Anthropic hosts | `warden egress remove` refuses them |
| Rust | rustup, the Rust project's recommended installer, pinned |
| Changing runtimes later | `warden build` (asks the runtime questions again); was: run the guided `init` again |
| Image size | No warning |
| Port binding | `127.0.0.1` only, for every user |
| Port URLs | Printed as `http://warden.localhost:<host_port>`, so the agent's page doesn't share `localhost` cookies, with a reminder that the page runs outside the sandbox |
| Spec | This file, separate from `docs/phase-1.md` |

## Runtimes

### Catalog

Compiled into the binary, next to the reference Dockerfile (`images/`). Each runtime is pinned
by exact version, with one SHA-256 per architecture (`amd64`, `arm64`), as literals in its
Dockerfile fragment. Versions are chosen when this phase is implemented; the table shows the line
each follows.

| Runtime | Source | Installed to | On `PATH` |
|---|---|---|---|
| Python | `uv` release binary (GitHub, astral-sh/uv), then `uv python install <exact version>` (python-build-standalone, checked by uv against the checksums built into that uv version) | `/opt/uv`, Pythons in `/opt/uv/python` | `uv`, `uvx`, `python`, `python3` |
| Node.js | nodejs.org official `linux-x64` / `linux-arm64` archive, current LTS line; it needs `libatomic1`, which the reference image installs, and the build runs `node --version` so a Node.js that can't start fails the build | `/opt/node` | `node`, `npm`, `npx` |
| Go | go.dev official archive, newest release | `/opt/go` | `go`, `gofmt` |
| Rust | rustup, the Rust project's recommended installer: the `rustup-init` binary from `static.rust-lang.org/rustup/archive/<version>/<target>/rustup-init`, then `rustup-init -y --no-modify-path --profile minimal --component rustfmt,clippy --default-toolchain <exact version>` | `/opt/rust` (`RUSTUP_HOME=/opt/rust/rustup`, `CARGO_HOME=/opt/rust/cargo` during the build) | `rustc`, `cargo`, `rustfmt`, `cargo-clippy`, `rustup` |

Rules (each checked by the contract test):
- Every download is an `ADD --checksum=sha256:<64 hex>` of an `https://` URL with the exact version
  in it, one stage per architecture so each checksum is a literal (the reference image's pattern).
- No `curl`, no `wget`, no installer script (`install.sh`, `rustup.sh`, the uv or Node install
  scripts), no extra apt sources or keys, no Corepack.
- Two tools then download what they install, and check it themselves: `uv python install` (against
  the checksums built into the pinned uv) and `rustup-init` (against the SHA-256 of each component
  in the Rust release manifest, fetched over HTTPS from `static.rust-lang.org`). That is the
  providers' recommended way to install them. It is weaker than a literal checksum in the
  Dockerfile, because the Rust manifest is trusted over HTTPS rather than pinned. The exact
  toolchain version is still pinned, and `rustup-init` itself is pinned by a literal checksum.
- Everything is installed outside `/home`, owned by root, not writable by the agent.
- The reference image ends with `USER 65534:65534`, so installing into `/opt` needs root. Every
  runtime stage starts `FROM reference` or `FROM` an earlier runtime stage, and its first
  instruction is `USER 0`; the final stage's last instruction is `USER 65534:65534`. The contract
  test allows `USER 0` only as the first instruction of a runtime stage (the reference
  Dockerfile's rule, no root `USER` anywhere, stays as it is), and the contract check on the built
  image still requires a non-root user.
- The final stage keeps the reference image's `USER 65534:65534`, `WORKDIR /workspace`, `HOME` and
  `DISABLE_AUTOUPDATER`, and adds no `ENTRYPOINT` or `CMD`. The result must pass the controller
  image contract (`docs/phase-1.md`), checked after the build as today.
- Environment the fragments set in the image, so the tools don't download or phone home on
  their own:
  - Python (uv):
    - `UV_PYTHON_INSTALL_DIR=/opt/uv/python`: where the build installs Python, and where uv looks
      for its managed Pythons at run time, so it finds that one instead of looking in the agent home.
    - `UV_PYTHON_DOWNLOADS=never`: uv never downloads a Python while the agent works, even when asked
      (`/opt` is read-only to the agent, and the downloads come from `github.com`, which isn't
      offered). A project that needs another Python version gets uv's clear "no interpreter found"
      error instead.
    - `UV_LINK_MODE=copy`: uv's cache (agent home) and a project's virtual environment (workspace)
      are on different mounts, where uv can't hard-link. Copying is what uv would fall back to
      anyway; this only removes the warning.
    - At build time, `uv python install --default <exact version>` with `UV_PYTHON_BIN_DIR=/usr/local/bin`
      puts `python` and `python3` on `PATH`.
    - The live test proves these against the pinned uv version: `uv python find` prints the
      `/opt/uv/python` one, and `uv python install 3.12` fails without a download.
  - Node.js: `NEXT_TELEMETRY_DISABLED=1`, `NPM_CONFIG_UPDATE_NOTIFIER=false`,
    `NPM_CONFIG_PREFIX=/home/agent/.npm-global` (global installs go to the agent home, since
    `/opt` is read-only to the agent), and `/home/agent/.npm-global/bin` at the end of `PATH`, so a
    global install such as `npm install -g pnpm` runs but can't shadow the image's own tools.
  - Go: `GOTOOLCHAIN=local` (never downloads another toolchain), `GOTELEMETRY=off`.
  - Rust: `RUSTUP_HOME=/opt/rust/rustup` (the installed toolchain, read-only),
    `CARGO_HOME=/home/agent/.cargo` (cargo's registry cache and `cargo install` output, writable),
    `/opt/rust/cargo/bin` on `PATH` (the tools installed at build time), and
    `RUSTUP_AUTO_INSTALL=0` (a project's `rust-toolchain.toml` naming another version fails clearly
    instead of starting a download). The live test confirms that the pinned rustup honors it.
- Caches and package stores go to the agent home (`~/.cache/uv`, `~/.npm`, `~/go`,
  `~/.cargo`), which persists between runs. The workspace stays only the repository.
- No size warning: all four runtimes add roughly 1.5–2 GB, and the summary line before
  `Build it now?` lists what will be installed.

### Build

One build of one Dockerfile: the reference Dockerfile, unchanged, followed by the runtime steps,
which build on its final stage inside the same file:

```
<the reference Dockerfile, whose final stage is named: FROM claude-${TARGETARCH} AS reference>
… per chosen runtime, in the catalog's order: its stages, each FROM reference or an earlier
  runtime stage, each starting with USER 0 (one stage per architecture for downloads) …
FROM <the last runtime stage>
USER 65534:65534
```

- Tested on a real host (2026-12-16): BuildKit's default `docker` driver doesn't resolve
  `FROM sha256:<ID>` from the local image store. It looks the ID up as an image on Docker Hub
  (`docker.io/library/sha256:…`) and fails with `pull access denied`. So a separate second build
  `FROM` the reference image's ID is impossible. A local tag would work, but anyone with Docker
  access can move a tag between Warden tagging and building, so the base would no longer be
  pinned. Building both in one file keeps everything pinned and needs no lookup at all.
- BuildKit caches each step, so the reference part is rebuilt only when it changes.
- The reference Dockerfile changes in one way: its final stage gets the name `reference`. That
  changes its SHA-256 once, so an existing reference build record stops matching and the next
  `build` rebuilds it, mostly from cache.
- Warden generates the runtime part from fixed fragments compiled into the binary, in a fixed
  order, and appends it to the embedded reference Dockerfile. The result goes into a fresh
  `<state>/build/<random>/context/` holding only that file, as the reference build does. The same
  build rules apply: `docker buildx build --progress=plain --build-arg CLAUDE_VERSION=… --iidfile …`, the build's own empty
  Docker config, output streamed through `termsafe`, 20 minutes, directory always removed.
- If the user chooses no runtime, Warden builds the reference Dockerfile alone, exactly as today.
- The build record (`<state>/reference-image.json`) gains `runtimes: ["python", "node", …]`, and
  its `dockerfile_sha256` is the SHA-256 of the Dockerfile actually built. A later guided `init`
  offers a recorded build as the default only if the selection is the same, the SHA-256 matches
  what this binary would generate for it, and the image is local and passes the contract.

### Guided `init`

The controller image step (`docs/phase-1.md`, step 6) asks these first, whether it then reuses
the recorded build or builds:

1. For each runtime, in catalog order: `Add Python (uv, Python 3.x.y)? [y/N]`, then Node.js, then Go,
   then Rust. Each line names the exact version that would be installed. The default is `y`, shown as `[Y/n]`,
   for a runtime the usable reference build record has.
2. For each chosen runtime, a separate question naming the exact hosts:
   `Allow the Python package index (pypi.org, files.pythonhosted.org)? [y/N]`. On `y` those hosts
   are added to `egress.allow`, like every other answer.

   | Runtime | Hosts |
   |---|---|
   | Python | `pypi.org`, `files.pythonhosted.org` |
   | Node.js | `registry.npmjs.org` |
   | Go | `proxy.golang.org`, `sum.golang.org` |
   | Rust | `index.crates.io`, `static.crates.io` |

   Without them the agent can run code but can't install packages. `github.com` is never offered
   here: allowing it lets the agent send data almost anywhere.
3. If the recorded build matches, it is reused. Otherwise one summary line, the exact build command
   and `Build it now? [y/N]`. One build, of the reference Dockerfile with the chosen runtimes
   appended.
4. The contract check runs on the final image, whose ID goes into `controller.image`.

Changing the runtimes later means running `warden build` (changed after the first live runs; it
asks the runtime questions again). Before that: running the guided `init` again (delete `config.json` first;
decided in review: no separate command).

### Contract check on every `check` and `up`

Today the contract is checked only when the guided `init` asks for the image, so an ID typed into
`config.json` by hand isn't checked. Phase 1b adds a `controller.image` check to `check` and `up`
(id `controller.image`, after `daemon.reachable`): the image is local and passes the contract.
This matters more once users build their own images.

## Declared ports

### Config

```json
"controller": {
  …,
  "ports": [ { "port": 3000 }, { "port": 5173, "host_port": 8080 } ]
}
```

- `ports` is optional; default none. At most 8 entries.
- `port`: the port the agent's server listens on inside the controller, 1–65535, except 3128:
  the proxy listens on the same port number to forward it, and 3128 is its egress port.
- `host_port`: optional, default `port`; 1024–65535 (Warden never asks for a privileged port).
- No two entries share a `port` or a `host_port`.
- There is no field for the host address: every port is bound to **`127.0.0.1` only**. To reach it
  from another machine, the user forwards it, for example `ssh -L 3000:127.0.0.1:3000 <server>`.
  Binding other addresses would expose whatever the agent runs to the network.
- Inside the sandbox, ports are inbound only: they give the agent no new way out.

### Opening the agent's page is not sandboxed

A page the agent serves is code the agent wrote, and a browser that opens it runs that code with
the browser's network access, not the sandbox's. Three consequences:

1. **Egress around the allowlist.** The page can send anything it was given, such as workspace
   content, to any website. That traffic leaves from the browser; the proxy never sees it.
2. **Shared `localhost` cookies.** Cookies are scoped by host name, not port: a page on
   `http://localhost:<port>` can read and set the cookies of every other app the user runs on
   `localhost`. It can also send requests to other local ports.
3. **The user's networks.** The page can send requests to anything the browser can reach: other
   devices on the LAN or on a VPN such as a tailnet. The browser hides most responses, but the
   requests arrive.

What Warden does:

- It prints every port URL as `http://warden.localhost:<host_port>`, never `localhost` or
  `127.0.0.1`. Chrome and Firefox send every `*.localhost` name to the local machine with no DNS
  or `/etc/hosts` entry (RFC 6761), and it is a separate site from `localhost`, so the page gets
  its own cookies and can't read those of other local apps (point 2). The same URL works through
  `ssh -L <host_port>:127.0.0.1:<host_port> <server>`, because the browser's machine resolves it.
  Safari may not resolve `*.localhost`; the README gives the one-line `/etc/hosts` entry.
- Under the URLs, `up` and `status` print one line: "These pages run the agent's code in your
  browser, outside the sandbox. Open them in a separate browser profile."
- The README explains points 1–3 and the advice: a separate browser profile (it is the only
  thing that covers all three), no sensitive services on `localhost` on the viewing machine, and
  for remote access `ssh -L` rather than `tailscale serve` (shared with the tailnet) and never
  `tailscale funnel` (public).
- Points 1 and 3 can't be fixed from the host side; Warden doesn't claim to.

### How a port reaches the controller

The controller is on the `internal` sandbox network, and Docker doesn't publish ports for a
container that has only internal networks. The controller stays there. Instead the **proxy
container**, already the only container on both networks, also forwards the declared ports:

```
host 127.0.0.1:<host_port> ──published──▶ warden-proxy :<port> ──sandbox network──▶ warden-controller:<port>
```

- `warden proxy` gains `--forward <listen port>=<target host>:<port>`, repeated. Warden passes
  exactly one per declared port, with the target always `warden-controller`. It accepts plain TCP
  and splices both ways; it never connects anywhere else, and it refuses a target that isn't on the
  flag.
- The proxy service publishes `127.0.0.1:<host_port>:<port>` for each declared port, and nothing
  else. `compose.Validate` refuses any published port not bound to `127.0.0.1`, and any on a
  service other than the proxy.
- Each forwarded connection is logged like a tunnel: a JSON line when it opens and one when it
  closes (client, port, bytes, duration), so `warden logs proxy` shows who connected.
- The agent's server must listen on all interfaces inside the controller (`0.0.0.0`), not only
  `localhost`: Next.js `next dev` does by default; Vite needs `--host`. The README says so.
- `up` shows the published ports in the compose file and its diff, so adding a port needs the
  same `y` as any other change. After start, `up` and `status` print each port as
  `http://warden.localhost:<host_port>` with the reminder line above (the URL is printed, never
  opened). Dev servers that check the `Host` header accept `*.localhost` by default (Vite does);
  the README says how to allow it for one that doesn't.

### Checks

- `host.ports` (`check`, `up`): every `host_port` is free on `127.0.0.1` (Warden listens on it
  briefly and closes), unless Warden's own running proxy holds it.
- The canary gains `canary.forward`: through a forward to the canary's own listener, a connection
  reaches the declared target and nothing else (a second, undeclared port refuses).
- Mount validation, hardening and the egress rules don't change.

## Egress commands

Editing `egress.allow` by hand is slow and easy to get wrong. `warden egress` manages it, and can
open egress to any public HTTPS host as a saved setting. Learning mode (`up --learn`, recording
the hosts used and offering them afterwards) was specified first and dropped in review
(2026-12-16): a list you edit directly, plus an explicit open setting, is simpler.

```
warden egress list           the allowlist, and whether egress is open
warden egress allow HOST...  add entries to egress.allow
warden egress remove HOST... remove entries from egress.allow
warden egress open           allow any public HTTPS host, until warden egress reset
warden egress reset          back to the Anthropic hosts only, and egress closed
```

### Config

`egress` gains one optional field, `allow_all` (a boolean, default `false`, written only when
`true`). `egress.allow` keeps its rules and is used again as soon as `allow_all` is off.

### Each command

- `list` prints each entry of `egress.allow`, one per line, in the file's order, then either
  `Egress follows this list.` or `EGRESS OPEN: the agent can reach any public HTTPS host (this
  list applies again after warden egress reset).` It reads only `config.json` and works without a
  terminal.
- `allow HOST...` checks every entry with the `egress.allow` rules (names only, a leading dot for
  subdomains, no wildcards, IPs, schemes or ports). If any is invalid, nothing is written. Entries
  already on the list (exactly) are skipped and named. A leading-dot entry is only added if the
  user types it.
- `remove HOST...` removes exact entries. An entry that isn't on the list fails the whole command,
  and nothing is written. `api.anthropic.com` and `platform.claude.com` are refused: Claude Code
  can't work without them.
- `open` sets `allow_all`. Before asking, it prints the warning below.
- `reset` sets `egress.allow` to `api.anthropic.com`, `platform.claude.com` and clears `allow_all`,
  dropping every other entry, including package registries chosen in `init`.
- Only `reset` turns `allow_all` off. `allow` and `remove` still edit the list while egress is
  open, and say that the list applies only after `warden egress reset` (decided in review: the
  last mode chosen stays until reset).
- Each command that changes something shows the whole new `config.json` and a diff against the
  current one, then `Write it? [y/N]`. On `y`, written atomically, mode 0600. Warden writes its own
  format (the guided `init`'s); comments and key order the user added by hand are not kept, and
  the prompt says so. A command that would change nothing says so and asks nothing.
- Changing commands need a terminal; without one they change nothing.
- They change only `config.json`. The running proxy keeps its flags until the next `warden up`,
  which shows the change in its diff as usual, and each command ends by saying so.

### Open egress

When `allow_all` is set, `up` starts the proxy with `--allow-all`; the compose file and its diff
show it, so the approval covers it. Only the allowlist check is lifted. The proxy still:
- accepts only `CONNECT`, only to the allowed ports (default 443);
- refuses IP literals: hosts are names only;
- resolves names itself and refuses private, loopback, link-local, multicast, unspecified and
  carrier-grade NAT addresses, so the agent still can't reach the host, the LAN or a cloud
  metadata service;
- logs every connection. A host not on the list is logged with `decision: allow` and
  `reason: "allow-all: not on the allowlist"`.

Mount validation, hardening, the UID and post-start verification don't change.

The warning, printed by `warden egress open` before `Write it?` and by every `up`, right before
`Apply? [y/N]` (or, with nothing to ask, before the containers start) while `allow_all` is set:
`EGRESS OPEN: the agent can reach any public HTTPS host. Anything it can read (the workspace, its
Claude login) could be sent anywhere. Run warden egress reset to go back to the allowlist.`

`status` prints `EGRESS OPEN` at the top when the running proxy was started with `--allow-all`
(read from the applied compose file), and `check` reports `egress.open` as a warning while
`allow_all` is set in the config.

## Tests

- Contract test (`images/images_test.go`) over every fragment and every combination of runtimes
  (Python, Node.js, Go, Rust: 16 combinations): every rule above; every download
  pinned with a literal checksum per architecture; the fixed order; the reference part byte-identical to the embedded reference Dockerfile.
- Guided `init`: each question, the registry hosts added only on `y`, the record and its reuse
  rules, the reference Dockerfile alone when nothing is chosen; the `[Y/n]` default from the record; reuse with no build and no image question; a declined
  build or a missing buildx exiting 1 with nothing written; the tag after a build, and a failed
  `docker tag` only warning; several domains on one line, a line with one bad entry adding
  nothing, and the open-egress question writing `allow_all` only on `y`.
- Config: each `ports` rule has a failing test.
- Compose: published ports only on the proxy, only `127.0.0.1`, exactly the declared ones.
- `up` and `status` print each port as `http://warden.localhost:<host_port>`, followed by the
  reminder line.
- `warden proxy --forward`: splices, logs, refuses an undeclared target.
- Proxy `--allow-all`: an unlisted public host is allowed and logged with its reason; private
  addresses, IP literals and other ports are still refused.
- Config: `allow_all` parses, defaults to off, and is written only when on.
- `warden egress`: each command; invalid or unknown entries writing nothing; the Anthropic hosts
  refused by `remove`; `open` kept by `allow` and `remove` and cleared by `reset`; the warning; the
  config diff and atomic write; `n` and no terminal changing nothing.
- `up` with `allow_all`: `--allow-all` in the proxy's command and the diff, the warning on every
  `up`, right before `Apply?` when it asks. `status` and `check` show it.
- Live tests (opt-in, like the reference build): build with each runtime and run `python3 -V`,
  `uv --version`, `node -v`, `go version`, `cargo -V`, `rustfmt -V` as the user's UID
  with Warden's hardening; `uv python find` and a failing `uv python install`, and a failing
  toolchain auto-install in a project with `rust-toolchain.toml`, with no download attempted; `up` with a declared port and a server in the controller, reached from the host on
  `127.0.0.1` and not on the host's other addresses.

## Open questions

None left. Resolved in review (2026-12-16): `FROM` an image ID doesn't work under BuildKit, so one
combined Dockerfile (see Build); Rust through rustup; the uv settings above; changing runtimes by
running the guided `init` again; no size warning; `127.0.0.1` only; port URLs on
`warden.localhost` with a reminder that the page runs outside the sandbox. Learning mode was
dropped for `warden egress`, with open egress as a saved setting that only `reset` clears.
