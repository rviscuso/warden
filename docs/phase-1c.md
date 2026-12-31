# Phase 1c: one Warden per workspace

Read `DESIGN.md` and `docs/phase-1.md` first. This file changes phase 1; where it is silent,
phase 1 (with phase 1b and M8) holds. If anything here is ambiguous or looks wrong, stop and ask.

## Goal

Today Warden runs one sandbox: one config, one agent home, and fixed Docker names
(`warden-proxy`, `warden-controller`, …). The operator works on several repositories and wants a
sandbox for each, side by side:

```
cd ~/code/app && warden up        # app's sandbox
cd ~/code/site && warden up       # site's, alongside it
```

Each sandbox is an **instance**: one workspace, its own config, state, agent home, Claude login,
Remote Control server and Docker names.

## What stays the same

- **Settings never live in the workspace** (decided in review, 2026-12-30). The agent can write
  anything in its workspace, so a config there would let it change its own sandbox: open egress,
  add ports, swap the image (`DESIGN.md` §2, "Container definition"). Every instance's config is in
  Warden's config directory, which is never mounted. Warden reads nothing in a workspace to decide
  anything about an instance.
- Mount validation, hardening, the proxy, post-start verification, the canary and every check work
  as in phase 1, per instance.
- One daemon pin for all instances: they share the Docker daemon, so the trust decision is one.

## Instances

- **Name**: `^[a-z0-9][a-z0-9-]{0,23}$`, unique. It becomes part of Docker names, which is why it is
  short and lowercase. Two names are reserved (decided in review): `canary`, whose names would be
  the canary's own (`warden-canary`, `warden-canary-proxy`, …), and any name ending in `-login`,
  since instance `app`'s sign-in project is `warden-app-login`, which would be instance
  `app-login`'s project (and its proxy and networks would clash the same way). `init` refuses
  them and says why.
- **One instance per workspace.** Two instances may not have the same workspace, and neither's
  workspace may be inside the other's (resolved paths): one agent could otherwise write the other's
  workspace, and `host.shared-mounts` would see the other instance's controller as a finding.
- **Docker names** (the fixed `warden` becomes `warden-<name>`):

  | Today | Instance `app` |
  |---|---|
  | project `warden`, `warden-proxy`, `warden-controller` | project `warden-app`, `warden-app-proxy`, `warden-app-controller` |
  | networks `warden-sandbox`, `warden-egress` | `warden-app-sandbox`, `warden-app-egress` |
  | login project `warden-login` (M8) | `warden-app-login` |

  The canary keeps its own names and its one global lock: one canary at a time for all instances.
- **Remote Control name** (`controller.remote_control_name`): the guided `init`'s default becomes
  `w-<instance name>` (decided in review, 2026-12-30), so the app lists each server by its
  instance: instance `discogs-chat` offers `[w-discogs-chat]`. Phase 1 offers `w-<workspace folder
  name>` (#35); an instance is named after its folder by default, so the two usually agree. An
  instance name always makes a valid Remote Control name (at most 26 characters, starting with a
  letter). It isn't required to be unique.

  Since #37 the name is also the controller's hostname and the prefix of untitled sessions, and
  that carries over per instance unchanged: instance `discogs-chat` runs with
  `hostname: w-discogs-chat` and `--remote-control-session-name-prefix w-discogs-chat`, and its
  sign-in container (`warden-discogs-chat-login`) gets the same hostname. The Claude app's folder
  label is the workspace's GitHub repository name, or `workspace` without a remote, with the
  hostname added when two labels match (seen live on 2026-12-30). Since every instance mounts its
  workspace at `/workspace`, two remote-less instances show as `workspace · w-<name>`, which
  the hostname keeps apart.

## Files

| Purpose | Today | Per instance |
|---|---|---|
| Config | `~/.config/warden/config.json` | `~/.config/warden/instances/<name>.json` |
| State | `~/.local/state/warden/state.json` (pin and controller) | The pin, `bin/`, `docker-config/`, `canary/` and `canary.lock` stay global in `~/.local/state/warden/`. The controller object, `compose/`, `incidents/` and the reference build record (`reference-image.json`) move to `~/.local/state/warden/instances/<name>/` |
| Agent home | `~/.local/share/warden/agents/controller/` | `~/.local/share/warden/agents/<name>/` |

All directories keep phase 1's rules: 0700, owned by the user, never loosened silently. Mount
validation refuses a workspace that is, is inside or contains any of them, as today.

Each instance keeps its own reference build record (decided in review). One global record would
hold only the last build of any instance: building for one instance would replace another's
record, and that one's reuse and its Claude Code update notice (`controller.claude-version`) would
stop working. A second instance with the same runtimes builds again, mostly from BuildKit's cache,
and may get the same image ID. The build context and its Docker config, `build/`, stay global:
each build gets a fresh random directory anyway.

## Choosing the instance

Every command that acts on an instance (`init` for an existing one, `check`, `up`, `down`,
`status`, `logs`, `login`, `egress`, and `build` from PR #33) finds it this way:

1. `--instance <name>` (`-i`), if given.
2. Otherwise the current directory, resolved with `filepath.EvalSymlinks`: the instance whose
   resolved workspace is that directory or contains it. Only Warden's own config files are read
   to find it; nothing in the current directory is.
3. Otherwise the command fails (exit 1), lists the instances with their workspaces, and gives the
   fixes: `cd` into one, pass `-i <name>`, or run `warden init` here.

The chosen instance is named on the first line of every command's output
(`Instance app (/home/alice/code/app)`), so the user always sees which sandbox they're changing.

## Commands

- **`warden init`** in a directory with no instance starts the guided setup for a new instance:
  the workspace defaults to the current directory, as today, then a new question,
  `Instance name [<workspace folder name, lowercased, other characters as ->]`. Without a
  terminal it fails as today, printing an example config, and also the path it belongs at. In a
  directory with an instance, `init` re-runs that instance's checks, as `init` with a config does
  today.
- **`warden list`** (new): every instance, its workspace, and whether its controller is running,
  read from state and `docker inspect` by recorded ID, as `status` does. It needs no instance.
- **`warden status`** outside any instance's workspace, with no `-i`, prints what `warden list`
  prints instead of failing.
- **`warden down --all`** (decided in review): `down` for every instance, in name order, with no
  instance needed. Each one is named as it goes; a failure for one doesn't stop the others, and
  any failure makes the exit code 1. It never touches anything but instances' recorded projects.
- Everything else is unchanged, per instance.

## Ports

A host port can be published by one instance only. `host.ports` already requires each declared
`host_port` to be free unless Warden's own running proxy publishes it. That proxy must now be the
chosen instance's own; a port another instance publishes fails with that instance's name.

## Existing setups

No migration (decided in review: starting over is fine). A host with phase 1's
`~/.config/warden/config.json` and no `instances/` directory has an old setup. Every command
refuses, before doing anything, with the exact steps:

1. `docker compose -p warden down`, which stops the old containers (their names are phase 1's);
2. move `~/.config/warden/config.json` aside;
3. `warden init` in the workspace, which sets up a new instance; then `warden login` signs in again.

The old agent home (`~/.local/share/warden/agents/controller/`) and the old state stay where they
are, and the refusal says they can be deleted once the new instance works. Warden never deletes
them itself.

## Tests

- Name rules, the reserved names included; overlapping and equal workspaces refused; the instance found from a subdirectory,
  through a symlink, by `-i`, and not found (with the list); nothing read from the workspace.
- Docker names, networks and the login project per instance; two instances' compose files share
  no name; the golden file per instance.
- Per-instance state, agent home and reference build record; global pin and binary copies. Two
  instances with different runtimes each reuse their own build, and each one's
  `controller.claude-version` checks its own image.
- `warden list`; `status` outside any workspace; `host.ports` naming the other instance.
- An old setup refused by every command, with the three steps; `warden down --all` over several
  instances, one failing and the others still stopped.
- Live: two instances up at once, each verified, `check` passing for both, `down` of one leaving
  the other running.

## Implementation notes

Choices made in the code where this file is silent (PR #34). Each is open to review.

- **The `Instance <name> (<workspace>)` line goes to stderr**, so `--json` output on stdout stays
  pure JSON. For a new instance, guided `init` prints it after the name question, the first
  moment the name is known.
- **`workspace.unique`**, a new check after `workspace.git`: no other instance's workspace is
  this one, inside it or contains it. Hand-edited configs can break the rule after `init`
  checked it. Another instance's config that doesn't load fails it too: its workspace can't be
  proven apart (fail closed).
- **Finding the instance from the directory fails closed** while any instance's config doesn't
  load: that instance's workspace might hold the directory. The error names `-i`. With
  `-i <name>`, `down`, `status` and `logs` still work for an instance whose config doesn't load,
  as in phase 1. They also work for one whose config was deleted while its state directory
  remains.
- **`status` prints the list** only when no instance holds the directory and none was chosen.
  `status --json` never does: it fails as before, so its output keeps one shape.
- **Re-pinning drops every instance's controller record**, as phase 1's re-pin dropped the one
  record: the containers they name belong to the old daemon.
- **`host.shared-mounts`** treats every instance's recorded containers as Warden's own. Each
  controller may mount only its own instance's workspace and agent home; each proxy, only a
  verified binary copy. Anything else is a finding.
- **The sign-in project's compose file** is `instances/<name>/compose/login.json`, next to
  up's `warden.json`.
- **Guided `init` creates the instance's state directory once the name is given**, so the image
  step can keep its reference build record there. If `init` stops after that (EOF, a declined
  build), the empty directory stays; it holds nothing.
- **`warden init` without a terminal** prints where the new config belongs: `-i`'s name if
  given, else the current folder's name made valid, else `<instance name>`.
- **The live tests** use a random instance name (`e2e-<8 hex>`) for every sandbox, so they never
  share Docker names with an instance on the host.
