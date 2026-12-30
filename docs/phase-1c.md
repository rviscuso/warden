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
  short and lowercase.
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
  the instance name, so the app lists each server by its instance. It isn't required to be unique.

## Files

| Purpose | Today | Per instance |
|---|---|---|
| Config | `~/.config/warden/config.json` | `~/.config/warden/instances/<name>.json` |
| State | `~/.local/state/warden/state.json` (pin and controller) | The pin, `bin/`, `docker-config/`, `canary/`, `canary.lock` and the reference build record stay global in `~/.local/state/warden/`. The controller object, `compose/` and `incidents/` move to `~/.local/state/warden/instances/<name>/` |
| Agent home | `~/.local/share/warden/agents/controller/` | `~/.local/share/warden/agents/<name>/` |

All directories keep phase 1's rules: 0700, owned by the user, never loosened silently. Mount
validation refuses a workspace that is, is inside or contains any of them, as today. Reference
builds are shared: two instances with the same runtimes reuse one image.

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
- Everything else is unchanged, per instance.

## Ports

A host port can be published by one instance only. `host.ports` already requires each declared
`host_port` to be free unless Warden's own running proxy publishes it. That proxy must now be the
chosen instance's own; a port another instance publishes fails with that instance's name.

## Existing setups

A host with phase 1's `~/.config/warden/config.json` and no `instances/` directory has one unnamed
instance. Commands refuse with the fix: run `warden down`, then `warden migrate <name>`.

`warden migrate <name>` (new, one-off) needs the old layout, a valid name, no running `warden-*`
containers from the old names, and a terminal. It prints every move and asks `Move them? [y/N]`:
`config.json` → `instances/<name>.json`, the state's controller object, `compose/` and `incidents/`
→ `instances/<name>/`, and `agents/controller/` → `agents/<name>/` (so the Claude login and the
sessions' records come along). Every move is a `rename` within one filesystem; if any can't be,
nothing is moved. The next `warden up` shows a diff with every Docker name changed.

## Tests

- Name rules; overlapping and equal workspaces refused; the instance found from a subdirectory,
  through a symlink, by `-i`, and not found (with the list); nothing read from the workspace.
- Docker names, networks and the login project per instance; two instances' compose files share
  no name; the golden file per instance.
- Per-instance state and agent home; global pin, binary copies and reference build record.
- `warden list`; `status` outside any workspace; `host.ports` naming the other instance.
- `warden migrate`: each refusal, the moves, a cross-filesystem move refused with nothing moved.
- Live: two instances up at once, each verified, `check` passing for both, `down` of one leaving
  the other running.

## Open questions

1. Is `warden migrate` worth it, or is it simpler to start over (`warden down`, delete the old
   config, `warden init`, and sign in again)? Migration keeps the Claude login and sessions.
2. Should `warden down --all` exist, to stop every instance?
