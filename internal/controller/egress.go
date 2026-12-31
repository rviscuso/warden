package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/paths"
)

// OpenWarning is printed by warden egress open before Write it?, and by
// every up before Apply? while egress.allow_all is set.
const OpenWarning = "EGRESS OPEN: the agent can reach any public HTTPS host. Anything it can read (the workspace, its\nClaude login) could be sent anywhere. Run warden egress reset to go back to the allowlist."

// OpenStatus is status's first line while the running proxy allows all.
const OpenStatus = "EGRESS OPEN: the running proxy lets the agent reach any public HTTPS host. Run warden egress\nreset, then warden up, to go back to the allowlist."

// appliedAllowAll reports whether the compose file up applied starts the
// proxy with --allow-all: what Docker was given, not the config.
func appliedAllowAll(applied string) (bool, error) {
	var f struct {
		Services map[string]struct {
			Command []string `json:"command"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(applied), &f); err != nil {
		return false, fmt.Errorf("the applied compose file: %w", err)
	}
	return slices.Contains(f.Services["proxy"].Command, "--allow-all"), nil
}

// Egress runs warden egress: list prints the allowlist; allow, remove,
// open and reset change config.json after showing it with a diff and a y
// on stdin (docs/phase-1b.md, "Egress commands"). It reads and writes only
// config.json: the running proxy changes at the next up.
func Egress(env Env, sub string, hosts []string) error {
	if err := paths.CheckDir(env.Dirs.Config, env.UID); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fail(runInit, "%s does not exist", env.Dirs.Config)
		}
		return err
	}
	file := env.Dirs.ConfigFile()
	old, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fail(runInit, "no config at %s", file)
		}
		return err
	}
	cfg, err := config.Parse(old)
	if err != nil {
		return fail("edit "+paths.ShellQuote(file)+", then run warden check", "%v", err)
	}
	if (sub == "allow" || sub == "remove") != (len(hosts) > 0) {
		return fmt.Errorf("egress %s: wrong number of hosts", sub)
	}
	next := *cfg
	next.Egress.Allow = slices.Clone(cfg.Egress.Allow)
	switch sub {
	case "list":
		for _, a := range cfg.Egress.Allow {
			fmt.Fprintln(env.Stdout, a)
		}
		if cfg.Egress.AllowAll {
			fmt.Fprintln(env.Stdout, "EGRESS OPEN: the agent can reach any public HTTPS host (this list applies again after warden egress reset).")
		} else {
			fmt.Fprintln(env.Stdout, "Egress follows this list.")
		}
		return nil
	case "allow":
		for _, h := range hosts {
			if err := config.ValidateAllowEntry(h); err != nil {
				return fail("", "nothing written: %q: %v", h, err)
			}
		}
		for _, h := range hosts {
			if slices.Contains(next.Egress.Allow, h) {
				fmt.Fprintf(env.Stdout, "Already on the list: %s\n", h)
				continue
			}
			next.Egress.Allow = append(next.Egress.Allow, h)
		}
	case "remove":
		for _, h := range hosts {
			if slices.Contains(config.AnthropicHosts, h) {
				return fail("", "nothing written: %s stays on the list: Claude Code can't work without it", h)
			}
			if !slices.Contains(next.Egress.Allow, h) {
				return fail("warden egress list shows the entries", "nothing written: %q is not on the list", h)
			}
			next.Egress.Allow = slices.DeleteFunc(next.Egress.Allow, func(e string) bool { return e == h })
		}
	case "open":
		next.Egress.AllowAll = true
	case "reset":
		next.Egress.Allow = slices.Clone(config.AnthropicHosts)
		next.Egress.AllowAll = false
	default:
		return fmt.Errorf("egress: unknown subcommand %q", sub)
	}
	if next.Egress.AllowAll == cfg.Egress.AllowAll && slices.Equal(next.Egress.Allow, cfg.Egress.Allow) {
		fmt.Fprintln(env.Stdout, "Nothing to change; config.json is unchanged.")
		return nil
	}
	if err := proposeConfig(env, file, old, next, warning(sub == "open")); err != nil {
		return err
	}
	fmt.Fprintln(env.Stdout, "Written. It takes effect at the next warden up, which shows the change.")
	if next.Egress.AllowAll && sub != "open" {
		fmt.Fprintln(env.Stdout, "Egress is still open: the list has no effect until warden egress reset, which also sets it back to the Anthropic hosts.")
	}
	return nil
}

func warning(open bool) string {
	if open {
		return OpenWarning
	}
	return ""
}

// proposeConfig shows next as the new config.json with a diff against old,
// prints warning (if any) on stderr, asks Write it? [y/N] and writes it on
// y, atomically. Anything else is an error: nothing written. It never
// writes what wouldn't load.
func proposeConfig(env Env, file string, old []byte, next config.Config, warning string) error {
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if _, err := config.Parse(data); err != nil { // never write what wouldn't load
		return err
	}
	fmt.Fprintf(env.Stdout, "The new %s:\n\n", file)
	env.Stdout.Write(data)
	fmt.Fprintf(env.Stdout, "\nChanges:\n\n%s\n", strings.Replace(Diff(old, data), "--- applied\n", "--- current\n", 1))
	fmt.Fprintln(env.Stdout, "Warden writes its own format: comments and key order you added by hand are not kept.")
	if warning != "" {
		fmt.Fprintf(env.Stderr, "\n%s\n\n", warning)
	}
	fmt.Fprint(env.Stderr, "Write it? [y/N] ")
	if !confirmed(env.Stdin) {
		return fail("", "nothing written; config.json is unchanged")
	}
	if err := writeAtomic(file, data); err != nil {
		return fmt.Errorf("write %s: %w", file, err)
	}
	return nil
}
