package controller

import (
	"encoding/json"
	"fmt"
	"slices"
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
