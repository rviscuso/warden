package controller

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"github.com/rviscuso/warden/internal/compose"
	"github.com/rviscuso/warden/internal/config"
)

// PortHost is the host name in every port URL: browsers send *.localhost to
// the local machine (RFC 6761), and it is a separate site from localhost,
// so the agent's page gets its own cookies (docs/phase-1b.md, "Opening the
// agent's page is not sandboxed").
const PortHost = "warden.localhost"

// PortsReminder is printed under the port URLs.
const PortsReminder = "These pages run the agent's code in your browser, outside the sandbox. Open them in a separate browser profile."

// PortURL is one declared port as up and status print it.
type PortURL struct {
	Port     int    `json:"port"`
	HostPort int    `json:"host_port"`
	URL      string `json:"url"`
}

// appliedPorts reads the ports the proxy publishes from a compose file up
// applied: what Docker was given, not the config, which may have changed
// since.
func appliedPorts(applied string) ([]PortURL, error) {
	var f struct {
		Services map[string]struct {
			Ports []compose.PortMapping `json:"ports"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(applied), &f); err != nil {
		return nil, fmt.Errorf("the applied compose file: %w", err)
	}
	var out []PortURL
	for _, m := range f.Services["proxy"].Ports {
		hp, err := strconv.Atoi(m.Published)
		if err != nil || hp < config.MinHostPort || hp > 65535 || strconv.Itoa(hp) != m.Published ||
			m.Target < 1 || m.Target > 65535 || m.HostIP != compose.LoopbackIP {
			return nil, fmt.Errorf("the applied compose file publishes an unexpected port: %+v", m)
		}
		out = append(out, PortURL{Port: m.Target, HostPort: hp, URL: "http://" + PortHost + ":" + m.Published})
	}
	return out, nil
}

// printPorts prints each port's URL and the reminder; nothing without ports.
func printPorts(w io.Writer, ps []PortURL) {
	if len(ps) == 0 {
		return
	}
	for _, p := range ps {
		fmt.Fprintf(w, "Port %d: %s\n", p.Port, p.URL)
	}
	fmt.Fprintln(w, PortsReminder)
}
