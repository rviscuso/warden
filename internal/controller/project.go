// Package controller runs Warden's sandbox: it generates the compose
// project (the egress proxy and the controller), and implements up, down,
// login, status and logs, and post-start verification. See
// docs/phase-1.md, "Controller".
package controller

import (
	"errors"
	"fmt"
	"path/filepath"

	"strconv"

	"github.com/rviscuso/warden/internal/compose"
	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/hardening"
	"github.com/rviscuso/warden/internal/instance"
)

// Names are one instance's Docker names (docs/phase-1c.md): its up project
// and its sign-in project. Every name starts with warden-<instance>, so two
// instances never share one, and none is the canary's (warden-canary-*):
// instance.ValidateName reserves canary and names ending in -login.
type Names struct {
	Project, Proxy, Controller, SandboxNet, EgressNet                string
	LoginProject, LoginProxy, Login, LoginSandboxNet, LoginEgressNet string
}

// NamesFor returns the Docker names of the named instance.
func NamesFor(inst string) (Names, error) {
	if err := instance.ValidateName(inst); err != nil {
		return Names{}, err
	}
	p := "warden-" + inst
	return Names{
		Project: p, Proxy: p + "-proxy", Controller: p + "-controller",
		SandboxNet: p + "-sandbox", EgressNet: p + "-egress",
		LoginProject: p + "-login", LoginProxy: p + "-login-proxy", Login: p + "-login",
		LoginSandboxNet: p + "-login-sandbox", LoginEgressNet: p + "-login-egress",
	}, nil
}

const (
	ProxyPort       = "3128"
	BinaryTarget    = "/warden"
	WorkspaceTarget = "/workspace"
	HomeTarget      = "/home/agent"
)

// ProxyParams are the proxy service's inputs.
type ProxyParams struct {
	UID, GID      int
	ContainerName string
	RuntimeImage  string
	Binary        string // <state>/bin/warden-<sha256>
	Allow         []string
	Host          hardening.Host // the host kernel: see hardening.HostMPTCP
	// Forwards are declared ports: the proxy listens on each Port and
	// forwards it to ForwardTo:Port on the sandbox network
	// (docs/phase-1b.md). Publish also publishes each on
	// 127.0.0.1:HostPort; the canary forwards without publishing.
	Forwards  []config.Port
	ForwardTo string
	Publish   bool
	// AllowAll starts the proxy with --allow-all (egress.allow_all).
	AllowAll bool
}

// ProxyService is the egress proxy as every Warden project runs it: up's
// and the canary's. Its service key is "proxy" and it joins the networks
// keyed "sandbox" and "egress".
func ProxyService(p ProxyParams) (compose.Service, error) {
	if len(p.Allow) == 0 {
		return compose.Service{}, errors.New("controller: the allowlist is empty")
	}
	h, err := hardening.Settings(p.UID, p.GID, hardening.ProxyResources, p.Host)
	if err != nil {
		return compose.Service{}, err
	}
	cmd := []string{"proxy", "--listen", ":" + ProxyPort}
	for _, a := range p.Allow {
		cmd = append(cmd, "--allow", a)
	}
	cmd = append(cmd, "--ports", "443")
	if p.AllowAll {
		cmd = append(cmd, "--allow-all")
	}
	if len(p.Forwards) > 0 && p.ForwardTo == "" {
		return compose.Service{}, errors.New("controller: ports are declared but nothing to forward them to")
	}
	for _, f := range p.Forwards {
		cmd = append(cmd, "--forward", strconv.Itoa(f.Port)+"="+p.ForwardTo+":"+strconv.Itoa(f.Port))
	}
	s := compose.Service{
		Fields:        h,
		ContainerName: p.ContainerName,
		Image:         p.RuntimeImage,
		Entrypoint:    []string{BinaryTarget},
		Command:       cmd,
		Environment:   map[string]string{"WARDEN_ROLE": "proxy"},
		Networks:      []string{"sandbox", "egress"},
		Volumes:       []compose.Bind{compose.BindMount(p.Binary, BinaryTarget, true)},
	}
	if p.Publish {
		s.Ports = compose.Published(p.Forwards)
	}
	return s, nil
}

// Environment is the controller's environment: fixed, not configurable,
// with proxyName the container name of its project's proxy (Names.Proxy, or
// Names.LoginProxy for warden login). HTTPS_PROXY and https_proxy are both
// set because some tools read only one.
// NODE_USE_ENV_PROXY=1 makes Node.js (24 and later) use them for its
// built-in fetch and https, which otherwise ignore them and fail: the
// sandbox has no DNS of its own.
func Environment(proxyName string) map[string]string {
	proxy := "http://" + proxyName + ":" + ProxyPort
	return map[string]string{
		"HTTPS_PROXY":                 proxy,
		"https_proxy":                 proxy,
		"CLAUDE_CONFIG_DIR":           HomeTarget + "/.claude",
		"DISABLE_AUTOUPDATER":         "1",
		"ENABLE_CLAUDEAI_MCP_SERVERS": "false",
		"DISABLE_TELEMETRY":           "1",
		"DISABLE_ERROR_REPORTING":     "1",
		"NODE_USE_ENV_PROXY":          "1",
	}
}

// Params are up's inputs. Workspace must be the path mount validation
// resolved; AgentHome the directory up created or checked.
type Params struct {
	Names             Names // the instance's Docker names
	UID, GID          int
	RuntimeImage      string
	Binary            string
	Allow             []string
	Image             string // controller.image
	Workspace         string
	AgentHome         string
	RemoteControlName string
	MaxSessions       int // controller.max_sessions, the start session included
	Resources         hardening.Resources
	Host              hardening.Host
	Ports             []config.Port // controller.ports, published by the proxy
	AllowAll          bool          // egress.allow_all: the proxy allows any public host
}

// ServerCommand is the controller's command after its entrypoint, claude:
// a Remote Control server whose sessions are named "<name>-<two words>"
// until Claude Code titles them (no --name: that would fix the first
// session's name), each session after the first in its own git worktree,
// at most sessions at once. warden login runs the same, so Claude Code asks
// its questions about exactly this server.
func ServerCommand(name string, sessions int) ([]string, error) {
	if config.ValidateRemoteControlName(name) != nil {
		return nil, fmt.Errorf("controller: remote_control_name %q is not valid", name)
	}
	if sessions < config.MinSessions || sessions > config.MaxSessions {
		return nil, fmt.Errorf("controller: max_sessions %d is not between %d and %d", sessions, config.MinSessions, config.MaxSessions)
	}
	return []string{"remote-control", "--remote-control-session-name-prefix", name, "--spawn=worktree", "--capacity", strconv.Itoa(sessions)}, nil
}

// Project builds up's compose project.
func Project(p Params) (compose.File, error) {
	for name, path := range map[string]string{"workspace": p.Workspace, "agent home": p.AgentHome, "binary": p.Binary} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return compose.File{}, fmt.Errorf("controller: %s %q must be an absolute, clean path", name, path)
		}
	}
	command, err := ServerCommand(p.RemoteControlName, p.MaxSessions)
	if err != nil {
		return compose.File{}, err
	}
	proxy, err := ProxyService(ProxyParams{
		UID: p.UID, GID: p.GID, ContainerName: p.Names.Proxy,
		RuntimeImage: p.RuntimeImage, Binary: p.Binary, Allow: p.Allow, Host: p.Host,
		Forwards: p.Ports, ForwardTo: p.Names.Controller, Publish: true, AllowAll: p.AllowAll,
	})
	if err != nil {
		return compose.File{}, err
	}
	h, err := hardening.Settings(p.UID, p.GID, p.Resources, p.Host)
	if err != nil {
		return compose.File{}, err
	}
	return compose.File{
		Name: p.Names.Project,
		Services: map[string]compose.Service{
			"proxy": proxy,
			"controller": {
				Fields:        h,
				ContainerName: p.Names.Controller,
				Hostname:      p.RemoteControlName,
				Image:         p.Image,
				Entrypoint:    []string{"claude"},
				Command:       command,
				Environment:   Environment(p.Names.Proxy),
				Networks:      []string{"sandbox"},
				Volumes: []compose.Bind{
					compose.BindMount(p.Workspace, WorkspaceTarget, false),
					compose.BindMount(p.AgentHome, HomeTarget, false),
				},
				DependsOn: []string{"proxy"},
			},
		},
		Networks: map[string]compose.Network{
			"sandbox": {Name: p.Names.SandboxNet, Internal: true},
			"egress":  {Name: p.Names.EgressNet},
		},
	}, nil
}
