// Package compose is the typed compose file Warden hands to Docker.
// Render is the only producer of compose JSON: it marshals the typed file
// and runs Validate on the exact bytes, which checks them against an
// allowlist of keys and the hardened values from internal/hardening.
// See docs/phase-1.md, "Hardening".
package compose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/hardening"
	"github.com/rviscuso/warden/internal/mounts"
)

// File is one compose project.
type File struct {
	Name     string             `json:"name"`
	Services map[string]Service `json:"services"`
	Networks map[string]Network `json:"networks"`
}

// Service is one container. Its security settings come only from the
// embedded hardening.Fields.
type Service struct {
	hardening.Fields
	ContainerName string `json:"container_name"`
	// Hostname, if set, must be one RFC 1123 label (Validate). The
	// controller's is its Remote Control name: the Claude app shows it
	// beside the folder, and it starts the names of untitled sessions.
	Hostname    string            `json:"hostname,omitempty"`
	Image       string            `json:"image"`
	Entrypoint  []string          `json:"entrypoint"`
	Command     []string          `json:"command"`
	Environment map[string]string `json:"environment,omitempty"`
	Networks    []string          `json:"networks"`
	Volumes     []Bind            `json:"volumes,omitempty"`
	DependsOn   []string          `json:"depends_on,omitempty"`
	// An interactive terminal, for the sign-in service of warden login alone
	// (Policy.TerminalService).
	// Validate accepts only true.
	TTY       bool `json:"tty,omitempty"`
	StdinOpen bool `json:"stdin_open,omitempty"`
	// Published ports: only on Policy.PortService, only on 127.0.0.1, and
	// exactly Policy.Ports. Make them with Published.
	Ports []PortMapping `json:"ports,omitempty"`
}

// hostnameLabel is one RFC 1123 hostname label.
var hostnameLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// LoopbackIP is the only host address a port is ever published on.
const LoopbackIP = "127.0.0.1"

// PortMapping is one published port, in compose's long syntax.
type PortMapping struct {
	Target    int    `json:"target"`
	Published string `json:"published"`
	HostIP    string `json:"host_ip"`
	Protocol  string `json:"protocol"`
}

// Published returns the mappings for declared ports: each container port
// p.Port published on 127.0.0.1:p.HostPort, TCP.
func Published(ports []config.Port) []PortMapping {
	var out []PortMapping
	for _, p := range ports {
		out = append(out, PortMapping{Target: p.Port, Published: fmt.Sprint(p.HostPort), HostIP: LoopbackIP, Protocol: "tcp"})
	}
	return out
}

// Bind is a bind mount. Make one with BindMount.
type Bind struct {
	Type     string   `json:"type"`
	Source   string   `json:"source"`
	Target   string   `json:"target"`
	ReadOnly bool     `json:"read_only"`
	Bind     BindOpts `json:"bind"`
}

// BindOpts: Docker must never create a missing source (it would, as root).
type BindOpts struct {
	CreateHostPath bool `json:"create_host_path"`
}

// BindMount returns a bind mount of source at target.
func BindMount(source, target string, readOnly bool) Bind {
	return Bind{Type: "bind", Source: source, Target: target, ReadOnly: readOnly}
}

// Network is a project network. Internal networks have no route out.
type Network struct {
	Name     string `json:"name"`
	Internal bool   `json:"internal,omitempty"`
}

// Policy is what Validate checks the file against.
type Policy struct {
	UID, GID int
	Socket   string // the configured Docker socket
	// MPTCP is the host kernel's status (hardening.HostMPTCP). Present: every
	// service must turn it off with exactly hardening.SysctlValues. Absent: no
	// service may have a sysctls key at all. Unknown: Validate refuses.
	MPTCP hardening.MPTCP
	// Ports are the declared ports. PortService, and no other service, must
	// publish exactly these, on 127.0.0.1. No ports: no service publishes
	// any.
	Ports       []config.Port
	PortService string
	// TerminalService is the one service that may set tty and stdin_open,
	// and only to true: the sign-in container of warden login. "" (the warden
	// project, the canary): no service gets a terminal.
	TerminalService string
}

// DefaultSockets are refused as mount sources on every host, besides the
// configured one.
var DefaultSockets = []string{"/var/run/docker.sock", "/run/docker.sock"}

// Render marshals f and validates the result. It is the only way Warden
// produces compose JSON.
func Render(f File, p Policy) ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if err := Validate(b, p); err != nil {
		return nil, err
	}
	return b, nil
}

// Validate checks rendered compose JSON. It works on the bytes, not the
// types, so it holds whatever produced them.
func Validate(b []byte, p Policy) error {
	if p.UID <= 0 || p.GID <= 0 {
		return fmt.Errorf("compose: policy uid %d gid %d: never root", p.UID, p.GID)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return fmt.Errorf("compose: %w", err)
	}
	if dec.More() {
		return errors.New("compose: trailing data")
	}
	if err := noInterpolation(top, "file"); err != nil {
		return err
	}
	if err := onlyKeys("file", top, []string{"name", "services", "networks"}, []string{"name", "services", "networks"}); err != nil {
		return err
	}
	if s, ok := top["name"].(string); !ok || s == "" {
		return errors.New("compose: name must be a non-empty string")
	}
	nets, ok := top["networks"].(map[string]any)
	if !ok {
		return errors.New("compose: networks must be an object")
	}
	for k, v := range nets {
		if err := validateNetwork(k, v); err != nil {
			return err
		}
	}
	svcs, ok := top["services"].(map[string]any)
	if !ok || len(svcs) == 0 {
		return errors.New("compose: services must be a non-empty object")
	}
	for _, name := range sortedKeys(svcs) {
		m, ok := svcs[name].(map[string]any)
		if !ok {
			return fmt.Errorf("compose: service %s is not an object", name)
		}
		if err := validateService(m, nets, svcs, p); err != nil {
			return fmt.Errorf("compose: service %s: %w", name, err)
		}
		if err := validatePorts(name, m, p); err != nil {
			return fmt.Errorf("compose: service %s: %w", name, err)
		}
		if err := validateTerminal(name, m, p); err != nil {
			return fmt.Errorf("compose: service %s: %w", name, err)
		}
	}
	if len(p.Ports) > 0 {
		if _, ok := svcs[p.PortService]; !ok {
			return fmt.Errorf("compose: ports are declared but there is no service %q to publish them", p.PortService)
		}
	}
	return nil
}

// validatePorts allows a ports key only on p.PortService, and there it
// must publish exactly p.Ports, in order, each on 127.0.0.1 over TCP.
func validatePorts(name string, m map[string]any, p Policy) error {
	v, ok := m["ports"]
	switch {
	case !ok && (name != p.PortService || len(p.Ports) == 0):
		return nil
	case !ok:
		return fmt.Errorf("ports: must publish the %d declared ports", len(p.Ports))
	case name != p.PortService || len(p.Ports) == 0:
		return errors.New("ports: no port is declared for this service")
	}
	list, ok := v.([]any)
	if !ok || len(list) != len(p.Ports) {
		return fmt.Errorf("ports %v: must be exactly the %d declared ports", v, len(p.Ports))
	}
	keys := []string{"target", "published", "host_ip", "protocol"}
	for i, e := range list {
		pm, ok := e.(map[string]any)
		if !ok {
			return fmt.Errorf("ports[%d]: only the long syntax", i)
		}
		if err := onlyKeys(fmt.Sprintf("ports[%d]", i), pm, keys, keys); err != nil {
			return err
		}
		want := p.Ports[i]
		target, err := positiveInt(pm["target"])
		switch {
		case pm["host_ip"] != LoopbackIP:
			return fmt.Errorf("ports[%d]: host_ip %v: only %s", i, pm["host_ip"], LoopbackIP)
		case pm["protocol"] != "tcp":
			return fmt.Errorf("ports[%d]: protocol %v: only tcp", i, pm["protocol"])
		case err != nil || target != int64(want.Port):
			return fmt.Errorf("ports[%d]: target %v: the declared port is %d", i, pm["target"], want.Port)
		case pm["published"] != fmt.Sprint(want.HostPort):
			return fmt.Errorf("ports[%d]: published %v: the declared host port is \"%d\"", i, pm["published"], want.HostPort)
		}
	}
	return nil
}

func validateNetwork(key string, v any) error {
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("compose: network %s is not an object", key)
	}
	if err := onlyKeys("network "+key, m, []string{"name", "internal"}, []string{"name"}); err != nil {
		return err
	}
	if s, ok := m["name"].(string); !ok || s == "" {
		return fmt.Errorf("compose: network %s: name must be a non-empty string", key)
	}
	if v, ok := m["internal"]; ok {
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("compose: network %s: internal must be a boolean", key)
		}
	}
	return nil
}

var (
	requiredKeys = []string{
		"user", "cap_drop", "security_opt", "read_only", "tmpfs", "mem_limit", "memswap_limit", "cpus",
		"pids_limit", "init", "ipc", "cgroup", "restart", "pull_policy",
		"container_name", "image", "entrypoint", "command", "networks",
	}
	allowedKeys = append(append([]string(nil), requiredKeys...), "environment", "volumes", "depends_on", "sysctls", "tty", "stdin_open", "ports", "hostname")
)

func validateService(m map[string]any, nets, svcs map[string]any, p Policy) error {
	if err := onlyKeys("service", m, allowedKeys, requiredKeys); err != nil {
		return err
	}
	// The hardened values, exactly.
	if u := m["user"]; u != fmt.Sprintf("%d:%d", p.UID, p.GID) {
		return fmt.Errorf("user %v: must be %d:%d, never root or empty", u, p.UID, p.GID)
	}
	for key, want := range map[string][]string{
		"cap_drop":     {"ALL"},
		"security_opt": {"no-new-privileges:true"},
		"tmpfs":        {hardening.Tmpfs},
	} {
		got, err := stringList(m[key])
		if err != nil || len(got) != len(want) || got[0] != want[0] {
			return fmt.Errorf("%s %v: must be exactly %q", key, m[key], want)
		}
	}
	for key, want := range map[string]any{
		"read_only": true, "init": true, "ipc": "private", "cgroup": "private", "restart": "no", "pull_policy": "never",
	} {
		if m[key] != want {
			return fmt.Errorf("%s %v: must be %v", key, m[key], want)
		}
	}
	switch v, ok := m["sysctls"]; p.MPTCP {
	case hardening.MPTCPPresent:
		if err := exactSysctls(v); err != nil {
			return err
		}
	case hardening.MPTCPAbsent:
		if ok {
			return fmt.Errorf("sysctls %v: the host has no MPTCP, so no sysctls are allowed", v)
		}
	default:
		return errors.New("the host's MPTCP status is unknown: refusing to validate")
	}
	mem, err1 := positiveInt(m["mem_limit"])
	swap, err2 := positiveInt(m["memswap_limit"])
	_, err3 := positiveInt(m["pids_limit"])
	cpus, err4 := number(m["cpus"])
	switch {
	case err1 != nil, err2 != nil, err3 != nil:
		return errors.New("mem_limit, memswap_limit and pids_limit must be positive integers")
	case swap != mem:
		return errors.New("memswap_limit must equal mem_limit: no swap")
	case err4 != nil || !(cpus > 0):
		return errors.New("cpus must be positive")
	}

	if s, ok := m["container_name"].(string); !ok || s == "" {
		return errors.New("container_name must be a non-empty string")
	}
	if v, ok := m["hostname"]; ok {
		if s, _ := v.(string); !hostnameLabel.MatchString(s) {
			return fmt.Errorf("hostname %v: must be one label of lowercase letters, digits and '-', at most 63 characters", v)
		}
	}
	img, _ := m["image"].(string)
	if err := config.ValidateImage(img); err != nil {
		return fmt.Errorf("image: %w", err)
	}
	for _, key := range []string{"entrypoint", "command"} {
		if _, err := stringList(m[key]); err != nil {
			return fmt.Errorf("%s must be a list of strings (exec form)", key)
		}
	}
	if ep, _ := stringList(m["entrypoint"]); len(ep) == 0 {
		return errors.New("entrypoint must be set: an image's own entrypoint never wraps Warden's command")
	}
	sn, err := stringList(m["networks"])
	if err != nil || len(sn) == 0 {
		return errors.New("networks must be a non-empty list of strings")
	}
	for _, n := range sn {
		if _, ok := nets[n]; !ok {
			return fmt.Errorf("network %q is not defined", n)
		}
	}
	if v, ok := m["depends_on"]; ok {
		deps, err := stringList(v)
		if err != nil {
			return errors.New("depends_on must be a list of strings")
		}
		for _, d := range deps {
			if _, ok := svcs[d]; !ok {
				return fmt.Errorf("depends_on %q: no such service", d)
			}
		}
	}
	if v, ok := m["environment"]; ok {
		env, ok := v.(map[string]any)
		if !ok {
			return errors.New("environment must be an object")
		}
		for k, val := range env {
			if _, ok := val.(string); !ok || k == "" {
				return fmt.Errorf("environment %q must be a string", k)
			}
		}
	}
	if v, ok := m["volumes"]; ok {
		vols, ok := v.([]any)
		if !ok {
			return errors.New("volumes must be a list")
		}
		targets := map[string]bool{}
		for _, vv := range vols {
			if err := validateBind(vv, p, targets); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateBind(v any, p Policy, targets map[string]bool) error {
	m, ok := v.(map[string]any)
	if !ok {
		return errors.New("volumes: only long-syntax bind mounts")
	}
	keys := []string{"type", "source", "target", "read_only", "bind"}
	if err := onlyKeys("volume", m, keys, keys); err != nil {
		return err
	}
	if m["type"] != "bind" {
		return fmt.Errorf("volume type %v: only bind", m["type"])
	}
	src, _ := m["source"].(string)
	dst, _ := m["target"].(string)
	for _, path := range []string{src, dst} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("volume path %q must be absolute and clean", path)
		}
	}
	if dst == "/" || targets[dst] {
		return fmt.Errorf("volume target %q: not / and not twice", dst)
	}
	targets[dst] = true
	if _, ok := m["read_only"].(bool); !ok {
		return errors.New("volume read_only must be a boolean")
	}
	b, ok := m["bind"].(map[string]any)
	if !ok || len(b) != 1 || b["create_host_path"] != false {
		return errors.New(`volume bind must be exactly {"create_host_path": false}`)
	}
	sockets := append([]string{p.Socket}, DefaultSockets...)
	for _, s := range sockets {
		if s == "" {
			continue
		}
		rel, _, _, err := mounts.Overlap(src, s)
		if err != nil {
			return fmt.Errorf("volume source %s: %w", src, err)
		}
		if rel != "" {
			return fmt.Errorf("volume source %s %s the Docker socket %s: never mounted", src, rel, s)
		}
	}
	return nil
}

// noInterpolation refuses a "$" anywhere in the file, in a key or a value.
// Docker Compose substitutes $VAR and ${VAR} in the file after Validate has
// seen it, from Warden's environment, so a workspace path "/srv/a$b" would
// be validated, shown and approved as written and then mounted as "/srv/a".
// "$$" would escape it, but the approved file must mean what it says to a
// person reading it, so "$" is refused, not escaped. Nothing Warden
// generates needs one.
func noInterpolation(v any, where string) error {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "$") {
			return fmt.Errorf("compose: %s: %q contains \"$\", which Docker Compose would substitute; rename the path or value without it", where, x)
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			if strings.Contains(k, "$") {
				return fmt.Errorf("compose: %s: key %q contains \"$\", which Docker Compose would substitute", where, k)
			}
			if err := noInterpolation(x[k], where+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for i, e := range x {
			if err := noInterpolation(e, fmt.Sprintf("%s[%d]", where, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// onlyKeys refuses any key not in allowed and any required key missing.
func onlyKeys(what string, m map[string]any, allowed, required []string) error {
	ok := map[string]bool{}
	for _, k := range allowed {
		ok[k] = true
	}
	for _, k := range sortedKeys(m) {
		if !ok[k] {
			return fmt.Errorf("%s: key %q is not allowed", what, k)
		}
	}
	for _, k := range required {
		if _, has := m[k]; !has {
			return fmt.Errorf("%s: key %q is required", what, k)
		}
	}
	return nil
}

func stringList(v any) ([]string, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, errors.New("not a list")
	}
	out := make([]string, len(l))
	for i, e := range l {
		s, ok := e.(string)
		if !ok {
			return nil, errors.New("not a string")
		}
		out[i] = s
	}
	return out, nil
}

func positiveInt(v any) (int64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	i, err := n.Int64()
	if err != nil || i <= 0 {
		return 0, errors.New("not a positive integer")
	}
	return i, nil
}

func number(v any) (float64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	return n.Float64()
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// exactSysctls requires sysctls to be exactly hardening.SysctlValues(): the
// same keys, each value the same string.
func exactSysctls(v any) error {
	want := hardening.SysctlValues()
	got, ok := v.(map[string]any)
	if ok && len(got) == len(want) {
		for k, w := range want {
			if s, isStr := got[k].(string); !isStr || s != w {
				ok = false
			}
		}
	} else {
		ok = false
	}
	if !ok {
		return fmt.Errorf("sysctls %v: must be exactly %v", v, want)
	}
	return nil
}

// validateTerminal allows tty and stdin_open only on p.TerminalService, and
// only with the value true.
func validateTerminal(name string, m map[string]any, p Policy) error {
	for _, key := range []string{"tty", "stdin_open"} {
		v, ok := m[key]
		switch {
		case !ok:
		case p.TerminalService == "" || name != p.TerminalService:
			return fmt.Errorf("%s: only the sign-in service may have a terminal", key)
		case v != true:
			return fmt.Errorf("%s %v: may only be true", key, v)
		}
	}
	return nil
}
