// Package config loads and validates Warden's config.json.
//
// Decoding is strict: unknown fields, keys that differ from the schema only
// by case, duplicate keys and trailing data are all errors. This
// package validates format only; the workspace path is checked against the
// filesystem by internal/mounts, and the command layer runs both.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
)

// DefaultSocket is used when docker.socket is absent.
const DefaultSocket = "/var/run/docker.sock"

// Session bounds (docs/phase-1.md, controller.max_sessions).
const (
	MinSessions     = 1
	MaxSessions     = 8
	DefaultSessions = 2
)

// Sessions is controller.max_sessions, or DefaultSessions when it is unset.
func (c Controller) Sessions() int {
	if c.MaxSessions == nil {
		return DefaultSessions
	}
	return *c.MaxSessions
}

// Claude Code release channels (docs/phase-1.md, controller.claude_channel).
const (
	ChannelStable  = "stable"
	ChannelLatest  = "latest"
	DefaultChannel = ChannelStable
)

// Channel is controller.claude_channel, or DefaultChannel when it is unset.
func (c Controller) Channel() string {
	if c.ClaudeChannel == nil {
		return DefaultChannel
	}
	return *c.ClaudeChannel
}

// Resource bounds (docs/phase-1.md).
const (
	MinMemoryMB = 256
	MaxMemoryMB = 65536
	MinCPUs     = 0.25
	MaxCPUs     = 64
	MinPIDs     = 64
	MaxPIDs     = 32768
)

// Config is the whole of config.json. There is deliberately no field for a
// UID, privileged mode, capabilities, namespaces, devices, extra mounts,
// a port's host address or the Docker socket as a mount.
type Config struct {
	Version    int        `json:"version"`
	Docker     Docker     `json:"docker"`
	Egress     Egress     `json:"egress"`
	Controller Controller `json:"controller"`
}

// Docker locates the daemon.
type Docker struct {
	Socket string `json:"socket"`
}

// AnthropicHosts are always on the allowlist: Claude Code can't work
// without them. warden egress reset restores exactly these, and remove
// refuses them.
var AnthropicHosts = []string{"api.anthropic.com", "platform.claude.com"}

// Egress is the proxy's allowlist.
type Egress struct {
	Allow []string `json:"allow"`
	// AllowAll opens egress to any public HTTPS host (warden egress open,
	// until warden egress reset). The proxy still refuses IP literals,
	// non-public addresses and other ports.
	AllowAll bool `json:"allow_all,omitempty"`
}

// Controller describes the agent container.
type Controller struct {
	Image             string `json:"image"`
	Workspace         string `json:"workspace"`
	RemoteControlName string `json:"remote_control_name"`
	// MaxSessions is how many Claude Code sessions run at once, the start
	// session included. nil means DefaultSessions; an explicit value must be
	// in range (0 is refused, not taken as the default).
	MaxSessions *int `json:"max_sessions,omitempty"`
	// ClaudeChannel is which Claude Code release a reference build installs:
	// "stable" or "latest". nil means DefaultChannel; any other value, "" too, is refused.
	ClaudeChannel *string   `json:"claude_channel,omitempty"`
	Resources     Resources `json:"resources"`
	Ports         []Port    `json:"ports,omitempty"`
}

// Port is one declared controller port (docs/phase-1b.md, "Declared
// ports"): the agent's server listens on Port inside the controller, and
// the host reaches it on 127.0.0.1:HostPort, never another address.
type Port struct {
	Port     int `json:"port"`
	HostPort int `json:"host_port,omitempty"` // default: Port
}

// Port rules.
const (
	MaxPorts = 8
	// ProxyPort is the egress proxy's port: the proxy container listens on
	// each declared port to forward it, so a declared port can't be this.
	ProxyPort   = 3128
	MinHostPort = 1024 // Warden never asks for a privileged host port
)

// Resources are the container's limits.
type Resources struct {
	MemoryMB int     `json:"memory_mb"`
	CPUs     float64 `json:"cpus"`
	PIDs     int     `json:"pids"`
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(data)
}

// Parse decodes data strictly, applies defaults and validates the result.
func Parse(data []byte) (*Config, error) {
	if err := removedFields(data); err != nil {
		return nil, err
	}
	if err := checkKeys(data, reflect.TypeFor[Config]()); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("config: unexpected data after the JSON object")
	}
	if c.Docker.Socket == "" {
		c.Docker.Socket = DefaultSocket
	}
	for i := range c.Controller.Ports {
		if c.Controller.Ports[i].HostPort == 0 {
			c.Controller.Ports[i].HostPort = c.Controller.Ports[i].Port
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks every rule and reports all violations at once.
func (c *Config) Validate() error {
	var errs []error
	add := func(field string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("config: %s: %w", field, err))
		}
	}

	if c.Version != 1 {
		add("version", fmt.Errorf("must be 1, got %d", c.Version))
	}
	if !filepath.IsAbs(c.Docker.Socket) {
		add("docker.socket", fmt.Errorf("must be an absolute path, got %q", c.Docker.Socket))
	}
	add("controller.image", ValidateImage(c.Controller.Image))

	if len(c.Egress.Allow) == 0 {
		add("egress.allow", errors.New("must not be empty"))
	}
	seen := make(map[string]bool)
	for i, entry := range c.Egress.Allow {
		field := fmt.Sprintf("egress.allow[%d]", i)
		if err := ValidateAllowEntry(entry); err != nil {
			add(field, err)
			continue
		}
		if seen[entry] {
			add(field, fmt.Errorf("duplicate entry %q", entry))
		}
		seen[entry] = true
	}

	if c.Controller.Workspace == "" || !filepath.IsAbs(c.Controller.Workspace) {
		add("controller.workspace", fmt.Errorf("must be an absolute path, got %q", c.Controller.Workspace))
	}
	add("controller.remote_control_name", ValidateRemoteControlName(c.Controller.RemoteControlName))
	if n := c.Controller.MaxSessions; n != nil && (*n < MinSessions || *n > MaxSessions) {
		add("controller.max_sessions", fmt.Errorf("must be between %d and %d, got %d", MinSessions, MaxSessions, *n))
	}
	if ch := c.Controller.ClaudeChannel; ch != nil && *ch != ChannelStable && *ch != ChannelLatest {
		add("controller.claude_channel", fmt.Errorf("must be %q or %q, got %q", ChannelStable, ChannelLatest, *ch))
	}

	r := c.Controller.Resources
	if r.MemoryMB < MinMemoryMB || r.MemoryMB > MaxMemoryMB {
		add("controller.resources.memory_mb", fmt.Errorf("must be between %d and %d, got %d", MinMemoryMB, MaxMemoryMB, r.MemoryMB))
	}
	if !(r.CPUs >= MinCPUs && r.CPUs <= MaxCPUs) {
		add("controller.resources.cpus", fmt.Errorf("must be between %g and %g, got %g", MinCPUs, float64(MaxCPUs), r.CPUs))
	}
	if r.PIDs < MinPIDs || r.PIDs > MaxPIDs {
		add("controller.resources.pids", fmt.Errorf("must be between %d and %d, got %d", MinPIDs, MaxPIDs, r.PIDs))
	}

	if len(c.Controller.Ports) > MaxPorts {
		add("controller.ports", fmt.Errorf("at most %d ports, got %d", MaxPorts, len(c.Controller.Ports)))
	}
	ports, hostPorts := map[int]bool{}, map[int]bool{}
	for i, p := range c.Controller.Ports {
		field := fmt.Sprintf("controller.ports[%d]", i)
		switch {
		case p.Port < 1 || p.Port > 65535:
			add(field+".port", fmt.Errorf("must be between 1 and 65535, got %d", p.Port))
		case p.Port == ProxyPort:
			add(field+".port", fmt.Errorf("%d is the egress proxy's port", ProxyPort))
		case ports[p.Port]:
			add(field+".port", fmt.Errorf("%d is declared twice", p.Port))
		}
		ports[p.Port] = true
		switch {
		case p.HostPort < MinHostPort || p.HostPort > 65535:
			add(field+".host_port", fmt.Errorf("must be between %d and 65535 (it defaults to port), got %d", MinHostPort, p.HostPort))
		case hostPorts[p.HostPort]:
			add(field+".host_port", fmt.Errorf("%d is declared twice", p.HostPort))
		}
		hostPorts[p.HostPort] = true
	}
	return errors.Join(errs...)
}

// remoteControlName: it becomes the argument after "claude remote-control --name",
// so it must not start with "-", where it would be read as a flag
// ("--dangerously-skip-permissions" matched the old pattern), or with ".".
// remoteControlName is also the controller's hostname, so it follows the
// hostname label rules (RFC 1123): lowercase letters, digits and '-', at
// most 63 characters, starting and ending with a letter or digit.
var remoteControlName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Image references: a Docker repository name (optional registry host and
// port, lowercase path components) followed by @sha256:<64 hex>, or a bare
// local image ID sha256:<64 hex>. A tag is never accepted, even next to a
// digest, because it suggests a meaning the digest overrides.
var (
	imageID  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	imageRef = regexp.MustCompile(`^` +
		`(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]+)?/)?` + // registry
		`[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*` + // first path component
		`(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*` + // more path components
		`@sha256:[a-f0-9]{64}$`)
)

// ValidateImage accepts name@sha256:<64 hex> or sha256:<64 hex>.
func ValidateImage(ref string) error {
	if imageID.MatchString(ref) || imageRef.MatchString(ref) {
		return nil
	}
	if strings.HasPrefix(ref, "sha256:") && !strings.Contains(ref, "@") {
		return fmt.Errorf("%q is not a valid image ID; use sha256:<64 lowercase hex>", ref)
	}
	name, _, hasDigest := strings.Cut(ref, "@")
	last := name[strings.LastIndex(name, "/")+1:]
	if strings.Contains(last, ":") {
		return fmt.Errorf("%q has a tag; pin by digest only (name@sha256:<64 hex>) or use an image ID (sha256:<64 hex>)", ref)
	}
	if !hasDigest {
		return fmt.Errorf("%q is not pinned; use name@sha256:<64 hex> or sha256:<64 hex>", ref)
	}
	return fmt.Errorf("%q is not a valid image reference; use name@sha256:<64 hex> (lowercase hex) or sha256:<64 hex>", ref)
}

// ValidateAllowEntry checks one egress allowlist entry: a lowercase
// hostname of LDH labels, at least two labels, optionally with a leading dot
// meaning "this domain and its subdomains". No trailing dot, no IP address,
// at most 253 characters (excluding the leading dot) and 63 per label.
func ValidateAllowEntry(entry string) error {
	if entry == "" {
		return errors.New("empty entry")
	}
	name, subdomains := strings.CutPrefix(entry, ".")
	if len(name) > 253 {
		return fmt.Errorf("%q is longer than 253 characters", entry)
	}
	if strings.HasSuffix(name, ".") {
		return fmt.Errorf("%q: trailing dot not allowed", entry)
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return fmt.Errorf("%q: IP addresses are not allowed, only hostnames", entry)
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if err := validateLabel(l); err != nil {
			return fmt.Errorf("%q: %w", entry, err)
		}
	}
	if len(labels) < 2 {
		if subdomains {
			return fmt.Errorf("%q: a leading-dot entry needs at least two labels after the dot", entry)
		}
		return fmt.Errorf("%q: a hostname needs at least two labels", entry)
	}
	// An all-numeric last label is never a real TLD and makes the name
	// parse as an IPv4 address in some resolvers ("127.1", "10.0.0.1").
	if allDigits(labels[len(labels)-1]) {
		return fmt.Errorf("%q: the last label is numeric (looks like an IP address)", entry)
	}
	return nil
}

func validateLabel(l string) error {
	if l == "" {
		return errors.New("empty label")
	}
	if len(l) > 63 {
		return fmt.Errorf("label %q is longer than 63 characters", l)
	}
	for _, r := range l {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		case r >= 'A' && r <= 'Z':
			return errors.New("must be lowercase")
		default:
			return fmt.Errorf("invalid character %q (only a-z, 0-9 and -; no schemes, paths, ports or wildcards)", r)
		}
	}
	if l[0] == '-' || l[len(l)-1] == '-' {
		return fmt.Errorf("label %q starts or ends with a hyphen", l)
	}
	return nil
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// removedFields refuses, with the fix, a top-level field an earlier
// version of the schema had. Any other unknown field is refused by the
// strict decoder.
func removedFields(data []byte) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return nil // not an object: the decoder reports it
	}
	if _, ok := top["runtime_image"]; ok {
		return errors.New("config: runtime_image was removed: Warden pins it; delete the line")
	}
	return nil
}

// ValidateRemoteControlName checks controller.remote_control_name.
func ValidateRemoteControlName(name string) error {
	if !remoteControlName.MatchString(name) {
		return fmt.Errorf("must match %s, got %q", remoteControlName, name)
	}
	return nil
}
