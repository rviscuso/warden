package proxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/rviscuso/warden/internal/config"
)

// Forward is one declared port (docs/phase-1b.md, "How a port reaches the
// controller"): the proxy listens on Listen and splices each connection to
// Host:Port, a container on the sandbox network. The target is fixed: a
// client never chooses it.
type Forward struct {
	Listen int
	Host   string
	Port   int
}

func (f Forward) String() string { return fmt.Sprintf("%d=%s:%d", f.Listen, f.Host, f.Port) }

// containerName is a target host: one DNS label, the way Docker names a
// container on a network. Never an IP literal or a dotted name.
var containerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseForward reads "<listen port>=<container>:<port>".
func ParseForward(s string) (Forward, error) {
	bad := func(why string) (Forward, error) {
		return Forward{}, fmt.Errorf("--forward %q: %s; want <listen port>=<container>:<port>", s, why)
	}
	l, target, ok := strings.Cut(s, "=")
	if !ok {
		return bad("no =")
	}
	host, p, ok := strings.Cut(target, ":")
	if !ok {
		return bad("no :<port>")
	}
	listen, err1 := strconv.Atoi(l)
	port, err2 := strconv.Atoi(p)
	switch {
	case err1 != nil || listen < 1 || listen > 65535 || strconv.Itoa(listen) != l:
		return bad("bad listen port")
	case err2 != nil || port < 1 || port > 65535 || strconv.Itoa(port) != p:
		return bad("bad target port")
	case !containerName.MatchString(host) || allDigitsOrHex(host):
		return bad("the target must be a container name")
	}
	return Forward{Listen: listen, Host: host, Port: port}, nil
}

// allDigitsOrHex refuses names that some resolvers read as an address.
func allDigitsOrHex(s string) bool {
	_, err := strconv.ParseUint(s, 0, 64)
	return err == nil
}

// CheckForwardAddr accepts only what a container on a Docker network has:
// a private unicast address (RFC 1918 or IPv6 ULA). A forward never
// reaches the internet, the host's loopback or a link-local service.
func CheckForwardAddr(a netip.Addr) error {
	a = a.Unmap()
	if !a.IsPrivate() {
		return fmt.Errorf("%s is not a private address on the sandbox network", a)
	}
	return nil
}

// ServeForward accepts connections on ln for f until ctx is canceled or ln
// fails, splicing each to f's target. Each is logged like a tunnel: one
// JSON line when it opens and one when it closes.
func (p *Proxy) ServeForward(ctx context.Context, ln net.Listener, f Forward) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		p.mu.Lock()
		if p.closing {
			p.mu.Unlock()
			c.Close()
			continue
		}
		p.handlers.Add(1)
		p.mu.Unlock()
		go func() {
			defer p.handlers.Done()
			p.forward(ctx, c, f)
		}()
	}
}

func (p *Proxy) forward(ctx context.Context, client net.Conn, f Forward) {
	start := p.now()
	ev := &event{ID: p.nextID.Add(1), Client: client.RemoteAddr().String(), Host: f.Host, Port: f.Port}
	why := fmt.Sprintf("forward from port %d", f.Listen)
	fail := func(decision, reason string) {
		client.Close()
		ev.Event, ev.Decision, ev.Reason = "deny", decision, why+": "+reason
		p.emit(ev, start)
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		fail("deny", "too many tunnels")
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(p.stop, cancel)()

	addrs, err := p.resolve(ctx, f.Host)
	if err != nil {
		fail("error", "resolve failed: "+err.Error())
		return
	}
	for _, a := range addrs {
		if err := CheckForwardAddr(a); err != nil {
			fail("deny", err.Error())
			return
		}
	}
	upstream, err := p.dial(ctx, addrs, f.Port)
	if err != nil {
		fail("error", err.Error())
		return
	}
	ev.Event, ev.Decision, ev.Reason = "open", "allow", why
	if err := p.emit(ev, start); err != nil {
		client.Close() // not logged, not opened
		upstream.Close()
		return
	}
	t := &tunnel{client: client, upstream: upstream}
	if !p.register(t) {
		t.closeBoth()
		ev.Event, ev.Reason = "close", "shutdown"
		p.emit(ev, start)
		return
	}
	defer p.unregister(t)
	up, down, reason := t.splice(nil)
	ev.Event, ev.Reason, ev.BytesUp, ev.BytesDown = "close", why+": "+reason, up, down
	p.emit(ev, start)
}

// CheckForwards refuses more forwards than config.MaxPorts, two on one
// listen port, or one on the egress listener's port.
func CheckForwards(fs []Forward, egressPort int) error {
	if len(fs) > config.MaxPorts {
		return fmt.Errorf("--forward: %d given, at most %d", len(fs), config.MaxPorts)
	}
	seen := map[int]bool{egressPort: true}
	for _, f := range fs {
		if seen[f.Listen] {
			return fmt.Errorf("--forward %s: port %d is already in use by the proxy", f, f.Listen)
		}
		seen[f.Listen] = true
	}
	return nil
}
