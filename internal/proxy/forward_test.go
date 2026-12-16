package proxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var controllerAddr = netip.MustParseAddr("172.20.0.3")

// forwardHarness serves one forward of f on a local listener, next to the
// harness's egress listener, with warden-controller resolving to a private
// address the fake dialer maps to the echo upstream.
func forwardHarness(t *testing.T, f Forward) (*harness, string) {
	t.Helper()
	h := newHarness(t, nil)
	h.res.mu.Lock()
	h.res.answers["warden-controller"] = []netip.Addr{controllerAddr}
	h.res.mu.Unlock()
	ln := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.p.ServeForward(ctx, ln, f) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("ServeForward did not return after cancel")
		}
	})
	return h, ln.Addr().String()
}

// roundTrip sends msg through the forward and returns the reply.
func roundTrip(t *testing.T, addr, msg string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, msg)
	c.(*net.TCPConn).CloseWrite()
	got, _ := io.ReadAll(c)
	return string(got)
}

func TestForwardSplicesAndLogs(t *testing.T) {
	f := Forward{Listen: 3000, Host: "warden-controller", Port: 3000}
	h, addr := forwardHarness(t, f)
	if got := roundTrip(t, addr, "GET / HTTP/1.1\r\n\r\n"); got != "reply:GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("reply %q", got)
	}
	open := h.waitEvent("open", 0)
	cl := h.waitEvent("close", open.ID)
	if open.Host != "warden-controller" || open.Port != 3000 || open.Decision != "allow" || open.Reason != "forward from port 3000" || open.Client == "" {
		t.Fatalf("open line %+v", open)
	}
	if cl.BytesUp != 18 || cl.BytesDown != 24 || !strings.HasPrefix(cl.Reason, "forward from port 3000: ") {
		t.Fatalf("close line %+v", cl)
	}
	ms, _ := h.lines()
	for _, m := range ms[1:] {
		checkFields(t, m)
	}
	if d := h.dialer.calls(); len(d) != 1 || d[0] != "tcp 172.20.0.3:3000" {
		t.Fatalf("dialed %v", d)
	}
}

// The target is resolved for each connection and must be on the sandbox
// network: a forward never reaches a public, loopback or link-local
// address.
func TestForwardRefusesANonPrivateTarget(t *testing.T) {
	for _, a := range []string{"1.1.1.1", "127.0.0.1", "169.254.169.254", "::1", "2606:4700::1111", "0.0.0.0"} {
		t.Run(a, func(t *testing.T) {
			h, addr := forwardHarness(t, Forward{Listen: 3000, Host: "warden-controller", Port: 3000})
			h.res.mu.Lock()
			h.res.answers["warden-controller"] = []netip.Addr{controllerAddr, netip.MustParseAddr(a)}
			h.res.mu.Unlock()
			if got := roundTrip(t, addr, "x"); got != "" {
				t.Fatalf("reply %q", got)
			}
			ev := h.waitEvent("deny", 0)
			if !strings.Contains(ev.Reason, "is not a private address") || len(h.dialer.calls()) != 0 {
				t.Fatalf("deny %+v, dialed %v", ev, h.dialer.calls())
			}
		})
	}
}

func TestForwardResolveFails(t *testing.T) {
	h, addr := forwardHarness(t, Forward{Listen: 3000, Host: "warden-controller", Port: 3000})
	h.res.mu.Lock()
	delete(h.res.answers, "warden-controller")
	h.res.mu.Unlock()
	roundTrip(t, addr, "x")
	if ev := h.waitEvent("deny", 0); ev.Decision != "error" || !strings.Contains(ev.Reason, "resolve failed") {
		t.Fatalf("deny %+v", ev)
	}
}

func TestParseForward(t *testing.T) {
	f, err := ParseForward("3000=warden-controller:8080")
	if err != nil || f != (Forward{3000, "warden-controller", 8080}) || f.String() != "3000=warden-controller:8080" {
		t.Fatalf("%+v %v", f, err)
	}
	for _, s := range []string{
		"", "3000", "3000=warden-controller", "=warden-controller:1", "0=warden-controller:1", "65536=a:1",
		"3000=warden-controller:0", "3000=warden-controller:70000", "03000=a:1", "3000=a:+1",
		"3000=1.1.1.1:443", "3000=example.com:443", "3000=[::1]:443", "3000=Warden:1", "3000=-a:1",
		"3000=12345:1", "3000=0x1f:1", "3000=a:1:2",
	} {
		if _, err := ParseForward(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestCheckForwards(t *testing.T) {
	ok := []Forward{{3000, "c", 3000}, {8080, "c", 5173}}
	if err := CheckForwards(ok, 3128); err != nil {
		t.Fatal(err)
	}
	if CheckForwards([]Forward{{3128, "c", 3000}}, 3128) == nil {
		t.Error("a forward on the egress port")
	}
	if CheckForwards([]Forward{{3000, "c", 3000}, {3000, "c", 3001}}, 3128) == nil {
		t.Error("two forwards on one port")
	}
	var many []Forward
	for i := range 9 {
		many = append(many, Forward{3000 + i, "c", 3000 + i})
	}
	if CheckForwards(many[:8], 3128) != nil || CheckForwards(many, 3128) == nil {
		t.Error("the limit is 8 forwards")
	}
}

func TestStartLineListsForwards(t *testing.T) {
	h := &harness{t: t, log: &syncBuffer{}, res: &fakeResolver{answers: map[string][]netip.Addr{}}, dialer: &fakeDialer{}}
	p, err := New(Config{Allow: []string{"api.anthropic.com"}, Ports: []int{443}, Resolver: h.res, Dialer: h.dialer, Log: h.log, Now: time.Now,
		Forwards: []Forward{{3000, "warden-controller", 3000}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Serve(ctx, listen(t)) }()
	h.waitEvent("start", 0)
	cancel()
	<-done
	if !strings.Contains(h.log.String(), `"forwards":["3000=warden-controller:3000"]`) {
		t.Fatalf("start line %s", h.log.String())
	}
}

// Shutdown closes forwarded connections too, and waits for their close
// lines.
func TestForwardShutdown(t *testing.T) {
	h, addr := forwardHarness(t, Forward{Listen: 3000, Host: "warden-controller", Port: 3000})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open := h.waitEvent("open", 0)
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
	if cl := h.waitEvent("close", open.ID); !strings.HasSuffix(cl.Reason, "shutdown") {
		t.Fatalf("close %+v", cl)
	}
}
