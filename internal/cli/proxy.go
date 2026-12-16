package cli

import (
	"context"
	"flag"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/rviscuso/warden/internal/proxy"
)

// allowFlag collects repeated --allow flags.
type allowFlag []string

func (a *allowFlag) String() string     { return strings.Join(*a, " ") }
func (a *allowFlag) Set(v string) error { *a = append(*a, v); return nil }

func defineProxy(fs *flag.FlagSet) func(*env, []string) int {
	listen := fs.String("listen", ":3128", "`address` to listen on")
	var allow allowFlag
	fs.Var(&allow, "allow", "allowed `host`name; repeat for each; a leading dot also allows subdomains")
	ports := fs.String("ports", "443", "comma-separated destination `ports`")
	allowAll := fs.Bool("allow-all", false, "open egress: also allow public hosts not on the allowlist (ports, IP literals and non-public addresses stay refused)")
	var forwardArgs allowFlag
	fs.Var(&forwardArgs, "forward", "declared `port` to forward: <listen port>=<container>:<port>; repeat for each")
	return func(e *env, pos []string) int {
		if e.getenv("WARDEN_ROLE") != "proxy" {
			fmt.Fprintln(e.stderr, "warden proxy: refusing to run: WARDEN_ROLE=proxy is not set (this command runs only inside Warden's proxy container)")
			return ExitFail
		}
		if len(pos) > 0 {
			return usageError(e, "proxy", "unexpected arguments: "+strings.Join(pos, " "))
		}
		ps, err := proxy.ParsePorts(*ports)
		if err != nil {
			return usageError(e, "proxy", err.Error())
		}
		var forwards []proxy.Forward
		for _, a := range forwardArgs {
			f, err := proxy.ParseForward(a)
			if err != nil {
				return usageError(e, "proxy", err.Error())
			}
			forwards = append(forwards, f)
		}
		_, lp, err := net.SplitHostPort(*listen)
		egressPort, perr := strconv.Atoi(lp)
		if err != nil || perr != nil {
			return usageError(e, "proxy", fmt.Sprintf("--listen %q: want [host]:port", *listen))
		}
		if err := proxy.CheckForwards(forwards, egressPort); err != nil {
			return usageError(e, "proxy", err.Error())
		}
		p, err := proxy.New(proxy.Config{
			Allow:    allow,
			Ports:    ps,
			Forwards: forwards,
			AllowAll: *allowAll,
			Resolver: e.resolver,
			Dialer:   e.dialer,
			Log:      e.stdout,
			ErrorLog: e.stderr,
			Now:      func() time.Time { return e.now() },
		})
		if err != nil {
			return usageError(e, "proxy", err.Error())
		}
		ln, err := e.listen(*listen)
		if err != nil {
			fmt.Fprintf(e.stderr, "warden proxy: %v\n", err)
			return ExitFail
		}
		// Every listener opens before anything is served: a declared port
		// that can't be opened stops the proxy (fail closed).
		var fls []net.Listener
		for _, f := range forwards {
			fl, err := e.listen(":" + strconv.Itoa(f.Listen))
			if err != nil {
				ln.Close()
				for _, l := range fls {
					l.Close()
				}
				fmt.Fprintf(e.stderr, "warden proxy: --forward %s: %v\n", f, err)
				return ExitFail
			}
			fls = append(fls, fl)
		}
		sig, stop := e.signals()
		defer stop()
		// One forward failing ends the whole proxy, and so does the egress
		// listener failing.
		ctx, cancel := context.WithCancel(sig)
		defer cancel()
		ferrs := make(chan error, len(forwards))
		for i, f := range forwards {
			go func() {
				err := p.ServeForward(ctx, fls[i], f)
				if err != nil {
					err = fmt.Errorf("--forward %s: %w", f, err)
				}
				cancel()
				ferrs <- err
			}()
		}
		err = p.Serve(ctx, ln)
		cancel()
		code := ExitOK
		if err != nil {
			fmt.Fprintf(e.stderr, "warden proxy: %v\n", err)
			code = ExitFail
		}
		for range forwards {
			if err := <-ferrs; err != nil {
				fmt.Fprintf(e.stderr, "warden proxy: %v\n", err)
				code = ExitFail
			}
		}
		return code
	}
}
