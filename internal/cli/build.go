package cli

import (
	"bufio"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/rviscuso/warden/internal/config"
	"github.com/rviscuso/warden/internal/controller"
	"github.com/rviscuso/warden/internal/docker"
)

// defineBuild is warden build: guided init's image step against the
// current config and the pinned daemon, then the config change with a
// diff, written on y (docs/phase-1.md, "warden build").
func defineBuild(*flag.FlagSet) func(*env, []string) int {
	return func(e *env, pos []string) int {
		if len(pos) > 0 {
			return usageError(e, "build", "unexpected arguments: "+strings.Join(pos, " "))
		}
		if !e.terminal() {
			fmt.Fprintln(e.stderr, "warden build: needs a terminal to answer its questions; nothing built")
			return ExitFail
		}
		// One buffered reader for every answer: the guide's and Write it?.
		in, ok := e.stdin.(*bufio.Reader)
		if !ok {
			in = bufio.NewReader(e.stdin)
			e.stdin = in
		}
		return runController(e, "build", func(ce controller.Env) error {
			return controller.Build(ce, func(r docker.Runner, cfg config.Config) (string, []string, error) {
				g := &guide{e: e, in: in, dirs: ce.Dirs, home: ce.Home, ctx: ce.Ctx, r: r,
					channel: cfg.Controller.Channel(), rebuild: true}
				return g.controllerImage(slices.Clone(cfg.Egress.Allow))
			})
		})
	}
}
