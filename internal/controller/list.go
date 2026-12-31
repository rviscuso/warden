package controller

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/rviscuso/warden/internal/instance"
	"github.com/rviscuso/warden/internal/state"
)

// List is warden list (docs/phase-1c.md): every instance, its workspace,
// and whether its controller runs, judged as status judges it: by the
// container ID up recorded, through the pinned daemon. env.Dirs needs no
// instance.
func List(env Env, list []instance.Instance) error {
	if len(list) == 0 {
		fmt.Fprintln(env.Stdout, "No instances. Run warden init in a workspace to set one up.")
		return nil
	}
	if err := checkDirs(env); err != nil {
		return err
	}
	s, err := openPinned(env, nil)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INSTANCE\tWORKSPACE\tCONTROLLER")
	for _, in := range list {
		ws := in.Workspace
		if in.Err != nil {
			ws = "(" + in.File + " doesn't load: " + firstLine(in.Err) + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", in.Name, ws, s.controllerState(in.Name))
	}
	return tw.Flush()
}

// controllerState says whether the named instance's controller runs: its
// record, then docker inspect of the recorded ID. Anything that can't be
// read says so; it is never "running".
func (s *session) controllerState(inst string) string {
	names, err := NamesFor(inst)
	if err != nil {
		return "unknown: " + err.Error()
	}
	c, err := state.LoadController(s.env.Dirs.WithInstance(inst).ControllerFile())
	switch {
	case err != nil:
		return "unknown: " + firstLine(err)
	case c != nil && c.Incident != "":
		return "stopped after a failed verification (see warden status -i " + inst + ")"
	case !c.Running():
		return "not running"
	}
	cs, err := s.inspect(c.ControllerID)
	switch {
	case err != nil:
		return "unknown: " + firstLine(err)
	case cs.State == "not found":
		return "not running (its recorded container is gone)"
	case cs.State == "running":
		return "running (" + names.Controller + ")"
	}
	return strings.TrimSpace(cs.State)
}
