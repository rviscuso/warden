package images

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	// A runtime download: a literal checksum, an https URL, into /tmp.
	runtimeAdd  = regexp.MustCompile(`^--checksum=sha256:([0-9a-f]{64})(?: --chmod=0755)? (https://\S+) (/tmp/\S+)$`)
	stageFromAS = regexp.MustCompile(`^(\S+) AS ([a-z0-9-]+)$`)
	versionLike = regexp.MustCompile(`\d+\.\d+\.\d+`)
	archAMD64   = regexp.MustCompile(`x86_64|x64|amd64`)
	archARM64   = regexp.MustCompile(`aarch64|arm64`)
)

// runtimeForbidden must not appear in any runtime instruction: download
// tools, installer scripts, extra package sources, Corepack, privilege tools.
var runtimeForbidden = []string{
	"curl", "wget", "install.sh", "rustup.sh", "| sh", "| bash", "apt-get", "apt-key", "sources.list",
	"gpg", "corepack", "sudo", "setcap", "chmod u+s", "chmod +s", "chmod 4", "--privileged", "iptables", "nft ",
}

// selections is every selection CheckSelection accepts: each subset of the
// catalog, in catalog order, with every requirement met.
func selections() [][]string {
	var out [][]string
	for mask := 0; mask < 1<<len(Catalog); mask++ {
		var names []string
		for i, r := range Catalog {
			if mask&(1<<i) != 0 {
				names = append(names, r.Name)
			}
		}
		if CheckSelection(names) == nil {
			out = append(out, names)
		}
	}
	return out
}

// fragmentContract returns every way one runtime's fragment, built on
// base, breaks the rules in docs/phase-1b.md ("Runtimes").
func fragmentContract(r Runtime, src, base string) (problems []string) {
	bad := func(format string, a ...any) { problems = append(problems, r.Name+": "+fmt.Sprintf(format, a...)) }
	ins, err := parse(src)
	if err != nil {
		return []string{r.Name + ": " + err.Error()}
	}
	var stages []string // names, in order
	var cur string      // current stage name
	first := false      // the next instruction is the stage's first
	adds := map[string][]string{}
	versions := versionLike.FindAllString(r.Versions, -1)
	if len(versions) == 0 {
		bad("Versions %q names no exact version", r.Versions)
	}
	for _, in := range ins {
		lower := strings.ToLower(in.cmd + " " + in.args)
		for _, w := range runtimeForbidden {
			if strings.Contains(lower, w) {
				bad("line %d: %q is not allowed: %s %s", in.line, strings.TrimSpace(w), in.cmd, in.args)
			}
		}
		if in.cmd != "FROM" && cur == "" {
			bad("line %d: %s before any FROM", in.line, in.cmd)
		}
		if first && !(in.cmd == "USER" && in.args == "0") {
			bad("line %d: stage %s must start with USER 0, got %s %s", in.line, cur, in.cmd, in.args)
		}
		wasFirst := first
		first = false
		switch in.cmd {
		case "FROM":
			m := stageFromAS.FindStringSubmatch(in.args)
			if m == nil {
				bad("line %d: FROM %s: every stage is named", in.line, in.args)
				continue
			}
			from, name := m[1], m[2]
			if name != r.Name && !strings.HasPrefix(name, r.Name+"-") {
				bad("line %d: stage %s: names start with %s", in.line, name, r.Name)
			}
			if slices.Contains(stages, name) {
				bad("line %d: stage %s twice", in.line, name)
			}
			switch {
			case from == base:
			case slices.Contains(stages, from):
			case strings.HasSuffix(from, "-${TARGETARCH}") && slices.Contains(stages, strings.TrimSuffix(from, "${TARGETARCH}")+"amd64"):
			default:
				bad("line %d: FROM %s: a runtime stage builds on %s or an earlier stage of its own (%v)", in.line, from, base, stages)
			}
			stages = append(stages, name)
			cur, first = name, true
		case "USER":
			if !wasFirst || in.args != "0" {
				bad("line %d: USER %s: only USER 0, as a stage's first instruction", in.line, in.args)
			}
		case "ADD":
			m := runtimeAdd.FindStringSubmatch(in.args)
			if m == nil {
				bad("line %d: ADD %s: only --checksum=sha256:<64 hex> of an https URL into /tmp", in.line, in.args)
				continue
			}
			url := m[2]
			if !slices.ContainsFunc(versions, func(v string) bool { return strings.Contains(url, v) }) {
				bad("line %d: %s: the URL must name an exact version from %q", in.line, url, r.Versions)
			}
			if m[1] == strings.Repeat("0", 64) {
				bad("line %d: the all-zero placeholder checksum", in.line)
			}
			adds[cur] = append(adds[cur], url)
		case "RUN":
			if strings.Contains(in.args, "/home") {
				bad("line %d: RUN writes under /home: install outside it", in.line)
			}
		case "ENV":
			for _, kv := range strings.Fields(in.args) {
				k, _, _ := strings.Cut(kv, "=")
				if k == "HOME" || k == "DISABLE_AUTOUPDATER" {
					bad("line %d: ENV %s: kept from the reference image", in.line, k)
				}
			}
		default:
			bad("line %d: %s: a runtime fragment uses only FROM, USER 0, ADD, RUN and ENV", in.line, in.cmd)
		}
	}
	if len(stages) == 0 || stages[len(stages)-1] != r.Name {
		bad("the last stage must be named %s, got %v", r.Name, stages)
	}
	// Downloads: an arch-specific one in a <name>-amd64 stage with a twin
	// <name>-arm64 stage; an arch-independent one anywhere else.
	for stage, urls := range adds {
		for _, url := range urls {
			amd, arm := archAMD64.MatchString(url), archARM64.MatchString(url)
			switch {
			case strings.HasSuffix(stage, "-amd64"):
				twin := strings.TrimSuffix(stage, "amd64") + "arm64"
				if !amd || arm || len(adds[twin]) != len(urls) {
					bad("%s: %s must be the amd64 download, with an arm64 twin in %s", stage, url, twin)
				}
			case strings.HasSuffix(stage, "-arm64"):
				twin := strings.TrimSuffix(stage, "arm64") + "amd64"
				if !arm || amd || len(adds[twin]) != len(urls) {
					bad("%s: %s must be the arm64 download, with an amd64 twin in %s", stage, url, twin)
				}
			default:
				if amd || arm {
					bad("%s: %s is for one architecture: put it in a -amd64/-arm64 stage pair", stage, url)
				}
			}
		}
	}
	return problems
}

func TestRuntimeFragments(t *testing.T) {
	if len(Catalog) == 0 {
		t.Fatal("empty catalog")
	}
	for _, r := range Catalog {
		if !bytes.Contains(r.fragment, []byte(basePlaceholder)) {
			t.Errorf("%s: the fragment never builds on %s", r.Name, basePlaceholder)
		}
		src := strings.ReplaceAll(string(r.fragment), basePlaceholder, ReferenceStage)
		for _, p := range fragmentContract(r, src, ReferenceStage) {
			t.Error(p)
		}
		if r.Registry == "" || len(r.Hosts) == 0 || slices.Contains(r.Hosts, "github.com") {
			t.Errorf("%s: registry %q hosts %v: name the registry and its hosts, never github.com", r.Name, r.Registry, r.Hosts)
		}
	}
}

// TestRuntimeSelections builds the Dockerfile for every valid selection and
// checks the whole of it.
func TestRuntimeSelections(t *testing.T) {
	sels := selections()
	if len(sels) < 1<<len(Catalog)/2 {
		t.Fatalf("only %d selections", len(sels))
	}
	for _, names := range sels {
		df, err := Dockerfile(names)
		if err != nil {
			t.Fatalf("%v: %v", names, err)
		}
		if !bytes.HasPrefix(df, ControllerDockerfile) {
			t.Fatalf("%v: the reference part isn't the reference Dockerfile, byte for byte", names)
		}
		if len(names) == 0 {
			if !bytes.Equal(df, ControllerDockerfile) {
				t.Fatal("no runtimes: want the reference Dockerfile alone")
			}
			continue
		}
		rest := string(df[len(ControllerDockerfile):])
		if strings.Contains(rest, basePlaceholder) {
			t.Fatalf("%v: %s left in the Dockerfile", names, basePlaceholder)
		}
		ins, err := parse(string(df))
		if err != nil {
			t.Fatalf("%v: %v", names, err)
		}
		// Each runtime in order, each built on the one before.
		base := ReferenceStage
		for _, n := range names {
			r, _ := Lookup(n)
			if !strings.Contains(rest, "FROM "+base+" AS ") {
				t.Errorf("%v: nothing builds on %s", names, base)
			}
			base = r.Name
		}
		// The final stage: FROM the last runtime, then USER 65534:65534, and
		// nothing else.
		last := ins[len(ins)-2:]
		if last[0].cmd != "FROM" || last[0].args != base || last[1].cmd != "USER" || last[1].args != "65534:65534" {
			t.Errorf("%v: final stage %+v, want FROM %s and USER 65534:65534", names, last, base)
		}
		// The reference part has the one COPY (the verified Claude Code);
		// the runtimes add none.
		copies := 0
		for _, in := range ins {
			if in.cmd == "COPY" {
				copies++
			}
			if in.cmd == "ENTRYPOINT" || in.cmd == "CMD" || in.cmd == "COPY" && copies > 1 {
				t.Errorf("%v: line %d: %s", names, in.line, in.cmd)
			}
		}
		sum, err := DockerfileSHA256For(names)
		if err != nil || len(sum) != 64 {
			t.Errorf("%v: sha256 %q %v", names, sum, err)
		}
	}
}

func TestCheckSelectionRefuses(t *testing.T) {
	for _, names := range [][]string{{"cobol"}, {"python", "python"}} {
		if CheckSelection(names) == nil {
			t.Errorf("%v accepted", names)
		}
		if _, err := Dockerfile(names); err == nil {
			t.Errorf("Dockerfile(%v) accepted", names)
		}
	}
	if sum, _ := DockerfileSHA256For(nil); sum != DockerfileSHA256() {
		t.Error("no runtimes: the checksum differs from the reference Dockerfile's")
	}
}

// TestFragmentContractRefuses: each fragment rule has a failing case.
func TestFragmentContractRefuses(t *testing.T) {
	r, _ := Lookup("python")
	good := strings.ReplaceAll(string(r.fragment), basePlaceholder, ReferenceStage)
	if p := fragmentContract(r, good, ReferenceStage); len(p) != 0 {
		t.Fatalf("the good fragment fails: %v", p)
	}
	cases := map[string][2]string{
		"no USER 0 first": {"AS python-amd64\nUSER 0\n", "AS python-amd64\n"},
		"root later":      {"UV_LINK_MODE=copy\n", "UV_LINK_MODE=copy\nUSER 0\n"},
		"other base":      {"FROM reference AS python-amd64", "FROM debian:trixie AS python-amd64"},
		"no checksum":     {"--checksum=sha256:0bfe1e1319fcf977189b2cae1e39de6525f9412714a580b5c6d209d03e7dceab ", ""},
		"zero checksum":   {"0bfe1e1319fcf977189b2cae1e39de6525f9412714a580b5c6d209d03e7dceab", strings.Repeat("0", 64)},
		"http":            {"https://github.com/astral-sh/uv/releases/download/0.13.15/uv-x86", "http://github.com/astral-sh/uv/releases/download/0.13.15/uv-x86"},
		"unversioned":     {"download/0.13.15/uv-x86_64", "latest/download/uv-x86_64"},
		"not into /tmp":   {"uv-aarch64-unknown-linux-gnu.tar.gz /tmp/uv.tar.gz", "uv-aarch64-unknown-linux-gnu.tar.gz /opt/uv.tar.gz"},
		"arch swapped":    {"uv-aarch64-unknown-linux-gnu", "uv-x86_64-unknown-linux-gnu"},
		"curl":            {"&& rm /tmp/uv.tar.gz", "&& curl -o /tmp/x https://example.com && rm /tmp/uv.tar.gz"},
		"installer":       {"&& rm /tmp/uv.tar.gz", "&& sh /tmp/install.sh && rm /tmp/uv.tar.gz"},
		"apt":             {"&& rm /tmp/uv.tar.gz", "&& apt-get install -y python3 && rm /tmp/uv.tar.gz"},
		"into home":       {"mkdir -p /opt/uv/bin", "mkdir -p /home/agent/uv/bin"},
		"home env":        {"UV_LINK_MODE=copy", "UV_LINK_MODE=copy HOME=/root"},
		"entrypoint":      {"UV_LINK_MODE=copy\n", "UV_LINK_MODE=copy\nENTRYPOINT [\"uv\"]\n"},
		"copy":            {"UV_LINK_MODE=copy\n", "UV_LINK_MODE=copy\nCOPY . /opt\n"},
		"last stage name": {"AS python\n", "AS python-final\n"},
		"stage name":      {"AS python-amd64", "AS uv-amd64"},
	}
	for name, c := range cases {
		if !strings.Contains(good, c[0]) {
			t.Fatalf("%s: %q is not in the fragment", name, c[0])
		}
		bad := strings.Replace(good, c[0], c[1], 1)
		if len(fragmentContract(r, bad, ReferenceStage)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	r.Versions = "uv 9.9.9"
	if len(fragmentContract(r, good, ReferenceStage)) == 0 {
		t.Error("a URL version not in Versions: accepted")
	}
}
