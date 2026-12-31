// Contract test for the Dockerfiles under images/.
package images

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

var (
	digestFrom     = regexp.MustCompile(`^debian:trixie-slim@sha256:[0-9a-f]{64} AS base$`)
	stageFrom      = regexp.MustCompile(`^(base|claude-download-\$\{TARGETARCH\}) AS ([a-z0-9-]+)$`)
	numericNonRoot = regexp.MustCompile(`^([1-9][0-9]*):([1-9][0-9]*)$`)
	pipeToShell    = regexp.MustCompile(`\|\s*(sh|bash|dash)\b`)
)

// The release signing key, pinned twice: by the checksum of the published
// file, and by the fingerprint Claude Code's documentation gives, which the
// build requires of the signature (gpgv's VALIDSIG line). Changing either
// means changing the Dockerfile and this test together.
const (
	signingKeyChecksum    = "bd70a5e4a268002704024ceba7f8446024114e94f3f0bdd11c23a9e592be81c6"
	signingKeyFingerprint = "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE"
	releases              = "https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/"
)

// adds is every ADD the reference Dockerfile may have, each in the one
// stage it belongs to. Only the key has a checksum: the other three are
// checked by the claude-verify stage against it.
var adds = map[string]string{
	releases + "linux-x64/claude /verify/claude":   "claude-download-amd64",
	releases + "linux-arm64/claude /verify/claude": "claude-download-arm64",
	"--checksum=sha256:" + signingKeyChecksum + " https://downloads.claude.ai/keys/claude-code.asc /verify/claude-code.asc": "claude-verify",
	releases + "manifest.json /verify/manifest.json":                                                                        "claude-verify",
	releases + "manifest.json.sig /verify/manifest.json.sig":                                                                "claude-verify",
}

// verifySteps must all be in the claude-verify stage's RUN: the signature
// against the pinned key's fingerprint, the manifest's version, the binary's
// checksum.
var verifySteps = []string{
	"gpgv --status-fd 1 --keyring ./claude-code.gpg manifest.json.sig manifest.json > gpgv.status",
	"grep -Eq '^\\[GNUPG:\\] VALIDSIG " + signingKeyFingerprint + " ' gpgv.status",
	`test "$(jq -er .version manifest.json)" = "$CLAUDE_VERSION"`,
	`sha256sum -c -`,
}

// copyClaude is the one COPY: the verified binary, outside /home, root's.
const copyClaude = "--from=claude-verify --chmod=0755 /verify/claude /usr/local/bin/claude"

// forbidden are words that must not appear in any instruction: firewall
// tools (egress control lives in the network), privilege tools, and
// installers that fetch unpinned code. Piping into a shell is checked
// separately (pipeToShell).
var forbidden = []string{
	"iptables", "nft ", "nftables", "ufw", "sudo", "setcap", "chmod u+s", "chmod +s", "chmod 4", "curl", "wget",
	"install.sh", "npm ", "--privileged",
}

func TestControllerDockerfile(t *testing.T) {
	src, err := os.ReadFile("controller/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parse(string(src)); err != nil {
		t.Fatal(err)
	}
	for _, p := range contract(string(src)) {
		t.Error(p)
	}
}

// contract returns every way src breaks the controller image contract.
func contract(src string) (problems []string) {
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	ins, err := parse(src)
	if err != nil {
		return []string{err.Error()}
	}
	if len(ins) == 0 {
		return []string{"empty Dockerfile"}
	}
	if ins[0].cmd != "FROM" || !digestFrom.MatchString(ins[0].args) {
		bad("line %d: the first instruction must be FROM debian:trixie-slim@sha256:<64 hex> AS base, got %s %s",
			ins[0].line, ins[0].cmd, ins[0].args)
	}
	if strings.Contains(ins[0].args, "sha256:"+strings.Repeat("0", 64)) {
		bad("line %d: the base digest is the all-zero placeholder: fill in the real digest", ins[0].line)
	}
	var lastUser, home, workdir string
	autoupdaterOff := false
	finalStage := 0
	stage := "base"
	seenAdd := map[string]bool{}
	copies, verifyRun := 0, ""
	for i, in := range ins {
		lower := strings.ToLower(in.cmd + " " + in.args)
		for _, w := range forbidden {
			if strings.Contains(lower, w) {
				bad("line %d: %q is not allowed: %s %s", in.line, strings.TrimSpace(w), in.cmd, in.args)
			}
		}
		if pipeToShell.MatchString(in.args) {
			bad("line %d: piping into a shell is not allowed: %s %s", in.line, in.cmd, in.args)
		}
		switch in.cmd {
		case "FROM":
			finalStage = i
			if i == 0 {
				continue
			}
			m := stageFrom.FindStringSubmatch(in.args)
			if m == nil {
				bad("line %d: FROM %s: later stages build on the pinned base (or a download stage, for claude-verify)", in.line, in.args)
				stage = ""
				continue
			}
			stage = m[2]
			if (m[1] == "base") == (stage == "claude-verify") {
				bad("line %d: FROM %s: only claude-verify builds on a download stage, and it builds on nothing else", in.line, in.args)
			}
		case "USER":
			lastUser = in.args
			if !numericNonRoot.MatchString(in.args) {
				bad("line %d: USER %s: must be a numeric non-root uid:gid", in.line, in.args)
			}
		case "ADD":
			want, ok := adds[in.args]
			switch {
			case !ok:
				bad("line %d: ADD %s: only the pinned key and the release files the claude-verify stage checks", in.line, in.args)
			case want != stage:
				bad("line %d: ADD %s: belongs in stage %s, not %s", in.line, in.args, want, stage)
			case seenAdd[in.args]:
				bad("line %d: ADD %s: twice", in.line, in.args)
			}
			seenAdd[in.args] = true
		case "COPY":
			copies++
			if in.args != copyClaude || stage != "reference" {
				bad("line %d: COPY %s: only the verified Claude Code, in the reference stage", in.line, in.args)
			}
		case "ENTRYPOINT", "CMD":
			bad("line %d: %s: Warden sets every service's entrypoint", in.line, in.cmd)
		case "ENV":
			for _, kv := range strings.Fields(in.args) {
				k, v, _ := strings.Cut(kv, "=")
				switch k {
				case "HOME":
					home = v
				case "DISABLE_AUTOUPDATER":
					autoupdaterOff = v == "1"
				}
			}
		case "WORKDIR":
			workdir = in.args
		case "RUN":
			if stage == "claude-verify" {
				verifyRun += in.args + "\n"
			}
		case "ARG":
		default:
			bad("line %d: %s: not an instruction the contract knows", in.line, in.cmd)
		}
	}
	if lastUser == "" {
		bad("no USER: the image would default to root")
	}
	for i := finalStage; i < len(ins); i++ {
		if ins[i].cmd == "USER" {
			break
		}
		if i == len(ins)-1 {
			bad("the final stage has no USER")
		}
	}
	if home != "/home/agent" {
		bad("HOME = %q, want /home/agent", home)
	}
	if workdir != "/workspace" {
		bad("WORKDIR = %q, want /workspace", workdir)
	}
	if !autoupdaterOff {
		bad("DISABLE_AUTOUPDATER=1 is not set")
	}
	for a := range adds {
		if !seenAdd[a] {
			bad("missing ADD %s", a)
		}
	}
	for _, s := range verifySteps {
		if !strings.Contains(verifyRun, s) {
			bad("the claude-verify stage doesn't run %q", s)
		}
	}
	if copies != 1 {
		bad("%d COPY instructions: want exactly the verified Claude Code", copies)
	}
	if !strings.Contains(src, "ca-certificates git ripgrep less procps libatomic1") {
		bad("the packages must be ca-certificates git ripgrep less procps libatomic1")
	}
	return problems
}

// TestContractRefuses: each rule above has a failing case.
func TestContractRefuses(t *testing.T) {
	good, err := os.ReadFile("controller/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("0", 64)
	cases := map[string][2]string{
		"base by tag":      {"@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4 AS base", " AS base"},
		"zero digest":      {"sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4", digest},
		"older base":       {"debian:trixie-slim@", "debian:bookworm-slim@"},
		"other base":       {"FROM base AS claude-download-amd64", "FROM ubuntu:24.04 AS claude-download-amd64"},
		"user root":        {"USER 65534:65534", "USER root"},
		"user 0":           {"USER 65534:65534", "USER 0:0"},
		"no user":          {"USER 65534:65534", ""},
		"user by name":     {"USER 65534:65534", "USER nobody"},
		"iptables":         {"procps libatomic1", "procps libatomic1 iptables"},
		"sudo":             {"procps libatomic1", "procps libatomic1 sudo"},
		"curl":             {"procps libatomic1", "procps libatomic1 curl"},
		"installer":        {"RUN mkdir -m 0755 /home/agent", "RUN mkdir -m 0755 /home/agent && bash install.sh"},
		"setuid":           {"RUN mkdir -m 0755 /home/agent", "RUN mkdir -m 0755 /home/agent && chmod u+s /usr/bin/git"},
		"fixed version":    {"releases/${CLAUDE_VERSION}/linux-x64", "releases/2.1.309/linux-x64"},
		"latest claude":    {"releases/${CLAUDE_VERSION}/linux-arm64", "releases/latest/linux-arm64"},
		"key unpinned":     {"--checksum=sha256:" + signingKeyChecksum + " ", ""},
		"other key":        {signingKeyChecksum, strings.Repeat("a", 64)},
		"other signer":     {"VALIDSIG " + signingKeyFingerprint, "VALIDSIG " + strings.Repeat("A", 40)},
		"any signer":       {"VALIDSIG " + signingKeyFingerprint + " ", "VALIDSIG "},
		"no gpgv":          {"gpgv --status-fd 1", "true --status-fd 1"},
		"no sha256sum":     {"sha256sum -c -", "cat"},
		"no version check": {`test "$(jq -er .version manifest.json)" = "$CLAUDE_VERSION"`, "true"},
		"from verify":      {"FROM base AS reference", "FROM claude-verify AS reference"},
		"verify on base":   {"FROM claude-download-${TARGETARCH} AS claude-verify", "FROM base AS claude-verify"},
		"skip verify":      {"COPY --from=claude-verify", "COPY --from=claude-download-amd64"},
		"claude in home":   {"/verify/claude /usr/local/bin/claude", "/verify/claude /home/agent/.local/bin/claude"},
		"writable claude":  {"--chmod=0755", "--chmod=0777"},
		"extra add":        {"WORKDIR /workspace", "WORKDIR /workspace\nADD https://example.com/x /x"},
		"add twice":        {"FROM base AS reference", "ADD " + releases + "manifest.json /verify/manifest.json\nFROM base AS reference"},
		"add elsewhere":    {"ADD " + releases + "manifest.json /verify", "RUN true\nFROM base AS other\nADD " + releases + "manifest.json /verify"},
		"home":             {"HOME=/home/agent", "HOME=/root"},
		"workdir":          {"WORKDIR /workspace", "WORKDIR /"},
		"autoupdater":      {"DISABLE_AUTOUPDATER=1", "DISABLE_AUTOUPDATER=0"},
		"entrypoint":       {"WORKDIR /workspace", "WORKDIR /workspace\nENTRYPOINT [\"claude\"]"},
		"copy":             {"WORKDIR /workspace", "WORKDIR /workspace\nCOPY . /opt"},
		"unknown":          {"WORKDIR /workspace", "WORKDIR /workspace\nVOLUME /data"},
		"packages":         {"ca-certificates git ripgrep less procps libatomic1", "ca-certificates git ripgrep less procps"},
	}
	for name, c := range cases {
		if !strings.Contains(string(good), c[0]) {
			t.Fatalf("%s: %q is not in the Dockerfile", name, c[0])
		}
		bad := strings.Replace(string(good), c[0], c[1], 1)
		if len(contract(bad)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}
