package images

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// Runtime is one language runtime the guided init can add to the
// controller image (docs/phase-1b.md, "Runtimes"). Its Dockerfile fragment
// is compiled into the binary; Warden never builds from a file on disk.
type Runtime struct {
	Name     string   // stage name and record entry: python, node, ...
	Title    string   // Python, Node.js, ...
	Versions string   // what gets installed, for the question: "uv 0.13.15, Python 3.15.3"
	Requires string   // another runtime this one needs (pnpm needs node), or ""
	Registry string   // the package registry's name, for the question
	Hosts    []string // the registry's hosts, offered for egress.allow
	fragment []byte
}

var (
	//go:embed runtimes/python.Dockerfile
	pythonFragment []byte
	//go:embed runtimes/node.Dockerfile
	nodeFragment []byte
	//go:embed runtimes/go.Dockerfile
	goFragment []byte
	//go:embed runtimes/rust.Dockerfile
	rustFragment []byte
)

// Catalog is every runtime, in the fixed order they are asked about and
// appended in.
var Catalog = []Runtime{
	{
		Name: "python", Title: "Python", Versions: "uv 0.13.15, Python 3.15.3",
		Registry: "the Python package index", Hosts: []string{"pypi.org", "files.pythonhosted.org"},
		fragment: pythonFragment,
	},
	{
		Name: "node", Title: "Node.js", Versions: "26.15.0",
		Registry: "the npm registry", Hosts: []string{"registry.npmjs.org"},
		fragment: nodeFragment,
	},
	{
		Name: "go", Title: "Go", Versions: "1.27.5",
		Registry: "the Go module proxy and checksum database", Hosts: []string{"proxy.golang.org", "sum.golang.org"},
		fragment: goFragment,
	},
	{
		Name: "rust", Title: "Rust", Versions: "rustup 1.29.3, Rust 1.100.1",
		Registry: "the crates.io registry", Hosts: []string{"index.crates.io", "static.crates.io"},
		fragment: rustFragment,
	},
}

// ReferenceStage is the name of the reference Dockerfile's final stage.
const ReferenceStage = "reference"

// basePlaceholder is replaced in each fragment by the stage it builds on.
const basePlaceholder = "@BASE@"

// Lookup returns the catalog entry for name.
func Lookup(name string) (Runtime, bool) {
	i := slices.IndexFunc(Catalog, func(r Runtime) bool { return r.Name == name })
	if i < 0 {
		return Runtime{}, false
	}
	return Catalog[i], true
}

// CheckSelection accepts a list of runtime names only if each is in the
// catalog once, they are in catalog order, and each one's requirement is
// also chosen.
func CheckSelection(names []string) error {
	last := -1
	for _, n := range names {
		i := slices.IndexFunc(Catalog, func(r Runtime) bool { return r.Name == n })
		switch {
		case i < 0:
			return fmt.Errorf("unknown runtime %q", n)
		case i <= last:
			return fmt.Errorf("runtimes %v: not in catalog order, or repeated", names)
		}
		last = i
		if req := Catalog[i].Requires; req != "" && !slices.Contains(names, req) {
			return fmt.Errorf("runtime %s needs %s", n, req)
		}
	}
	return nil
}

// Dockerfile returns the Dockerfile for a selection: the reference
// Dockerfile alone when names is empty, otherwise the reference Dockerfile
// followed by each chosen runtime's stages, each building on the one
// before, and a final stage that drops back to the reference image's
// non-root user (docs/phase-1b.md, "Build").
func Dockerfile(names []string) ([]byte, error) {
	if err := CheckSelection(names); err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return ControllerDockerfile, nil
	}
	var b strings.Builder
	b.Write(ControllerDockerfile)
	fmt.Fprintf(&b, "\n# ---- Runtimes added by warden init: %s ----\n", strings.Join(names, ", "))
	base := ReferenceStage
	for _, n := range names {
		r, _ := Lookup(n)
		b.WriteString("\n")
		b.WriteString(strings.ReplaceAll(string(r.fragment), basePlaceholder, base))
		base = r.Name
	}
	fmt.Fprintf(&b, "\n# Never root, as in the reference image.\nFROM %s\nUSER 65534:65534\n", base)
	return []byte(b.String()), nil
}

// DockerfileSHA256For is the hex SHA-256 of Dockerfile(names); the build
// record compares it to decide whether a build is reusable.
func DockerfileSHA256For(names []string) (string, error) {
	df, err := Dockerfile(names)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(df)
	return hex.EncodeToString(sum[:]), nil
}
