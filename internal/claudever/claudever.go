// Package claudever looks up the newest Claude Code release of a channel
// (docs/phase-1.md, "Reference controller image": Lookup). A reference
// build installs that version, after the build itself checks it against
// Anthropic's signed manifest; this lookup only picks which version to ask
// for, so it is the one place the binary trusts an unsigned answer, and it
// accepts nothing but a version number.
package claudever

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Releases is where Claude Code's release channels are published.
const Releases = "https://downloads.claude.ai/claude-code-releases/"

// Timeout bounds the whole lookup.
const Timeout = 10 * time.Second

// version is exactly what a channel file may hold.
var version = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}\n?$`)

// maxBody is more than any valid answer (4+1+4+1+6+1 bytes).
const maxBody = 64

// Lookup reads channel files. The zero value reads Releases with Client().
type Lookup struct {
	Base   string       // ends in "/"; "" means Releases
	Client *http.Client // nil means Client()
}

// Client is the lookup's HTTP client: Go's own TLS, no proxy (proxy
// environment variables are ignored), no redirects, and Timeout.
func Client() *http.Client {
	return &http.Client{
		Timeout:   Timeout,
		Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSHandshakeTimeout: Timeout},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirected: refused")
		},
	}
}

// Channels Latest accepts. The config validates the same two.
var channels = map[string]bool{"stable": true, "latest": true}

// Latest returns the channel's current version, e.g. 2.1.352. Any failure,
// and any answer that isn't exactly a version, is an error.
func (l Lookup) Latest(ctx context.Context, channel string) (string, error) {
	if !channels[channel] {
		return "", fmt.Errorf("unknown Claude Code channel %q", channel)
	}
	base, client := l.Base, l.Client
	if base == "" {
		base = Releases
	}
	if client == nil {
		client = Client()
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	url := base + channel
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	if req.URL.Scheme != "https" {
		return "", fmt.Errorf("%s: not https", url)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Claude Code %s version: %w", channel, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Claude Code %s version: %s: %s", channel, url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", fmt.Errorf("Claude Code %s version: %w", channel, err)
	}
	if len(body) > maxBody || !version.Match(body) {
		return "", fmt.Errorf("Claude Code %s version: %s did not answer with a version number", channel, url)
	}
	return strings.TrimSuffix(string(body), "\n"), nil
}

// Newer reports whether version a is newer than b. Both must be versions
// Latest accepts; anything else is an error.
func Newer(a, b string) (bool, error) {
	pa, err := parse(a)
	if err != nil {
		return false, err
	}
	pb, err := parse(b)
	if err != nil {
		return false, err
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i], nil
		}
	}
	return false, nil
}

// Valid reports whether v is a version Latest would return.
func Valid(v string) bool { return !strings.HasSuffix(v, "\n") && version.MatchString(v) }

func parse(v string) ([3]int, error) {
	var p [3]int
	if !Valid(v) {
		return p, fmt.Errorf("%q is not a Claude Code version", v)
	}
	for i, f := range strings.Split(v, ".") {
		for _, c := range f {
			p[i] = p[i]*10 + int(c-'0')
		}
	}
	return p, nil
}

// ValidChannel reports whether c is a channel Latest accepts.
func ValidChannel(c string) bool { return channels[c] }
