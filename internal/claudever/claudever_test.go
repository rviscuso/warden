package claudever

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, h http.HandlerFunc) Lookup {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	c := ts.Client()
	c.CheckRedirect = Client().CheckRedirect
	return Lookup{Base: ts.URL + "/releases/", Client: c}
}

func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }
}

func TestLatest(t *testing.T) {
	var path string
	l := serve(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Write([]byte("2.1.352\n"))
	})
	for _, ch := range []string{"stable", "latest"} {
		v, err := l.Latest(context.Background(), ch)
		if err != nil || v != "2.1.352" || path != "/releases/"+ch {
			t.Fatalf("%s: %q %v (path %s)", ch, v, err, path)
		}
	}
	for _, body := range []string{"2.1.352", "0.0.0", "9999.9999.999999\n"} {
		if _, err := serve(t, answer(body)).Latest(context.Background(), "stable"); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

func TestLatestRefuses(t *testing.T) {
	bodies := []string{
		"", "\n", "2.1", "2.1.352.1", "v2.1.352", "2.1.352 ", " 2.1.352", "2.1.352\n\n", "2.1.352\r\n",
		"2.1.x", "12345.1.1", "1.12345.1", "1.1.1234567", "2.1.352\nFROM evil", "<html>2.1.352</html>",
		strings.Repeat("1", 200), "2.1.352\x00", "２.1.352",
	}
	for _, b := range bodies {
		if v, err := serve(t, answer(b)).Latest(context.Background(), "stable"); err == nil {
			t.Errorf("%q accepted as %q", b, v)
		}
	}
	for _, code := range []int{404, 500, 204} {
		l := serve(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			w.Write([]byte("2.1.352"))
		})
		if _, err := l.Latest(context.Background(), "stable"); err == nil {
			t.Errorf("HTTP %d accepted", code)
		}
	}
	redirect := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases/stable" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.Write([]byte("2.1.352"))
	})
	if _, err := redirect.Latest(context.Background(), "stable"); err == nil {
		t.Error("redirect followed")
	}
	for _, ch := range []string{"", "beta", "../stable", "stable/../latest"} {
		if _, err := serve(t, answer("2.1.352")).Latest(context.Background(), ch); err == nil {
			t.Errorf("channel %q accepted", ch)
		}
	}
	plain := httptest.NewServer(answer("2.1.352"))
	defer plain.Close()
	if _, err := (Lookup{Base: plain.URL + "/", Client: plain.Client()}).Latest(context.Background(), "stable"); err == nil {
		t.Error("http accepted")
	}
}

func TestLatestTimeout(t *testing.T) {
	release := make(chan struct{})
	l := serve(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := l.Latest(ctx, "stable"); err == nil {
		t.Fatal("no error")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("didn't stop at the deadline")
	}
}

func TestClient(t *testing.T) {
	c := Client()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("the lookup must not use a proxy from the environment")
	}
	if c.Timeout != Timeout || Timeout != 10*time.Second {
		t.Fatalf("timeout %v", c.Timeout)
	}
	if c.CheckRedirect == nil || c.CheckRedirect(nil, nil) == nil {
		t.Fatal("redirects must be refused")
	}
	if Releases != "https://downloads.claude.ai/claude-code-releases/" {
		t.Fatal(Releases)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"2.1.358", "2.1.352", true}, {"2.1.352", "2.1.358", false}, {"2.1.352", "2.1.352", false},
		{"2.2.0", "2.1.999", true}, {"3.0.0", "2.99.99", true}, {"2.1.10", "2.1.9", true},
	} {
		got, err := Newer(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("Newer(%s, %s) = %v %v", c.a, c.b, got, err)
		}
	}
	for _, bad := range [][2]string{{"", "2.1.1"}, {"2.1.1", "x"}, {"2.1.1\n", "2.1.1"}} {
		if _, err := Newer(bad[0], bad[1]); err == nil {
			t.Errorf("Newer%v: no error", bad)
		}
	}
}
