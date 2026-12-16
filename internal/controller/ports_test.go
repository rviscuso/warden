package controller

import (
	"bytes"
	"strings"
	"testing"
)

func TestAppliedPorts(t *testing.T) {
	ok := `{"services": {"proxy": {"ports": [
		{"target": 3000, "published": "3000", "host_ip": "127.0.0.1", "protocol": "tcp"},
		{"target": 5173, "published": "8080", "host_ip": "127.0.0.1", "protocol": "tcp"}]}}}`
	ps, err := appliedPorts(ok)
	if err != nil || len(ps) != 2 || ps[1] != (PortURL{Port: 5173, HostPort: 8080, URL: "http://warden.localhost:8080"}) {
		t.Fatalf("%+v %v", ps, err)
	}
	if ps, err := appliedPorts(`{"services": {"proxy": {}}}`); err != nil || len(ps) != 0 {
		t.Errorf("no ports: %+v %v", ps, err)
	}
	for _, bad := range []string{
		`not json`,
		`{"services": {"proxy": {"ports": [{"target": 3000, "published": "3000", "host_ip": "0.0.0.0"}]}}}`,
		`{"services": {"proxy": {"ports": [{"target": 3000, "published": "80", "host_ip": "127.0.0.1"}]}}}`,
		`{"services": {"proxy": {"ports": [{"target": 3000, "published": "03000", "host_ip": "127.0.0.1"}]}}}`,
		`{"services": {"proxy": {"ports": [{"target": 3000, "published": "3000\u001b[2J", "host_ip": "127.0.0.1"}]}}}`,
		`{"services": {"proxy": {"ports": [{"target": 0, "published": "3000", "host_ip": "127.0.0.1"}]}}}`,
	} {
		if _, err := appliedPorts(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestPrintPorts(t *testing.T) {
	var b bytes.Buffer
	printPorts(&b, nil)
	if b.Len() != 0 {
		t.Errorf("printed without ports: %q", b.String())
	}
	printPorts(&b, []PortURL{{Port: 3000, HostPort: 3000, URL: "http://warden.localhost:3000"}})
	if b.String() != "Port 3000: http://warden.localhost:3000\n"+PortsReminder+"\n" || !strings.Contains(PortsReminder, "outside the sandbox") {
		t.Errorf("%q", b.String())
	}
}
