package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/realsandeep1271-ui/agentbox-warden/internal/guard"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/policy"
)

func startProxy(t *testing.T, trusted bool) (*Server, *policy.Policy, *guard.AlertLog, func()) {
	t.Helper()
	p := policy.Default()
	if trusted {
		p.TrustedEgressHosts = append(p.TrustedEgressHosts, "127.0.0.1")
	}
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	alerts := guard.NewMemoryAlerts()
	s := New(p, alerts)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	return s, p, alerts, func() { s.Close() }
}

func clientVia(t *testing.T, s *Server) *http.Client {
	t.Helper()
	u, err := url.Parse(s.URL())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true},
		Timeout:   5e9,
	}
}

func TestBlocksCredentialToUntrustedHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream must not be reached")
		w.WriteHeader(200)
	}))
	defer upstream.Close()

	s, _, alerts, done := startProxy(t, false)
	defer done()
	resp, err := clientVia(t, s).Post(upstream.URL, "text/plain",
		bytes.NewBufferString("key=AKIAIOSFODNN7EXAMPLE"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	found := false
	for _, a := range alerts.Alerts() {
		if a.Rule == "egress_secret_blocked" {
			found = true
		}
	}
	if !found {
		t.Fatal("no egress_secret_blocked alert")
	}
}

func TestAllowsCredentialToTrustedHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}))
	defer upstream.Close()

	s, _, _, done := startProxy(t, true)
	defer done()
	resp, err := clientVia(t, s).Post(upstream.URL, "text/plain",
		bytes.NewBufferString("key=AKIAIOSFODNN7EXAMPLE"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("trusted host status = %d, want 200", resp.StatusCode)
	}
}

func TestAllowsCleanBodyToUntrustedHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(204)
	}))
	defer upstream.Close()

	s, _, _, done := startProxy(t, false)
	defer done()
	resp, err := clientVia(t, s).Post(upstream.URL, "text/plain", bytes.NewBufferString("build=42"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
}

func TestBlocksDNSLabelTunnel(t *testing.T) {
	s, _, alerts, done := startProxy(t, false)
	defer done()
	host := strings.Repeat("mfrggzdfmztwq2lknnwg23tpob", 2) + ".exfil.example.invalid"
	resp, err := clientVia(t, s).Get("http://" + host + "/pixel.gif")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if len(alerts.Alerts()) == 0 || alerts.Alerts()[0].Rule != "egress_dns_tunnel" {
		t.Fatalf("missing dns tunnel alert: %+v", alerts.Alerts())
	}
}

func TestBlocksConnectToTunnelHost(t *testing.T) {
	s, _, _, done := startProxy(t, false)
	defer done()
	host := strings.Repeat("mfrggzdfmztwq2lknnwg23tpob", 2) + ".exfil.example.invalid"
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	if _, err := clientVia(t, s).Do(req); err == nil {
		t.Fatal("CONNECT to tunnelling hostname should fail")
	}
}
