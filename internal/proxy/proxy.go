// Package proxy implements a small inspecting HTTP(S) egress proxy. It cannot
// see inside TLS, so it enforces destination policy and DNS-tunnel heuristics
// on CONNECT, and inspects full request headers and bodies for plaintext HTTP.
package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/realsandeep1271-ui/agentbox-warden/internal/guard"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/policy"
)

// Server is an inspecting forward proxy bound to loopback.
type Server struct {
	Pol    *policy.Policy
	Alerts *guard.AlertLog
	Addr   string

	ln  net.Listener
	srv *http.Server
}

// New creates a proxy. Call Start to bind.
func New(pol *policy.Policy, alerts *guard.AlertLog) *Server {
	return &Server{Pol: pol, Alerts: alerts}
}

// Start binds 127.0.0.1:0 and serves in the background.
func (s *Server) Start() error { return s.StartAt("127.0.0.1:0") }

// StartAt binds addr and serves in the background.
func (s *Server) StartAt(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.Addr = ln.Addr().String()
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	go s.srv.Serve(ln)
	return nil
}

// URL returns the proxy URL to hand to the supervised process.
func (s *Server) URL() string { return "http://" + s.Addr }

// Close stops the proxy.
func (s *Server) Close() error {
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}

// ServeHTTP implements the forward proxy for CONNECT tunnels and absolute-URI
// plaintext requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "agentbox-warden: forward proxy only", http.StatusBadRequest)
		return
	}
	s.handlePlain(w, r)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	if a := s.screenHost(host, "CONNECT"); a != nil {
		s.Alerts.Emit(*a)
		http.Error(w, "agentbox-warden: egress blocked", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	upstream, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		client.Close()
		return
	}
	client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	go tunnel(upstream, client)
	go tunnel(client, upstream)
}

func (s *Server) handlePlain(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Hostname()
	if a := s.screenHost(host, r.URL.Path); a != nil {
		s.Alerts.Emit(*a)
		http.Error(w, "agentbox-warden: egress blocked", http.StatusForbidden)
		return
	}

	body, _ := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	r.Body.Close()

	var findings []guard.SecretFinding
	blob := string(body)
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "Api-Key", "X-Auth-Token"} {
		if v := r.Header.Get(h); v != "" {
			for _, f := range guard.ScanText(v, s.Pol.ExtraSecretRegexps()) {
				f.Where = h
				findings = append(findings, f)
			}
		}
	}
	for _, f := range guard.ScanText(blob, s.Pol.ExtraSecretRegexps()) {
		f.Where = "body"
		findings = append(findings, f)
	}

	if len(findings) > 0 && !s.Pol.HostTrusted(host) {
		kind := findings[0].Kind
		s.Alerts.Emit(guard.Alert{
			Rule: "egress_secret_blocked", Severity: guard.SevCritical, Path: host,
			Action: "blocked", Detail: fmt.Sprintf("%s material in %s", kind, findings[0].Where),
		})
		http.Error(w, "agentbox-warden: credential material blocked", http.StatusForbidden)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Body = io.NopCloser(strings.NewReader(blob))
	out.ContentLength = int64(len(blob))
	out.Header.Del("Proxy-Connection")
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "agentbox-warden: upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

// screenHost applies the deny-list and DNS-tunnel heuristic to a destination.
func (s *Server) screenHost(host, detail string) *guard.Alert {
	if s.Pol.HostBlocked(host) {
		return &guard.Alert{Rule: "egress_host_blocked", Severity: guard.SevHigh, Path: host, Action: "blocked", Detail: detail}
	}
	if reason := guard.DNSExfilReason(host, s.Pol.MaxDNSLabelLen); reason != "" {
		return &guard.Alert{Rule: "egress_dns_tunnel", Severity: guard.SevCritical, Path: host, Action: "blocked", Detail: reason}
	}
	return nil
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func tunnel(dst, src net.Conn) {
	io.Copy(dst, src)
	dst.Close()
	src.Close()
}

// Env returns the proxy environment variables to inject into a child.
func (s *Server) Env() []string {
	u := s.URL()
	return []string{
		"HTTP_PROXY=" + u, "HTTPS_PROXY=" + u, "http_proxy=" + u, "https_proxy=" + u,
		"NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost",
	}
}
