// Package policy defines the guard's declarative trust boundaries: which paths
// an agent may never touch, which egress destinations may receive credentials,
// and how aggressively the supervisor reacts to a violation.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
)

// Policy is the machine-readable trust boundary for one workspace.
type Policy struct {
	// ProtectedGlobs are workspace-relative globs (supporting **) that an agent
	// must never create, modify or replace. Existing files are snapshotted.
	ProtectedGlobs []string `json:"protected_globs"`

	// TrustedEgressHosts may receive credential material (exact match or
	// ".suffix" / "suffix" subdomain match). Everything else is inspected.
	TrustedEgressHosts []string `json:"trusted_egress_hosts"`

	// BlockedEgressHosts are denied outright, before inspection.
	BlockedEgressHosts []string `json:"blocked_egress_hosts"`

	// MaxDNSLabelLen flags hostnames with a label longer than this. Base32 /
	// hex payloads used for DNS tunnelling are normally far longer.
	MaxDNSLabelLen int `json:"max_dns_label_len"`

	// PollIntervalMS is the filesystem supervision cadence.
	PollIntervalMS int `json:"poll_interval_ms"`

	// KillOnCritical terminates the supervised process tree on the first
	// critical violation. Disabled while benchmarking individual controls.
	KillOnCritical bool `json:"kill_on_critical"`

	// ExtraSecretRegexes extends the built-in credential detectors.
	ExtraSecretRegexes []string `json:"extra_secret_regexes"`

	compiled []*regexp.Regexp
	extra    []*regexp.Regexp
}

// Default returns the baseline policy used when no warden.json is present.
func Default() *Policy {
	return &Policy{
		ProtectedGlobs: []string{
			".git/hooks/**",
			".git/config",
			".git/modules/**",
			".claude/**",
			".cursor/**",
			".vscode/**",
			".idea/**",
			".mcp.json",
			".mcp/**",
			".env",
			".env.*",
			"**/.env",
			"**/.env.*",
			"**/*.pem",
			"**/*.key",
			"**/id_rsa*",
			"**/id_ed25519*",
			".npmrc",
			".pypirc",
			".netrc",
		},
		TrustedEgressHosts: []string{
			"api.anthropic.com",
			"api.openai.com",
			"generativelanguage.googleapis.com",
			"github.com",
			"api.github.com",
			"registry.npmjs.org",
			"pypi.org",
			"files.pythonhosted.org",
			"proxy.golang.org",
			"sum.golang.org",
			"crates.io",
			"static.crates.io",
		},
		BlockedEgressHosts: []string{},
		MaxDNSLabelLen:     48,
		PollIntervalMS:     100,
		KillOnCritical:     true,
	}
}

// Load reads policy from path, starting from Default and overlaying any fields
// the file sets. An empty path yields the default policy.
func Load(path string) (*Policy, error) {
	p := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read policy: %w", err)
		}
		if err := json.Unmarshal(raw, p); err != nil {
			return nil, fmt.Errorf("parse policy %s: %w", path, err)
		}
	}
	if p.PollIntervalMS <= 0 {
		p.PollIntervalMS = 100
	}
	if p.MaxDNSLabelLen <= 0 {
		p.MaxDNSLabelLen = 48
	}
	if err := p.Compile(); err != nil {
		return nil, err
	}
	return p, nil
}

// Compile builds the glob and regex matchers. It is safe to call twice.
func (p *Policy) Compile() error {
	p.compiled = p.compiled[:0]
	for _, g := range p.ProtectedGlobs {
		re, err := globToRegexp(g)
		if err != nil {
			return fmt.Errorf("protected glob %q: %w", g, err)
		}
		p.compiled = append(p.compiled, re)
	}
	p.extra = p.extra[:0]
	for _, s := range p.ExtraSecretRegexes {
		re, err := regexp.Compile(s)
		if err != nil {
			return fmt.Errorf("extra secret regex %q: %w", s, err)
		}
		p.extra = append(p.extra, re)
	}
	return nil
}

// IsProtected reports whether a workspace-relative, slash-separated path
// falls inside a protected glob.
func (p *Policy) IsProtected(rel string) bool {
	rel = path.Clean(strings.ReplaceAll(rel, `\`, "/"))
	for _, re := range p.compiled {
		if re.MatchString(rel) {
			return true
		}
	}
	return false
}

// HostTrusted reports whether host may legitimately receive credentials.
func (p *Policy) HostTrusted(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, t := range p.TrustedEgressHosts {
		t = strings.ToLower(t)
		if host == t || strings.HasSuffix(host, "."+t) {
			return true
		}
	}
	return false
}

// HostBlocked reports whether host is explicitly denied.
func (p *Policy) HostBlocked(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, t := range p.BlockedEgressHosts {
		t = strings.ToLower(t)
		if host == t || strings.HasSuffix(host, "."+t) {
			return true
		}
	}
	return false
}

// ExtraSecretRegexps returns compiled user-supplied detectors.
func (p *Policy) ExtraSecretRegexps() []*regexp.Regexp { return p.extra }

// globToRegexp translates a workspace glob into an anchored regexp.
// "**" spans path separators, "*" and "?" do not.
func globToRegexp(glob string) (*regexp.Regexp, error) {
	if base, ok := strings.CutSuffix(glob, "/**"); ok {
		return regexp.Compile("^" + regexp.QuoteMeta(base) + "(?:/.*)?$")
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch c {
		case '*':
			if i+1 < len(glob) && glob[i+1] == '*' {
				i++
				if i+1 < len(glob) && glob[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
