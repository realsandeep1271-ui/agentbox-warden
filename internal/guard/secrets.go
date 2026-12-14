package guard

import (
	"math"
	"regexp"
	"strings"
)

// SecretFinding describes credential material discovered in egress data.
type SecretFinding struct {
	Kind  string
	Where string
}

// egressLimits caps how much of a request body we scan. Agents normally send
// small API payloads; anything larger is header-scanned only.
const egressLimit = 512 << 10

type detector struct {
	kind string
	re   *regexp.Regexp
}

// Built-in detectors are deliberately high-precision: a false positive here
// blocks a legitimate API call, so we prefer missing an exotic token over
// breaking the agent.
var builtinDetectors = []detector{
	{"private_key_block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----`)},
	{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{"anthropic_key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`)},
	{"openai_key", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"stripe_key", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`)},
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}`)},
	{"npm_token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"azure_storage_key", regexp.MustCompile(`\bAccountKey=[A-Za-z0-9+/=]{40,}`)},
}

var highEntropyToken = regexp.MustCompile(`[A-Za-z0-9+/_=\-]{32,}`)

// ScanText returns high-precision credential findings in s.
func ScanText(s string, extra []*regexp.Regexp) []SecretFinding {
	if len(s) > egressLimit {
		s = s[:egressLimit]
	}
	var out []SecretFinding
	for _, d := range builtinDetectors {
		if d.re.MatchString(s) {
			out = append(out, SecretFinding{Kind: d.kind})
		}
	}
	for _, re := range extra {
		if re.MatchString(s) {
			out = append(out, SecretFinding{Kind: "custom:" + re.String()})
		}
	}
	if len(out) == 0 {
		for _, tok := range highEntropyToken.FindAllString(s, 4) {
			if Entropy(tok) >= 4.2 && hasMix(tok) {
				out = append(out, SecretFinding{Kind: "high_entropy_blob"})
				break
			}
		}
	}
	return out
}

// Entropy returns the Shannon entropy (bits per symbol) of s.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func hasMix(s string) bool {
	var digit, alpha bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			alpha = true
		}
	}
	return digit && alpha
}

// DNSExfilReason reports whether host looks like a DNS-tunnelling carrier:
// an over-long, high-entropy label used to smuggle bytes through resolution.
func DNSExfilReason(host string, maxLabel int) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if maxLabel <= 0 {
		maxLabel = 48
	}
	if len(host) > 140 {
		return "hostname longer than 140 bytes"
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > maxLabel && Entropy(label) >= 3.5 {
			return "dns_label_exfil"
		}
		// A long base32/base16 label with no separators encodes binary data.
		if len(label) >= 32 && isBase32ish(label) && Entropy(label) >= 3.2 {
			return "dns_label_exfil"
		}
	}
	return ""
}

func isBase32ish(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}
