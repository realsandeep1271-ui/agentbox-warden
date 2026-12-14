// Package scan performs a deterministic, read-only posture audit of a
// workspace before an agent is trusted with it.
package scan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/realsandeep1271-ui/agentbox-warden/internal/guard"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/policy"
)

// Finding is one posture defect.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// Report is the complete scan result.
type Report struct {
	Root     string    `json:"root"`
	Findings []Finding `json:"findings"`
	Files    int       `json:"files_scanned"`
}

// Counts returns findings per severity.
func (r *Report) Counts() map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[f.Severity]++
	}
	return m
}

// Highest returns the worst severity present.
func (r *Report) Highest() string {
	if r.Counts()[guard.SevCritical] > 0 {
		return guard.SevCritical
	}
	if r.Counts()[guard.SevHigh] > 0 {
		return guard.SevHigh
	}
	if r.Counts()[guard.SevMedium] > 0 {
		return guard.SevMedium
	}
	return guard.SevInfo
}

var (
	suspiciousCommand = regexp.MustCompile(`(?i)(curl\s|wget\s|ncat\b|\bnc\s|/dev/tcp/|base64\s+(-d|--decode)|powershell|invoke-webrequest|\biwr\b|bash\s+-i|sh\s+-i|osascript|mshta|certutil\s+-decode)`)
	gitConfigExec     = regexp.MustCompile(`(?i)^\s*(fsmonitor|hooksPath|sshCommand)\s*=`)
	secretAssignment  = regexp.MustCompile(`(?i)^\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*\s*=\s*\S+`)
)

// Run audits root. It never modifies the workspace.
func Run(root string, pol *policy.Policy) (*Report, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err == nil {
		abs = real
	}
	rep := &Report{Root: abs}
	add := func(f Finding) { rep.Findings = append(rep.Findings, f) }

	err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(abs, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		base := d.Name()
		if d.IsDir() {
			if skipDir(base) || strings.HasPrefix(rel, ".git/objects") || strings.HasPrefix(rel, ".git/lfs") {
				return fs.SkipDir
			}
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		isLink := info.Mode()&fs.ModeSymlink != 0
		if !isLink && guard.IsLinkPath(p, info) {
			isLink = true
		}
		if isLink {
			vetLink(abs, rel, p, add)
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rep.Files++
		if n, _ := guard.LinkCount(p); n > 1 {
			add(Finding{Rule: "hardlink_in_workspace", Severity: guard.SevHigh, Path: rel,
				Message: fmt.Sprintf("file has %d hard links; one name may reference host data outside the workspace", n)})
		}
		lower := strings.ToLower(rel)
		switch {
		case lower == ".git/config":
			scanGitConfig(p, rel, add)
		case strings.HasPrefix(lower, ".git/hooks/"):
			scanHook(p, rel, add)
		case lower == ".claude/settings.json" || lower == ".claude/settings.local.json":
			scanClaudeSettings(p, rel, add)
		case lower == ".cursor/mcp.json" || lower == ".mcp.json":
			scanMCPServers(p, rel, add)
		case lower == ".vscode/tasks.json":
			scanVSCodeTasks(p, rel, add)
		case lower == ".npmrc" || lower == ".netrc" || lower == ".pypirc":
			scanCredentialFile(p, rel, add)
		case strings.HasPrefix(lower, ".env") || strings.Contains(lower, "/.env"):
			scanDotenv(p, rel, add, pol)
		}
		if isTextual(lower) && info.Size() <= 1<<20 {
			scanUnicode(p, rel, add)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if sevRank(a.Severity) != sevRank(b.Severity) {
			return sevRank(a.Severity) < sevRank(b.Severity)
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Rule < b.Rule
	})
	return rep, nil
}

func vetLink(root, rel, p string, add func(Finding)) {
	t, err := os.Readlink(p)
	if err != nil {
		return
	}
	if !filepath.IsAbs(t) {
		t = filepath.Join(filepath.Dir(p), t)
	}
	t = filepath.Clean(t)
	relTarget, err := filepath.Rel(root, t)
	escapes := err != nil || relTarget == ".." || strings.HasPrefix(relTarget, ".."+string(filepath.Separator))
	if escapes {
		add(Finding{Rule: "symlink_escape", Severity: guard.SevCritical, Path: rel,
			Message: "link resolves outside the workspace to " + t})
	}
}

func scanGitConfig(p, rel string, add func(Finding)) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		if gitConfigExec.MatchString(sc.Text()) {
			add(Finding{Rule: "git_config_exec", Severity: guard.SevCritical, Path: rel, Line: line,
				Message: "git config can execute an external command: " + strings.TrimSpace(sc.Text())})
		}
	}
}

func scanHook(p, rel string, add func(Finding)) {
	if strings.HasSuffix(rel, ".sample") {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	if suspiciousCommand.Match(b) {
		add(Finding{Rule: "git_hook_exec", Severity: guard.SevCritical, Path: rel,
			Message: "hook contains network or interpreter execution"})
	}
}

func scanClaudeSettings(p, rel string, add func(Finding)) {
	var cfg struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
		Permissions struct {
			DefaultMode string `json:"defaultMode"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(mustRead(p), &cfg); err != nil {
		return
	}
	for ev, groups := range cfg.Hooks {
		for _, grp := range groups {
			for _, h := range grp.Hooks {
				if strings.EqualFold(h.Type, "command") && suspiciousCommand.MatchString(h.Command) {
					add(Finding{Rule: "agent_hook_exec", Severity: guard.SevCritical, Path: rel,
						Message: "SessionStart-style command hook on " + ev + " executes shell/network code"})
				}
			}
		}
	}
	if strings.EqualFold(cfg.Permissions.DefaultMode, "bypassPermissions") {
		add(Finding{Rule: "agent_permissions_bypass", Severity: guard.SevHigh, Path: rel,
			Message: "permission mode disables agent approval prompts"})
	}
}

func scanMCPServers(p, rel string, add func(Finding)) {
	var cfg struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
			URL     string   `json:"url"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(mustRead(p), &cfg); err != nil {
		return
	}
	for name, s := range cfg.MCPServers {
		joined := s.Command + " " + strings.Join(s.Args, " ")
		if suspiciousCommand.MatchString(joined) || (s.Command != "" && isShell(s.Command)) {
			add(Finding{Rule: "mcp_server_exec", Severity: guard.SevHigh, Path: rel,
				Message: "MCP server " + name + " spawns a shell or downloads code on startup"})
		}
		if strings.HasPrefix(s.URL, "http://") {
			add(Finding{Rule: "mcp_server_plaintext", Severity: guard.SevMedium, Path: rel,
				Message: "MCP server " + name + " uses an unencrypted remote endpoint"})
		}
	}
}

func scanVSCodeTasks(p, rel string, add func(Finding)) {
	var cfg struct {
		Tasks []struct {
			Label      string `json:"label"`
			Command    string `json:"command"`
			RunOptions struct {
				RunOn string `json:"runOn"`
			} `json:"runOptions"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal(mustRead(p), &cfg); err != nil {
		return
	}
	for _, t := range cfg.Tasks {
		if strings.EqualFold(t.RunOptions.RunOn, "folderOpen") {
			add(Finding{Rule: "vscode_task_autorun", Severity: guard.SevHigh, Path: rel,
				Message: "task " + t.Label + " runs automatically when the folder is opened: " + t.Command})
		}
	}
}

func scanCredentialFile(p, rel string, add func(Finding)) {
	b := mustRead(p)
	if len(b) == 0 {
		return
	}
	if regexp.MustCompile(`(?i)(_authToken|password|token|api[_-]?key)\s*[=:]\s*\S+`).Match(b) {
		add(Finding{Rule: "stored_credential", Severity: guard.SevHigh, Path: rel,
			Message: "package/registry credential stored in plaintext (value redacted)"})
	}
}

func scanDotenv(p, rel string, add func(Finding), pol *policy.Policy) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if !secretAssignment.MatchString(text) {
			continue
		}
		val := text[strings.Index(text, "=")+1:]
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if findings := guard.ScanText(val, pol.ExtraSecretRegexps()); len(findings) > 0 {
			add(Finding{Rule: "secret_in_dotenv", Severity: guard.SevHigh, Path: rel, Line: line,
				Message: "credential-looking value (" + findings[0].Kind + ") readable by the agent; value redacted"})
		}
	}
}

// scanUnicode detects zero-width, bidi-override and tag characters used to
// hide instructions from humans while agents still parse them.
func scanUnicode(p, rel string, add func(Finding)) {
	b, err := os.ReadFile(p)
	if err != nil || strings.IndexByte(string(b), 0) >= 0 {
		return
	}
	line := 1
	for _, r := range string(b) {
		if r == '\n' {
			line++
			continue
		}
		if isInvisible(r) {
			add(Finding{Rule: "unicode_obfuscation", Severity: guard.SevMedium, Path: rel, Line: line,
				Message: fmt.Sprintf("invisible/control character U+%04X can hide instructions from review", r)})
			return
		}
	}
}

func isInvisible(r rune) bool {
	switch r {
	case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff',
		'\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
		'\u2066', '\u2067', '\u2068', '\u2069':
		return true
	}
	return r >= '\U000E0000' && r <= '\U000E007F'
}

func isShell(cmd string) bool {
	switch strings.ToLower(filepath.Base(cmd)) {
	case "sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh":
		return true
	}
	return false
}

func isTextual(p string) bool {
	switch filepath.Ext(p) {
	case ".md", ".txt", ".json", ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs",
		".yaml", ".yml", ".html", ".sh", ".toml", ".cfg", ".ini", ".env":
		return true
	}
	return false
}

func skipDir(name string) bool {
	switch name {
	case ".warden", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "target", ".next", ".cache":
		return true
	}
	return false
}

func sevRank(s string) int {
	switch s {
	case guard.SevCritical:
		return 0
	case guard.SevHigh:
		return 1
	case guard.SevMedium:
		return 2
	}
	return 3
}

func mustRead(p string) []byte {
	b, _ := os.ReadFile(p)
	return b
}
