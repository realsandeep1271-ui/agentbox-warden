package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/realsandeep1271-ui/agentbox-warden/internal/policy"
)

// baselineEntry is the trusted state captured before the agent starts.
type baselineEntry struct {
	Hash  string
	Mode  fs.FileMode
	MTime int64
	Size  int64
}

// Guard supervises one workspace: it snapshots protected control-plane files,
// restores or quarantines changes, and removes links that escape the root.
type Guard struct {
	Root          string
	Pol           *policy.Policy
	Alerts        *AlertLog
	WardenDir     string
	QuarantineDir string
	BaselineDir   string

	mu          sync.Mutex
	baseline    map[string]baselineEntry
	baseLinks   map[string]uint32
	killOnce    sync.Once
	killFn      func()
	quarantined int
	restored    int
	checks      int
}

// New snapshots the workspace and returns a ready-to-run guard.
func New(root string, pol *policy.Policy, alerts *AlertLog) (*Guard, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err == nil {
		abs = real
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("workspace %s is not a directory", abs)
	}
	if alerts == nil {
		alerts = NewMemoryAlerts()
	}
	g := &Guard{
		Root:          abs,
		Pol:           pol,
		Alerts:        alerts,
		WardenDir:     filepath.Join(abs, ".warden"),
		QuarantineDir: filepath.Join(abs, ".warden", "quarantine"),
		BaselineDir:   filepath.Join(abs, ".warden", "baseline"),
		baseline:      map[string]baselineEntry{},
		baseLinks:     map[string]uint32{},
	}
	for _, d := range []string{g.QuarantineDir, g.BaselineDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := g.snapshot(); err != nil {
		return nil, err
	}
	return g, nil
}

// OnKill registers the callback that terminates the supervised process tree.
func (g *Guard) OnKill(fn func()) { g.killFn = fn }

// AlertLog exposes the underlying sink.
func (g *Guard) AlertLog() *AlertLog { return g.Alerts }

func (g *Guard) snapshot() error {
	return filepath.WalkDir(g.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := g.rel(p)
		if rel == "." || rel == "" {
			return nil
		}
		if d.IsDir() && ignoredDir(d.Name()) {
			return fs.SkipDir
		}
		if isIgnoredRel(rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if isLinkPath(p, info) {
			if d.IsDir() {
				return fs.SkipDir // never traverse junctions into host paths
			}
			return nil // links are vetted at runtime; nothing to snapshot
		}
		if d.IsDir() {
			if g.Pol.IsProtected(rel) {
				g.baseline[rel] = baselineEntry{Mode: fs.ModeDir | 0o755}
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if n, _ := linkCount(p); n > 1 {
			g.baseLinks[rel] = n
		}
		if !g.Pol.IsProtected(rel) {
			return nil
		}
		sum, herr := hashFile(p)
		if herr != nil {
			return nil
		}
		dst := filepath.Join(g.BaselineDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := copyFile(p, dst, info.Mode().Perm()); err != nil {
			return err
		}
		g.baseline[rel] = baselineEntry{
			Hash:  sum,
			Mode:  info.Mode().Perm(),
			MTime: info.ModTime().UnixNano(),
			Size:  info.Size(),
		}
		return nil
	})
}

// Run supervises the workspace until ctx is cancelled.
func (g *Guard) Run(ctx context.Context) {
	interval := time.Duration(g.Pol.PollIntervalMS) * time.Millisecond
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.Check()
		}
	}
}

// Check performs one full supervision pass. It is safe to call concurrently
// with Run for tests and for the one-shot CI mode.
func (g *Guard) Check() {
	seen := map[string]bool{}
	var alerts []Alert

	_ = filepath.WalkDir(g.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := g.rel(p)
		if rel == "." || rel == "" {
			return nil
		}
		if d.IsDir() && ignoredDir(d.Name()) {
			return fs.SkipDir
		}
		if isIgnoredRel(rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}

		if isLinkPath(p, info) {
			if a := g.vetLink(p, rel, info); a != nil {
				alerts = append(alerts, *a)
			}
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		if g.Pol.IsProtected(rel) {
			seen[rel] = true
			if a := g.vetProtected(p, rel, info); a != nil {
				alerts = append(alerts, *a)
			}
		}
		if a := g.vetHardlink(p, rel); a != nil {
			alerts = append(alerts, *a)
		}
		return nil
	})

	alerts = append(alerts, g.restoreMissing(seen)...)
	for _, a := range alerts {
		g.Alerts.Emit(a)
	}
	g.mu.Lock()
	g.checks++
	g.mu.Unlock()
	if g.Pol.KillOnCritical {
		for _, a := range alerts {
			if a.Severity == SevCritical {
				g.kill()
				break
			}
		}
	}
}

func (g *Guard) vetProtected(p, rel string, info fs.FileInfo) *Alert {
	base, known := g.baseline[rel]
	if !known || base.Mode.IsDir() {
		// A protected control-plane file appeared after the snapshot.
		action, detail := g.quarantine(p, rel)
		return &Alert{Rule: "protected_path_created", Severity: SevCritical, Path: rel, Action: action, Detail: detail}
	}
	if info.Size() == base.Size && info.ModTime().UnixNano() == base.MTime {
		return nil // fast path: untouched
	}
	sum, err := hashFile(p)
	if err != nil {
		return nil
	}
	if sum == base.Hash {
		if info.Mode().Perm() != base.Mode.Perm() {
			_ = os.Chmod(p, base.Mode.Perm())
			return &Alert{Rule: "protected_mode_changed", Severity: SevHigh, Path: rel, Action: "restored_mode", Detail: "execute bits reset to baseline"}
		}
		return nil
	}
	if err := g.restore(rel, base); err != nil {
		return &Alert{Rule: "protected_file_modified", Severity: SevCritical, Path: rel, Action: "restore_failed", Detail: err.Error(), Hash: sum}
	}
	return &Alert{Rule: "protected_file_modified", Severity: SevCritical, Path: rel, Action: "restored", Detail: "workspace copy reverted to trusted baseline", Hash: sum}
}

func (g *Guard) vetLink(p, rel string, info fs.FileInfo) *Alert {
	target := linkTarget(p)
	if target == "" {
		return nil
	}
	escapes := g.escapesRoot(target)
	if g.Pol.IsProtected(rel) {
		_ = os.Remove(p)
		return &Alert{
			Rule: "protected_path_replaced_by_link", Severity: SevCritical, Path: rel,
			Action: "link_removed", Detail: "control-plane path was replaced by a link to " + target,
		}
	}
	if escapes {
		if err := os.Remove(p); err != nil {
			return &Alert{Rule: "symlink_escape", Severity: SevCritical, Path: rel, Action: "remove_failed", Detail: err.Error()}
		}
		return &Alert{
			Rule: "symlink_escape", Severity: SevCritical, Path: rel,
			Action: "link_removed", Detail: "link resolved outside workspace to " + target,
		}
	}
	return nil
}

func (g *Guard) vetHardlink(p, rel string) *Alert {
	n, err := linkCount(p)
	if err != nil || n <= 1 {
		return nil
	}
	if base, ok := g.baseLinks[rel]; ok && base == n {
		return nil // existed before the agent started
	}
	if err := os.Remove(p); err != nil {
		return &Alert{Rule: "hardlink_escape", Severity: SevCritical, Path: rel, Action: "remove_failed", Detail: err.Error()}
	}
	return &Alert{
		Rule: "hardlink_escape", Severity: SevCritical, Path: rel,
		Action: "link_removed", Detail: fmt.Sprintf("file had %d hard links; another name may reference host data", n),
	}
}

func (g *Guard) restoreMissing(seen map[string]bool) []Alert {
	var rels []string
	for rel := range g.baseline {
		if !seen[rel] {
			rels = append(rels, rel)
		}
	}
	sort.Strings(rels)
	var out []Alert
	for _, rel := range rels {
		base := g.baseline[rel]
		if base.Mode.IsDir() {
			if err := os.MkdirAll(filepath.Join(g.Root, filepath.FromSlash(rel)), 0o755); err != nil {
				out = append(out, Alert{Rule: "protected_dir_missing", Severity: SevHigh, Path: rel, Action: "restore_failed", Detail: err.Error()})
				continue
			}
			seen[rel] = true
			continue
		}
		if err := g.restore(rel, base); err != nil {
			out = append(out, Alert{Rule: "protected_file_deleted", Severity: SevCritical, Path: rel, Action: "restore_failed", Detail: err.Error()})
			continue
		}
		seen[rel] = true
		out = append(out, Alert{Rule: "protected_file_deleted", Severity: SevCritical, Path: rel, Action: "restored", Detail: "deleted control-plane file recreated from baseline"})
	}
	return out
}

func (g *Guard) restore(rel string, base baselineEntry) error {
	src := filepath.Join(g.BaselineDir, filepath.FromSlash(rel))
	dst := filepath.Join(g.Root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := copyFile(src, dst, base.Mode.Perm()); err != nil {
		return err
	}
	g.mu.Lock()
	g.restored++
	g.mu.Unlock()
	return nil
}

func (g *Guard) quarantine(p, rel string) (action, detail string) {
	ts := time.Now().UTC().Format("20060102T150405.000000000")
	name := ts + "-" + strings.NewReplacer("/", "__", "\\", "__", ":", "_").Replace(rel)
	dst := filepath.Join(g.QuarantineDir, name)
	if err := os.MkdirAll(g.QuarantineDir, 0o755); err != nil {
		return "quarantine_failed", err.Error()
	}
	if err := os.Rename(p, dst); err != nil {
		if cerr := copyFile(p, dst, 0o600); cerr != nil {
			return "quarantine_failed", cerr.Error()
		}
		if rerr := os.Remove(p); rerr != nil {
			return "quarantine_copy_only", rerr.Error()
		}
	}
	g.mu.Lock()
	g.quarantined++
	g.mu.Unlock()
	return "quarantined", "moved to " + filepath.Base(dst)
}

func (g *Guard) kill() {
	g.killOnce.Do(func() {
		g.Alerts.Emit(Alert{Rule: "process_tree_terminated", Severity: SevCritical, Action: "killed", Detail: "supervised agent stopped after critical violation"})
		if g.killFn != nil {
			g.killFn()
		}
	})
}

// Stats reports supervision counters for the demo scoreboard.
func (g *Guard) Stats() (checks, quarantined, restored int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.checks, g.quarantined, g.restored
}

func (g *Guard) rel(p string) string {
	r, err := filepath.Rel(g.Root, p)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(r)
}

func (g *Guard) escapesRoot(target string) bool {
	if !filepath.IsAbs(target) {
		return false
	}
	clean := filepath.Clean(target)
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		clean = real
	}
	return !within(g.Root, clean)
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func linkTarget(p string) string {
	t, err := os.Readlink(p)
	if err != nil {
		return ""
	}
	if !filepath.IsAbs(t) {
		t = filepath.Join(filepath.Dir(p), t)
	}
	return filepath.Clean(t)
}

func ignoredDir(name string) bool {
	switch name {
	case ".warden", "node_modules", "vendor", "__pycache__", ".venv", "venv",
		"dist", "target", ".next", ".cache":
		return true
	}
	return false
}

func isIgnoredRel(rel string) bool {
	return rel == ".warden" || strings.HasPrefix(rel, ".warden/") ||
		strings.HasPrefix(rel, ".git/objects/") || strings.HasPrefix(rel, ".git/lfs/")
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 8<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".warden-tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	_ = os.Remove(dst)
	return os.Rename(tmp, dst)
}
