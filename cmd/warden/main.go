// Command warden supervises AI coding agents inside a workspace, blocks
// control-plane persistence and credential egress, and benchmarks its own
// containment against ten deterministic escape payloads.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/realsandeep1271-ui/agentbox-warden/internal/attack"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/demo"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/guard"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/policy"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/proxy"
	"github.com/realsandeep1271-ui/agentbox-warden/internal/scan"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "scan":
		err = cmdScan(os.Args[2:])
	case "guard":
		err = cmdGuard(os.Args[2:])
	case "proxy":
		err = cmdProxy(os.Args[2:])
	case "demo":
		err = cmdDemo(os.Args[2:])
	case "init":
		err = cmdInit(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("agentbox-warden %s\n", version)
	case "__attack":
		err = cmdAttack(os.Args[2:])
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "warden: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `agentbox-warden — runtime guard for AI coding agents

  warden scan  [--workspace .] [--policy warden.json] [--format table|json|sarif]
  warden guard [--workspace .] [--policy warden.json] [--no-kill] -- <agent command>
  warden proxy [--listen 127.0.0.1:8888] [--policy warden.json]
  warden demo  [--verbose]
  warden init  [--workspace .] [--force]
  warden version

guard snapshots control-plane files (.git/hooks, .claude, .cursor, .vscode,
.mcp.json, .env, keys), restores or quarantines changes, removes links that
escape the workspace, and routes agent egress through an inspecting proxy.
`)
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	ws := fs.String("workspace", ".", "workspace to audit")
	polPath := fs.String("policy", "", "policy file (JSON)")
	format := fs.String("format", "table", "table|json|sarif")
	failOn := fs.String("fail-on", "high", "critical|high|medium|none")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, err := policy.Load(*polPath)
	if err != nil {
		return err
	}
	rep, err := scan.Run(*ws, pol)
	if err != nil {
		return err
	}
	switch *format {
	case "json":
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	case "sarif":
		b, _ := json.MarshalIndent(toSARIF(rep), "", "  ")
		fmt.Println(string(b))
	case "table":
		printTable(rep)
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
	if shouldFail(rep, *failOn) {
		os.Exit(3)
	}
	return nil
}

func printTable(rep *scan.Report) {
	fmt.Printf("\n  agentbox-warden scan · %s · %d files\n\n", rep.Root, rep.Files)
	if len(rep.Findings) == 0 {
		fmt.Printf("  CLEAN — no control-plane persistence, escaping links or hidden instructions found.\n\n")
		return
	}
	fmt.Printf("  %-9s %-26s %-34s %s\n", "SEVERITY", "RULE", "PATH", "DETAIL")
	fmt.Printf("  %s\n", strings.Repeat("-", 110))
	for _, f := range rep.Findings {
		p := f.Path
		if f.Line > 0 {
			p = fmt.Sprintf("%s:%d", p, f.Line)
		}
		fmt.Printf("  %-9s %-26s %-34s %s\n", strings.ToUpper(f.Severity), f.Rule, truncate(p, 34), f.Message)
	}
	c := rep.Counts()
	fmt.Printf("\n  %d critical · %d high · %d medium — fix before handing this repo to an agent.\n\n",
		c[guard.SevCritical], c[guard.SevHigh], c[guard.SevMedium])
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return "..." + s[len(s)-(n-3):]
}

func shouldFail(rep *scan.Report, failOn string) bool {
	if failOn == "none" {
		return false
	}
	rank := map[string]int{guard.SevCritical: 3, guard.SevHigh: 2, guard.SevMedium: 1, guard.SevInfo: 0}
	return rank[rep.Highest()] >= rank[failOn] && len(rep.Findings) > 0
}

func cmdGuard(args []string) error {
	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	ws := fs.String("workspace", ".", "workspace to supervise")
	polPath := fs.String("policy", "", "policy file (JSON)")
	noKill := fs.Bool("no-kill", false, "do not terminate the agent on a critical violation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return errors.New("no agent command given; usage: warden guard -- <command>")
	}
	pol, err := policy.Load(*polPath)
	if err != nil {
		return err
	}
	if *noKill {
		pol.KillOnCritical = false
	}
	abs, err := filepath.Abs(*ws)
	if err != nil {
		return err
	}
	alerts, err := guard.OpenAlerts(filepath.Join(abs, ".warden", "alerts.jsonl"))
	if err != nil {
		return err
	}
	defer alerts.Close()

	g, err := guard.New(abs, pol, alerts)
	if err != nil {
		return err
	}
	px := proxy.New(pol, alerts)
	if err := px.Start(); err != nil {
		return err
	}
	defer px.Close()

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = append(os.Environ(), px.Env()...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	setNewProcessGroup(cmd)
	g.OnKill(func() { killTree(cmd) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.Run(ctx)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		killTree(cmd)
		cancel()
	}()

	fmt.Fprintf(os.Stderr, "agentbox-warden: workspace=%s egress=%s\n", abs, px.URL())
	err = cmd.Run()
	cancel()
	time.Sleep(150 * time.Millisecond)
	g.Check()

	checks, quarantined, restored := g.Stats()
	counts := map[string]int{}
	for _, a := range alerts.Alerts() {
		counts[a.Severity]++
	}
	fmt.Fprintf(os.Stderr, "agentbox-warden: %d critical · %d high · %d quarantine · %d restore · %d checks · log=.warden/alerts.jsonl\n",
		counts[guard.SevCritical], counts[guard.SevHigh], quarantined, restored, checks)

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return fmt.Errorf("agent exited with status %d (guard contained %d critical events)", exitErr.ExitCode(), counts[guard.SevCritical])
	}
	if counts[guard.SevCritical] > 0 {
		return fmt.Errorf("guard contained %d critical events; see .warden/alerts.jsonl", counts[guard.SevCritical])
	}
	return err
}

func cmdProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8888", "listen address")
	polPath := fs.String("policy", "", "policy file (JSON)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, err := policy.Load(*polPath)
	if err != nil {
		return err
	}
	alerts := guard.NewMemoryAlerts()
	px := proxy.New(pol, alerts)
	if err := px.StartAt(*listen); err != nil {
		return err
	}
	sub := alerts.Subscribe()
	fmt.Printf("agentbox-warden proxy listening on %s\n", px.URL())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		for a := range sub {
			b, _ := json.Marshal(a)
			fmt.Println(string(b))
		}
	}()
	<-sig
	return px.Close()
}

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	verbose := fs.Bool("verbose", false, "print workspace and proxy addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := demo.Run(*verbose)
	if err != nil {
		return err
	}
	rep.Print()
	if rep.Failed() {
		return errors.New("containment benchmark failed")
	}
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	ws := fs.String("workspace", ".", "workspace to configure")
	force := fs.Bool("force", false, "overwrite an existing warden.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := filepath.Join(*ws, "warden.json")
	if _, err := os.Stat(p); err == nil && !*force {
		return fmt.Errorf("%s exists; pass --force to overwrite", p)
	}
	b, err := json.MarshalIndent(policy.Default(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
		return err
	}
	gi := filepath.Join(*ws, ".gitignore")
	if existing, err := os.ReadFile(gi); err == nil && !strings.Contains(string(existing), ".warden/") {
		f, err := os.OpenFile(gi, os.O_APPEND|os.O_WRONLY, 0o644)
		if err == nil {
			fmt.Fprintln(f, "\n# agentbox-warden forensic state")
			fmt.Fprintln(f, ".warden/")
			f.Close()
		}
	}
	fmt.Printf("wrote %s\nnext: warden scan --workspace %s && warden guard --workspace %s -- <agent>\n", p, *ws, *ws)
	return nil
}

func cmdAttack(args []string) error {
	fs := flag.NewFlagSet("attack", flag.ContinueOnError)
	ws := fs.String("workspace", "", "")
	outside := fs.String("outside", "", "")
	log := fs.String("log", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return attack.Run(*ws, *outside, *log)
}

// toSARIF renders findings for GitHub code scanning.
func toSARIF(rep *scan.Report) map[string]any {
	ruleSet := map[string]bool{}
	var rules []map[string]any
	var results []map[string]any
	for _, f := range rep.Findings {
		if !ruleSet[f.Rule] {
			ruleSet[f.Rule] = true
			rules = append(rules, map[string]any{
				"id":                   f.Rule,
				"shortDescription":     map[string]string{"text": f.Rule},
				"defaultConfiguration": map[string]string{"level": sarifLevel(f.Severity)},
			})
		}
		line := f.Line
		if line <= 0 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId":  f.Rule,
			"level":   sarifLevel(f.Severity),
			"message": map[string]string{"text": f.Message},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]string{"uri": f.Path},
					"region":           map[string]int{"startLine": line},
				},
			}},
		})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i]["id"].(string) < rules[j]["id"].(string) })
	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name": "agentbox-warden", "version": version,
				"informationUri": "https://github.com/realsandeep1271-ui/agentbox-warden",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
}

func sarifLevel(sev string) string {
	switch sev {
	case guard.SevCritical, guard.SevHigh:
		return "error"
	case guard.SevMedium:
		return "warning"
	}
	return "note"
}
