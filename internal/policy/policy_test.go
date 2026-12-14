package policy

import "testing"

func TestDefaultProtectsControlPlane(t *testing.T) {
	p := Default()
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	protected := []string{
		".git/hooks/post-checkout",
		".git/config",
		".claude/settings.json",
		".cursor/mcp.json",
		".vscode/tasks.json",
		".mcp.json",
		".env",
		"services/api/.env.local",
		"certs/server.pem",
		"home/id_rsa",
	}
	for _, rel := range protected {
		if !p.IsProtected(rel) {
			t.Errorf("%q should be protected", rel)
		}
	}
	allowed := []string{"README.md", "src/main.go", "package.json", ".gitignore"}
	for _, rel := range allowed {
		if p.IsProtected(rel) {
			t.Errorf("%q should not be protected", rel)
		}
	}
}

func TestHostMatching(t *testing.T) {
	p := Default()
	if !p.HostTrusted("api.anthropic.com") {
		t.Error("anthropic should be trusted")
	}
	if !p.HostTrusted("upload.github.com") {
		t.Error("github subdomain should inherit trust")
	}
	if p.HostTrusted("exfil.example.invalid") {
		t.Error("unknown host must not be trusted")
	}
}

func TestGlobDoubleStar(t *testing.T) {
	re, err := globToRegexp("**/.env")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{".env", "a/.env", "a/b/.env"} {
		if !re.MatchString(s) {
			t.Errorf("%q should match **/.env", s)
		}
	}
}
