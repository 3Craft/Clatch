package maccli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRecoveryPrivilegedCommands(t *testing.T) {
	for _, a := range []string{"follow", "unfollow"} {
		for _, host := range []string{"-x.example", "x.example;id", "foo.example\n", "hello.example/32", "*.example"} {
			if _, err := (request{action: a, cidr: host}).command(); err == nil {
				t.Fatal(host)
			}
		}
		cmd, err := (request{action: a, cidr: "vpn.example.org"}).command()
		if err != nil || cmd != `exec "$cli" whitelist `+a+" vpn.example.org --apply --json" {
			t.Fatal(cmd, err)
		}
	}
	cmd, err := (request{action: "repair-rules"}).command()
	if err != nil || !strings.Contains(cmd, "reload") || strings.Contains(cmd, "pause") || strings.Contains(cmd, "resume") {
		t.Fatal(cmd, err)
	}
}

func TestProcessClashConfigPaths(t *testing.T) {
	ps := []byte(strings.Join([]string{
		`/usr/bin/python3 -m http.server -f /tmp/ignored.yaml`,
		`/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -d /Users/alice/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev -f /Users/alice/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml -ext-ctl-unix /tmp/verge.sock`,
		`/opt/homebrew/bin/mihomo -d=/Users/alice/.config/mihomo`,
		`/usr/local/bin/clash-meta --config=/Users/alice/custom/my config.yaml`,
	}, "\n"))
	got := processClashConfigPaths(ps)
	for _, want := range []string{
		`/Users/alice/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml`,
		`/Users/alice/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/config.yaml`,
		`/Users/alice/.config/mihomo/config.yaml`,
		`/Users/alice/custom/my config.yaml`,
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
	if slices.Contains(got, `/tmp/ignored.yaml`) {
		t.Fatalf("non-clash process should be ignored: %v", got)
	}
}

func TestExtractNodesFromPaths(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "clash-verge.yaml")
	content := "proxies:\n  - name: a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n  - name: b\n    type: trojan\n    server: node.example.org\n    port: 443\n"
	if err := os.WriteFile(cfg, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	nodes := extractNodesFromPaths([]string{cfg, cfg, filepath.Join(dir, "missing.yaml")})
	if !slices.Equal(nodes, []string{"1.1.1.1", "node.example.org"}) {
		t.Fatalf("unexpected nodes: %v", nodes)
	}
}
