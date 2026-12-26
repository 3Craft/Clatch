package maccli

import (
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

func TestRecoveryObservedNodes(t *testing.T) {
	data := []byte(`tcp4 0 0 10.0.0.1.50000 1.1.1.1.443 ESTABLISHED 0 0 0 0 mihomo:123
tcp4 0 0 10.0.0.1.50001 8.8.8.8.443 SYN_SENT 0 0 0 0 verge-mihomo:123
tcp4 0 0 10.0.0.1.50000 9.9.9.9.443 SYN_SENT 0 0 0 0 other:123
tcp4 0 0 10.0.0.1.50002 8.8.4.4.443 SYN_SENT 0 0 0 0 mihomo:123
tcp4 0 0 10.0.0.1.50003 1.1.1.1.443 SYN_SENT 0 0 0 0 mihomo:123`)
	got, waiting := observedNodes(data, []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"})
	if waiting || strings.Join(got, ",") != "8.8.8.8,1.1.1.1" {
		t.Fatal(got)
	}
}

func TestRecoveryWaitingIsNotBlocked(t *testing.T) {
	raw := []byte("tcp4 0 0 10.0.0.1.50001 8.8.8.8.443 SYN_SENT 0 0 0 0 mihomo:123")
	got, waiting := observedNodes(raw, []string{"8.8.8.8"})
	if len(got) != 1 || !waiting {
		t.Fatal(got, waiting)
	}
}
