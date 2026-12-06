package diagnostic

import (
	"slices"
	"testing"
)

func TestDiagnosticArgsPingAndTraceroute(t *testing.T) {
	cmd, families, err := diagnosticArgs("ping", "ens18", []string{"-c", "2", "1.1.1.1"})
	if err != nil {
		t.Fatalf("ping failed: %v", err)
	}
	want := []string{"/usr/bin/ping", "-4", "-I", "ens18", "-c", "2", "1.1.1.1"}
	if !slices.Equal(cmd, want) || families != "AF_INET AF_INET6 AF_UNIX AF_NETLINK" {
		t.Fatalf("unexpected ping command: cmd=%v families=%q", cmd, families)
	}

	for _, bad := range []struct {
		iface string
		args  []string
	}{
		{"lo", []string{"1.1.1.1"}},
		{"../eth0", []string{"1.1.1.1"}},
		{"ens18", []string{"-6", "example.com"}},
		{"ens18", []string{"-I", "eth1", "1.1.1.1"}},
		{"ens18", []string{"-m", "128", "1.1.1.1"}},
	} {
		if _, _, err := diagnosticArgs("ping", bad.iface, bad.args); err == nil {
			t.Fatalf("expected ping to reject iface=%q args=%v", bad.iface, bad.args)
		}
	}

	// Traceroute injects --fwmark=128 by default unless explicitly supplied.
	trCmd, trFam, err := diagnosticArgs("traceroute", "ens18", []string{"1.1.1.1"})
	if err != nil || trFam != "AF_INET AF_INET6 AF_UNIX" || !slices.Contains(trCmd, "--fwmark=128") {
		t.Fatalf("unexpected traceroute command: cmd=%v fam=%q err=%v", trCmd, trFam, err)
	}
	trExplicit, _, err := diagnosticArgs("traceroute", "ens18", []string{"--fwmark=64", "1.1.1.1"})
	if err != nil || slices.Contains(trExplicit, "--fwmark=128") {
		t.Fatalf("traceroute should preserve explicit fwmark: %v (err=%v)", trExplicit, err)
	}

	if _, _, err := diagnosticArgs("mtr", "ens18", nil); err == nil {
		t.Fatal("expected unknown diagnostic kind to fail")
	}
	// VLAN subinterface with dot must be accepted consistently with policy.ValidInterface.
	if cmd, _, err := diagnosticArgs("ping", "eth0.100", []string{"1.1.1.1"}); err != nil || !slices.Contains(cmd, "eth0.100") {
		t.Fatalf("expected VLAN interface eth0.100 to be accepted, cmd=%v err=%v", cmd, err)
	}
}
