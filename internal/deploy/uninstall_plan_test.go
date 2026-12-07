package deploy

import (
	"strings"
	"testing"
)

func TestUninstallLineStrippers(t *testing.T) {
	iface := "auto eth0\niface eth0 inet static\n    pre-up /usr/local/sbin/clatch guard ensure /etc/clatch/config.json eth0\n    address 192.0.2.10/24\n"
	out, changed := stripClatchPreUpLines(iface)
	if !changed || strings.Contains(out, "clatch guard ensure") || !strings.Contains(out, "address 192.0.2.10/24") {
		t.Fatalf("unexpected stripClatchPreUpLines result (changed=%v):\n%s", changed, out)
	}
	if _, changedAgain := stripClatchPreUpLines(out); changedAgain {
		t.Fatal("stripClatchPreUpLines should be idempotent")
	}
}
