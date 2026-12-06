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

	env := "V2RAYA_LOG_LEVEL=info\nV2RAYA_TRANSPARENT_HOOK=/usr/local/libexec/clatch-v2raya-hook\n"
	envOut, envChanged := stripV2RayAHookLines(env, "/usr/local/libexec/clatch-v2raya-hook")
	if !envChanged || strings.Contains(envOut, "V2RAYA_TRANSPARENT_HOOK") || !strings.Contains(envOut, "V2RAYA_LOG_LEVEL=info") {
		t.Fatalf("unexpected stripV2RayAHookLines result (changed=%v):\n%s", envChanged, envOut)
	}
	// Must not remove a user-customized third-party hook path.
	custom := "V2RAYA_TRANSPARENT_HOOK=/opt/custom/hook\n"
	if customOut, c := stripV2RayAHookLines(custom, "/usr/local/libexec/clatch-v2raya-hook"); c || customOut != custom {
		t.Fatalf("stripV2RayAHookLines must preserve non-Clatch hook: changed=%v out=%q", c, customOut)
	}
}
