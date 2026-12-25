package handoff

import (
	"net/netip"
	"testing"
)

func TestLinuxCleanerRejectsAnyNonPreviewRequest(t *testing.T) {
	req := CleanupRequest{
		OldSourceIP:      netip.MustParseAddr("192.168.11.123"),
		OnlyDestinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")},
		ProxyProcesses:   []string{"clash"},
	}
	res := (LinuxCleaner{}).InspectAndClean(t.Context(), req)
	if res.SkippedReason != "preview_only" || res.ConntrackClosed != 0 || res.SocketsClosed != 0 {
		t.Fatalf("unsafe mutation request %+v", res)
	}
}
