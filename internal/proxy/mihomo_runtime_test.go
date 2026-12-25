package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"clatch-gateway/internal/policy"
)

func TestAttributeMihomoConnectionsNeverGuessesWithoutEvidence(t *testing.T) {
	protected := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")}
	conns := []MihomoConnection{
		{
			ID: "c-proxied-no-evidence",
			Metadata: MihomoConnectionMetadata{
				Network:       "tcp",
				SourceIP:      "192.168.100.50",
				DestinationIP: "1.1.1.1",
				Host:          "example.com",
			},
			Chains: []string{"ProxyNodeA", "Auto"},
		},
		{
			ID: "c-corp-intranet",
			Metadata: MihomoConnectionMetadata{
				Network:       "tcp",
				SourceIP:      "192.168.100.50",
				DestinationIP: "192.168.0.12",
			},
			Chains: []string{"DIRECT"},
		},
	}

	res := AttributeMihomoConnections(conns, AttributionRequest{
		OldDevice:         "eth2",
		OldSourceIP:       netip.MustParseAddr("192.168.11.2"),
		ProtectedPrefixes: protected,
	})
	if res.EvidenceAvailable {
		t.Fatalf("expected EvidenceAvailable=false when Mihomo omits outbound interface/src IP")
	}
	if len(res.MatchedIDs) != 0 {
		t.Fatalf("must not guess connections without egress evidence, got %v", res.MatchedIDs)
	}
	if res.ProtectedSkipped != 1 || res.UnattributableCount != 1 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if res.SkipReason != "mihomo_attribution_unavailable" {
		t.Fatalf("unexpected skip reason: %q", res.SkipReason)
	}
}

func TestAttributeMihomoConnectionsWithExplicitEvidence(t *testing.T) {
	protected := []netip.Prefix{netip.MustParsePrefix("10.0.99.0/24")}
	conns := []MihomoConnection{
		{
			ID: "c-old-by-dev",
			Metadata: MihomoConnectionMetadata{
				DestinationIP:     "93.184.216.34",
				OutboundInterface: "eth2",
			},
		},
		{
			ID: "c-old-by-ip",
			Metadata: MihomoConnectionMetadata{
				DestinationIP:    "93.184.216.35",
				OutboundSourceIP: "192.168.11.10",
			},
		},
		{
			ID: "c-new-uplink",
			Metadata: MihomoConnectionMetadata{
				DestinationIP:     "93.184.216.36",
				OutboundInterface: "eth0",
				OutboundSourceIP:  "192.168.6.20",
			},
		},
		{
			ID: "c-protected-even-if-old",
			Metadata: MihomoConnectionMetadata{
				DestinationIP:     "10.0.99.5",
				OutboundInterface: "eth2",
			},
		},
		{
			ID: "c-ambiguous",
			Metadata: MihomoConnectionMetadata{
				DestinationIP: "93.184.216.37",
			},
		},
	}

	res := AttributeMihomoConnections(conns, AttributionRequest{
		OldDevice:         "eth2",
		OldSourceIP:       netip.MustParseAddr("192.168.11.10"),
		ProtectedPrefixes: protected,
	})
	if !res.EvidenceAvailable {
		t.Fatal("expected EvidenceAvailable=true")
	}
	if len(res.MatchedIDs) != 2 || res.MatchedIDs[0] != "c-old-by-dev" || res.MatchedIDs[1] != "c-old-by-ip" {
		t.Fatalf("unexpected matched IDs: %v", res.MatchedIDs)
	}
	if res.ProtectedSkipped != 1 || res.OtherUplinkCount != 1 || res.UnattributableCount != 1 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if res.SkipReason != "partial_mihomo_attribution" {
		t.Fatalf("unexpected skip reason: %q", res.SkipReason)
	}
}

// Windows cannot represent a private POSIX 0600 file via os.Chmod. Keep the
// production loader fail-closed and exercise HTTP authorization with a fixture.
func useWindowsMihomoTestToken(client *MihomoRuntimeClient, secret string) {
	if runtime.GOOS == "windows" {
		client.loadSecret = func(context.Context) (string, error) { return secret, nil }
	}
}

func TestMihomoRuntimeClientCloseAndVerify(t *testing.T) {
	const testSecret = "super-secret-token-never-log"
	secretFile := filepath.Join(t.TempDir(), "mihomo.secret")
	if err := os.WriteFile(secretFile, []byte(testSecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	active := map[string]MihomoConnection{
		"id-1": {ID: "id-1"},
		"id-2": {ID: "id-2"}, // stays stubbornly present even after DELETE 204
		"id-3": {ID: "id-3"}, // unrelated new-uplink connection
	}
	var bulkDeleteCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_ = json.NewEncoder(w).Encode(MihomoVersion{Meta: true, Version: "alpha-test"})
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			mu.Lock()
			list := make([]MihomoConnection, 0, len(active))
			for _, c := range active {
				list = append(list, c)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(MihomoConnectionsSnapshot{Connections: list})
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			bulkDeleteCalled.Store(true)
			w.WriteHeader(http.StatusForbidden)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			id := strings.TrimPrefix(r.URL.Path, "/connections/")
			mu.Lock()
			defer mu.Unlock()
			if _, ok := active[id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if id == "id-1" {
				delete(active, id)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewMihomoRuntimeClient(policy.ExternalMihomoConfig{
		Controller: srv.URL,
		SecretFile: secretFile,
		TimeoutMS:  1000,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("NewMihomoRuntimeClient failed: %v", err)
	}

	useWindowsMihomoTestToken(client, testSecret)
	ver, err := client.Version(context.Background())
	if err != nil || !ver.Meta || ver.Version != "alpha-test" {
		t.Fatalf("Version = (%+v, %v)", ver, err)
	}

	rep := client.CloseAndVerify(context.Background(), []string{"id-1", "id-2", "id-gone"})
	if bulkDeleteCalled.Load() {
		t.Fatal("client must never invoke bulk DELETE /connections")
	}
	if !rep.Verified || rep.Requested != 3 || rep.Closed != 1 || rep.AlreadyGone != 1 || rep.Remaining != 1 || rep.PostTotalCount != 2 {
		t.Fatalf("unexpected close report: %+v", rep)
	}
}

func TestMihomoRuntimeClientAuthFailureAndSecretSecurity(t *testing.T) {
	const rawSecret = "do-not-expose-me-123"
	dir := t.TempDir()

	worldReadable := filepath.Join(dir, "world.secret")
	if err := os.WriteFile(worldReadable, []byte(rawSecret), 0644); err != nil {
		t.Fatal(err)
	}
	// Ensure exact mode regardless of umask.
	_ = os.Chmod(worldReadable, 0644)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	badClient, err := NewMihomoRuntimeClient(policy.ExternalMihomoConfig{
		Controller: srv.URL,
		SecretFile: worldReadable,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badClient.Version(context.Background()); err == nil {
		t.Fatal("expected world-readable secret file to be rejected")
	} else if strings.Contains(err.Error(), rawSecret) {
		t.Fatalf("error leaked secret: %v", err)
	}

	goodSecret := filepath.Join(dir, "ok.secret")
	if err := os.WriteFile(goodSecret, []byte(rawSecret), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := NewMihomoRuntimeClient(policy.ExternalMihomoConfig{
		Controller: srv.URL,
		SecretFile: goodSecret,
		MaxRetries: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	useWindowsMihomoTestToken(client, rawSecret)
	_, err = client.Version(context.Background())
	var apiErr *MihomoAPIError
	if !errors.As(err, &apiErr) || apiErr.Kind != MihomoErrAuthFailed {
		t.Fatalf("expected auth_failed error, got %v", err)
	}
	if strings.Contains(err.Error(), rawSecret) {
		t.Fatalf("auth error leaked secret: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("auth failure must not be retried, got %d requests", hits.Load())
	}
}

func TestMihomoRuntimeClientTimeoutRetryAndLoopbackGuard(t *testing.T) {
	if _, err := NewMihomoRuntimeClient(policy.ExternalMihomoConfig{Controller: "192.168.100.1:9090"}); err == nil {
		t.Fatal("expected non-loopback controller to be rejected")
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			time.Sleep(350 * time.Millisecond)
		}
		_ = json.NewEncoder(w).Encode(MihomoVersion{Meta: true, Version: "recovered"})
	}))
	defer srv.Close()

	client, err := NewMihomoRuntimeClient(policy.ExternalMihomoConfig{
		Controller: srv.URL,
		TimeoutMS:  200,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ver, err := client.Version(context.Background())
	if err != nil || ver.Version != "recovered" || hits.Load() != 2 {
		t.Fatalf("expected retry recovery on transient timeout, got ver=%+v err=%v hits=%d", ver, err, hits.Load())
	}
}

func TestMihomoNoRedirectsOrAmbiguousIDs(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/connections/test-1" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		http.Redirect(w, r, "/connections", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	client, err := NewMihomoRuntimeClient(policy.ExternalMihomoConfig{Controller: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", ".", "..", "%2F", "a/b", "test-1"} {
		if closed, err := client.CloseConnection(t.Context(), id); closed || err == nil {
			t.Fatalf("unexpected close for %q", id)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("expected only one scoped request, got %d", hits.Load())
	}
}

func TestMihomoIgnoresContradictoryAndAmbiguousAttribution(t *testing.T) {
	conns := []MihomoConnection{
		{ID: "inbound", Metadata: MihomoConnectionMetadata{InterfaceName: "eth2"}},
		{ID: "conflict", Metadata: MihomoConnectionMetadata{OutboundInterface: "eth2", OutboundSourceIP: "192.168.1.2"}},
	}
	res := AttributeMihomoConnections(conns, AttributionRequest{OldDevice: "eth2", OldSourceIP: netip.MustParseAddr("192.168.11.2")})
	if len(res.MatchedIDs) != 0 || res.UnattributableCount != 2 {
		t.Fatalf("ambiguous sessions matched %+v", res)
	}
}
