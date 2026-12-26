package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVergeUnixController(t *testing.T) {
	// A short, isolated path fits Darwin's sockaddr_un even with a long TMPDIR.
	dir, err := os.MkdirTemp("/tmp", "clatch-controller-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(dir) })
	path := filepath.Join(dir, "fixture.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	active := map[string]bool{"direct": true, "new": true}
	var ids []string
	for i := range 100 {
		id := fmt.Sprintf("old-%d", i)
		ids = append(ids, id)
		active[id] = true
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/proxies":
			fmt.Fprint(w, `{"proxies":{"a":{"type":"Trojan"},"b":{"type":"Direct"}}}`)
		case r.Method == "GET" && r.URL.Path == "/connections":
			var snapshot MihomoConnectionsSnapshot
			for id := range active {
				snapshot.Connections = append(snapshot.Connections, MihomoConnection{ID: id})
			}
			json.NewEncoder(w).Encode(snapshot)
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/connections/old-"):
			delete(active, strings.TrimPrefix(r.URL.Path, "/connections/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected operation %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		}
	})}
	go server.Serve(ln)
	defer server.Close()
	c, pid, err := connectVerge(t.Context(), path, uint32(os.Geteuid()))
	if err != nil || pid != os.Getpid() {
		t.Fatal(pid, err)
	}
	got, err := c.ProxyTypes(t.Context())
	if err != nil || got["a"] != "Trojan" || got["b"] != "Direct" {
		t.Fatal(got, err)
	}
	start := time.Now()
	r := c.CloseAndVerify(t.Context(), ids)
	t.Log("100 targeted requests and one verification", time.Since(start))
	if !r.Verified || r.Closed != 100 || r.Remaining != 0 || r.PostTotalCount != 2 {
		t.Fatal(r)
	}
}
