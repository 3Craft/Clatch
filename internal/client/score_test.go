package client_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

func TestScoreUsesLocalProxyAndDiscardsSupersededResult(t *testing.T) {
	// Refuse CONNECT locally. No request can reach the real IP service.
	connections := make(chan string, 4)
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connections <- r.Method + " " + r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer p.Close()
	cfg := client.ScoreSettings{ExpectedIP: "1.1.1.1", Country: "US", Proxy: strings.TrimPrefix(p.URL, "http://")}
	q := make(queue, 2)
	c := client.NewMac(&desktopHost{testHost: &testHost{status: client.Status{State: "healthy"}}}, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	c.ConfigureScore(cfg, client.ScoreKeys{}, true)
	if c.State().Scoring {
		t.Fatal("saving initiated a probe")
	}
	for i := 0; i < 2; i++ {
		c.CheckScore()
		c.CheckScore()
		if !c.State().Scoring || !c.State().Can(client.Pause) {
			t.Fatal("probe locked protection")
		}
		select {
		case got := <-connections:
			if got != "CONNECT ip.fm:443" {
				t.Fatal(got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no local proxy request")
		}
		if i == 0 {
			c.ConfigureScore(cfg, client.ScoreKeys{}, false)
		}
		q.next(t)
		st := c.State()
		if st.Scoring || st.Score.Checked.IsZero() != (i == 0) || st.Score.IP != "" || st.Score.Coverage != 0 {
			t.Fatalf("unexpected result %+v", st.Score)
		}
	}
	if len(connections) != 0 {
		t.Fatal("duplicate requests")
	}
}
