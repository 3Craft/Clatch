package maccli

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"clatch-gateway/internal/client"
)

func TestVergeDNSPreview(t *testing.T) {
	const reply = `{"Status":0,"Question":[{"Name":"NODE.example.","Qtype":1,"Qclass":1}],"Answer":[{"type":1,"data":"8.8.4.4"}]}`
	transport := func(status int, body string) geoIPTransport {
		return func(req *http.Request) (*http.Response, error) {
			if req.Method != "GET" || req.URL.String() != "http://localhost/dns/query?name=node.example&type=A" {
				t.Fatalf("unexpected request %v", req.URL)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
	}
	h := readerStub(t, []byte(noConfig), "status")
	h.lookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return vergeDNS(ctx, transport(200, reply), strings.TrimSuffix(name, "."))
	}
	got, err := h.Setup(t.Context(), client.PlanInstall, client.InstallInput{Servers: "node.example"})
	if err != nil || !strings.Contains(got.Summary, "8.8.4.4/32") {
		t.Fatalf("preview: %v, %v", got, err)
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{302, reply},
		{200, strings.Replace(reply, "NODE.", "other.", 1)},
		{200, strings.Replace(reply, "8.8.4.4", "198.18.0.9", 1)},
		{200, strings.Replace(reply, "8.8.4.4", "10.0.0.1", 1)},
		{200, strings.Replace(reply, "8.8.4.4", "::1", 1)},
		{200, strings.Replace(reply, `"Status":0`, `"Status":3`, 1)},
		{200, strings.Replace(reply, `"Answer":[`, `"Answer":[{"type":1,"data":"127.0.0.1"},`, 1)},
		{200, reply + strings.Repeat(" ", 32<<10)},
		{200, "{}"},
	} {
		if ips, err := vergeDNS(t.Context(), transport(tc.status, tc.body), "node.example"); err == nil || len(ips) != 0 {
			t.Fatalf("accepted unsafe DNS reply: %v", ips)
		}
	}
}
