package maccli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// A new Clash Verge installation answers even its own server names with
// Fake-IP. Only retry that specific case, on the current user's service
// socket. Never read controller credentials or contact a TCP controller.
func setupLookup(ctx context.Context, network, name string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, network, name)
	if err != nil || len(ips) == 0 || len(ips) > 8 {
		return ips, err
	}
	for _, ip := range ips {
		if !geoip.FakeIPPool.Contains(ip.Unmap()) {
			return ips, nil
		}
	}
	path := "/var/run/clash-verge-service/users/" + strconv.Itoa(os.Getuid()) + "/verge-mihomo.sock"
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "unix", path)
		if err != nil {
			return nil, err
		}
		if !peerIs(conn.(*net.UnixConn), 0) {
			conn.Close()
			return nil, errVergeDNS
		}
		return conn, nil
	}}
	return vergeDNS(ctx, tr, strings.TrimSuffix(name, "."))
}

var errVergeDNS = errors.New("no verified Clash Verge DNS answer")

// RoundTrip performs exactly one local request, without following redirects.
// ResolveNode checks the returned set again before it can enter a preview.
func vergeDNS(ctx context.Context, tr http.RoundTripper, host string) ([]netip.Addr, error) {
	if !policy.ValidNodeDomain(host) {
		return nil, errVergeDNS
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/dns/query?name="+host+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errVergeDNS
	}
	var r struct {
		Status   *int
		Question []struct {
			Name          string
			Qtype, Qclass int
		}
		Answer []struct {
			Type int
			Data string
		}
	}
	const limit = 32 << 10
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(b) > limit || json.Unmarshal(b, &r) != nil || r.Status == nil || *r.Status != 0 || len(r.Question) != 1 {
		return nil, errVergeDNS
	}
	q := r.Question[0]
	if q.Qtype != 1 || q.Qclass != 1 || !strings.EqualFold(q.Name, host+".") {
		return nil, errVergeDNS
	}
	var ips []netip.Addr
	for _, a := range r.Answer {
		if a.Type != 1 {
			continue
		}
		ip, err := netip.ParseAddr(a.Data)
		if err != nil || !policy.PublicNodeIP(ip) || len(ips) >= 8 {
			return nil, errVergeDNS
		}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return nil, errVergeDNS
	}
	return ips, nil
}

// Require both a live matching interface and the accepted FlClash profile.
// The selector identifies a tunnel, never a direct destination.
func detectFlClashTUN() (bool, error) {
	list, err := system.ListUTUNInterfaces([]netip.Prefix{netip.MustParsePrefix(flClashSelector)})
	if err != nil {
		return false, client.ErrSetupTUN
	}
	matches := 0
	for _, dev := range list {
		if dev.Matched {
			matches++
		}
	}
	if matches == 0 {
		return false, nil
	}
	base, err := os.UserConfigDir()
	if matches != 1 || err != nil || !client.FlClashTUNEnabled(filepath.Join(base, "com.follow.clash")) {
		return false, client.ErrSetupTUN
	}
	return true, nil
}
