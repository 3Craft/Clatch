package health

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TUNProbeExpectation describes backend-agnostic expectations for verifying
// that probed HTTPS flows traverse the expected TUN device or direct egress.
type TUNProbeExpectation struct {
	Egress     string
	Tunnel     string
	Gateway    netip.Addr
	TUNIPv4    netip.Addr
	BypassMark string
	Direct     []netip.Prefix
}

type Request struct {
	ConfigPath   string
	Resolver     netip.AddrPort
	UseSystemDNS bool
	DirectURL    string
	ProxyURL     string
	Exits        []netip.Addr
	EmptyAAAA    bool
	Marks        bool
	DNSProbes    []DNSProbe
	PrepareTUN   func(configPath string) (*TUNProbeExpectation, error)
}

type dnsCheck struct {
	Domain        string `json:"domain"`
	Kind          uint16 `json:"type"`
	TypeName      string `json:"type_name"`
	Transport     string `json:"transport"`
	Answers       int    `json:"answers"`
	ExpectedEmpty bool   `json:"expected_empty"`
	State         string `json:"state"`
	Error         string `json:"error,omitempty"`
}

type httpCheck struct {
	Domain           string     `json:"domain"`
	Role             string     `json:"role"`
	Status           int        `json:"status"`
	Peer             netip.Addr `json:"peer"`
	Exit             netip.Addr `json:"exit_ip,omitzero"`
	Marks            []uint32   `json:"conntrack_marks,omitempty"`
	ReplyDestination netip.Addr `json:"conntrack_reply_dst,omitzero"`
	State            string     `json:"state"`
	Error            string     `json:"error,omitempty"`
}

type Report struct {
	Time           time.Time      `json:"time"`
	ConfigPath     string         `json:"config,omitempty"`
	Resolver       netip.AddrPort `json:"resolver,omitzero"`
	ExpectedExits  []netip.Addr   `json:"expected_exits,omitempty"`
	DNS            []dnsCheck     `json:"dns"`
	HTTP           []httpCheck    `json:"http"`
	ConntrackError string         `json:"conntrack_error,omitempty"`
	Error          string         `json:"error,omitempty"`
	Passed         bool           `json:"passed"`
}

func Check(ctx context.Context, request Request) (Report, error) {
	if request.DirectURL == "" {
		request.DirectURL = DefaultDirectURL
	}
	if request.ProxyURL == "" {
		request.ProxyURL = DefaultProxyURL
	}
	report := Report{Time: time.Now().UTC(), ConfigPath: request.ConfigPath,
		Resolver: request.Resolver, ExpectedExits: request.Exits}
	var firstErr error
	var tunExpectation *TUNProbeExpectation
	if request.Marks && request.PrepareTUN != nil {
		var err error
		tunExpectation, err = request.PrepareTUN(request.ConfigPath)
		if err != nil {
			report.ConntrackError = err.Error()
			firstErr = fmt.Errorf("prepare conntrack check: %w", err)
			request.Marks = false
		}
	}

	dnsTargets := request.DNSProbes
	if len(dnsTargets) == 0 {
		dnsTargets = DefaultDNSProbes()
	}
	if !request.UseSystemDNS || request.Resolver.IsValid() {
		for _, probe := range dnsTargets {
			kind := dnsmessage.TypeA
			typeName := "A"
			if strings.EqualFold(probe.Type, "AAAA") {
				kind = dnsmessage.TypeAAAA
				typeName = "AAAA"
			}
			for _, transport := range []string{"udp", "tcp"} {
				empty := request.EmptyAAAA && kind == dnsmessage.TypeAAAA
				report.DNS = append(report.DNS, dnsCheck{
					Domain: probe.Domain, Kind: uint16(kind), TypeName: typeName, Transport: transport, ExpectedEmpty: empty,
				})
			}
		}
	}
	probes := []struct {
		url  string
		role string
		mark uint32
	}{{request.DirectURL, "direct", 0}, {request.ProxyURL, "proxy", 64}}
	report.HTTP = make([]httpCheck, len(probes))
	const missingDNS = "no DNS endpoint configured; set dns in health.json or pass --dns"
	dnsErrs := make([]error, len(report.DNS))
	httpErrs := make([]error, len(report.HTTP))
	var group sync.WaitGroup
	for i := range report.DNS {
		check := &report.DNS[i]
		if !request.Resolver.IsValid() {
			check.State, check.Error = "skipped", missingDNS
			dnsErrs[i] = errors.New(missingDNS)
			continue
		}
		idx := i
		group.Go(func() {
			answers, err := DNS(ctx, request.Resolver, check.Transport+"4", check.Domain, dnsmessage.Type(check.Kind), check.ExpectedEmpty)
			check.Answers = answers
			check.State, check.Error = checkResult(err)
			dnsErrs[idx] = err
		})
	}
	for i, probe := range probes {
		switch {
		case !request.Resolver.IsValid() && !request.UseSystemDNS:
			report.HTTP[i] = httpCheck{Role: probe.role, State: "skipped", Error: missingDNS}
			httpErrs[i] = errors.New(missingDNS)
		case probe.role == "proxy" && len(request.Exits) == 0 && !request.UseSystemDNS:
			const missingExit = "no expected proxy exit configured; set expected_exits in health.json or pass --expected-exit"
			report.HTTP[i] = httpCheck{Role: probe.role, State: "skipped", Error: missingExit}
			httpErrs[i] = errors.New(missingExit)
		default:
			idx := i
			p := probe
			group.Go(func() {
				result, err := inspectHTTP(ctx, request, p.url, p.role, p.mark, tunExpectation)
				result.State, result.Error = checkResult(err)
				report.HTTP[idx] = result
				httpErrs[idx] = err
			})
		}
	}
	group.Wait()
	for i, check := range report.DNS {
		if firstErr == nil && check.Error != "" {
			if dnsErrs[i] != nil {
				firstErr = fmt.Errorf("DNS %s %s over %s: %w", check.Domain, dnsmessage.Type(check.Kind), check.Transport, dnsErrs[i])
			} else {
				firstErr = fmt.Errorf("DNS %s %s over %s: %s", check.Domain, dnsmessage.Type(check.Kind), check.Transport, check.Error)
			}
		}
	}
	for i, check := range report.HTTP {
		if firstErr == nil && check.Error != "" {
			if httpErrs[i] != nil {
				firstErr = fmt.Errorf("%s application probe: %w", check.Role, httpErrs[i])
			} else {
				firstErr = fmt.Errorf("%s application probe: %s", check.Role, check.Error)
			}
		}
	}
	report.Passed = firstErr == nil
	if firstErr != nil {
		report.Error = firstErr.Error()
		return report, firstErr
	}
	return report, nil
}

func checkResult(err error) (string, string) {
	if err != nil {
		return "failed", err.Error()
	}
	return "passed", ""
}

func inspectHTTP(ctx context.Context, request Request, targetURL, role string, mark uint32, tunCheck *TUNProbeExpectation) (httpCheck, error) {
	check := httpCheck{Role: role}
	var dialer net.Dialer
	if request.Resolver.IsValid() {
		dialer.Resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, transport, _ string) (net.Conn, error) {
				var resolverDialer net.Dialer
				return resolverDialer.DialContext(ctx, transport, request.Resolver.String())
			},
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.Proxy = nil
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	transport.Protocols.SetHTTP2(true)
	transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", address)
	}
	client := &http.Client{Transport: transport, Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var local, remote netip.AddrPort
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if tcpLocal, ok := info.Conn.LocalAddr().(*net.TCPAddr); ok {
			local = tcpLocal.AddrPort()
		}
		if tcpRemote, ok := info.Conn.RemoteAddr().(*net.TCPAddr); ok {
			remote = tcpRemote.AddrPort()
		}
	}})
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return check, err
	}
	check.Domain = httpRequest.URL.Hostname()
	response, err := client.Do(httpRequest)
	if err != nil {
		return check, err
	}
	defer response.Body.Close()
	check.Status, check.Peer = response.StatusCode, remote.Addr().Unmap()
	if response.StatusCode != http.StatusOK || !remote.IsValid() {
		return check, fmt.Errorf("unexpected HTTP status %d or missing peer", response.StatusCode)
	}
	var exitErr error
	if role == "proxy" {
		body, err := io.ReadAll(io.LimitReader(response.Body, 128*1024))
		if err != nil {
			return check, err
		}
		check.Exit = ParseExit(string(body))
		if len(request.Exits) > 0 && !slices.Contains(request.Exits, check.Exit) {
			exitErr = fmt.Errorf("exit address %s is outside the expected list", check.Exit)
		} else if len(request.Exits) == 0 && !check.Exit.IsValid() {
			exitErr = fmt.Errorf("proxy probe did not return a valid exit IP")
		}
	}
	if tunCheck != nil {
		err = tunCheck.verify(&check, local, remote)
	} else if request.Marks {
		check.Marks, err = inspectMarks(local, remote, mark)
	}
	return check, errors.Join(exitErr, err)
}

var legacyExit = regexp.MustCompile(`\bIP:\s*([0-9.]+)`)

// ParseExit reads a plain IP or the legacy IP probe response.
func ParseExit(body string) netip.Addr {
	if address, err := netip.ParseAddr(strings.TrimSpace(body)); err == nil {
		return address.Unmap()
	}
	if match := legacyExit.FindStringSubmatch(body); match != nil {
		address, _ := netip.ParseAddr(match[1])
		return address
	}
	return netip.Addr{}
}
