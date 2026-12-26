package ipscore

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

var testSettings = Settings{ExpectedIP: "1.1.1.1", Country: "US", DirectIP: "9.9.9.9"}

func TestSettings(t *testing.T) {
	for _, ip := range []string{"", "127.0.0.1", "::1", "100.64.0.1", "10.0.0.1", "198.18.0.5", "203.0.113.1", "9.9.9.9", "1.2.3.4/32"} {
		s := testSettings
		s.ExpectedIP = ip
		if s.Valid() {
			t.Errorf("accepted exit %q", ip)
		}
	}
	s := testSettings
	s.DirectIP = ""
	if !s.Valid() || !testSettings.Valid() {
		t.Fatal("valid settings rejected")
	}
	s.Country = "USA"
	if s.Valid() {
		t.Fatal("invalid region accepted")
	}
}

func TestProbeUsesSystemRoutes(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
	c := newProbeClient()
	defer c.CloseIdleConnections()
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("probe must not select an HTTP proxy")
	}
	// Intercept the first dial before DNS or any network traffic.
	attempts := make(chan string, 2)
	tr.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
		attempts <- addr
		return nil, net.ErrClosed
	}
	r := lookup(t.Context(), c, testSettings, Keys{}, Result{})
	if len(attempts) != 1 || <-attempts != "ip.fm:443" || r.Checked.IsZero() || r.IP != "" || r.Grade != Unknown {
		t.Fatal("expected a single request to ip.fm and no fallback", r)
	}
}

func TestGrades(t *testing.T) {
	for _, v := range []struct {
		ip, region, kind   string
		abuse, risk, total int
		grade              Grade
	}{
		{"1.1.1.1", "US", "Hosting", 0, 0, 95, Safe},
		{"1.1.1.1", "US", "Residential", 0, 0, 100, Safe},
		{"1.1.1.1", "US", "Hosting", 50, 0, 80, Safe},
		{"1.1.1.1", "US", "Hosting", 50, 7, 79, Warning},
		{"1.1.1.1", "US", "Hosting", 100, 100, 50, Warning},
		{"1.1.1.1", "US", "Tor", 87, 100, 49, Danger},
		{"1.1.1.1", "JP", "Residential", 0, 0, 85, Warning},
		{"8.8.8.8", "US", "Hosting", 0, 0, 65, Warning},
		{"9.9.9.9", "US", "Residential", 0, 0, 70, Danger},
	} {
		r := evaluate(testSettings, Result{IP: v.ip, Country: v.region, Network: v.kind, Abuse: &v.abuse, Risk: &v.risk}, "")
		if r.Coverage != 100 || r.Total() != v.total || r.Grade != v.grade {
			t.Errorf("%+v got %+v", v, r)
		}
	}
}

type responder func(*http.Request) (*http.Response, error)

func (f responder) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestLookup(t *testing.T) {
	calls := 0
	exit := "1.1.1.1"
	proxy := `{"status":"ok","1.1.1.1":{"type":"Hosting","isocode":"US","risk":0}}`
	abuse := `{"data":{"ipAddress":"1.1.1.1","abuseConfidenceScore":0,"countryCode":"US"}}`
	keys := Keys{Abuse: "test", ProxyCheck: "test +"}
	c := &http.Client{Transport: responder(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Scheme != "https" || req.URL.Host != "api.abuseipdb.com" && req.Header.Get("Key") != "" {
			t.Fatal("unexpected credential or scheme")
		}
		var body string
		switch req.URL.Host {
		case "ip.fm":
			body = exit
		case "proxycheck.io":
			if req.URL.Query().Get("key") != keys.ProxyCheck {
				t.Fatal("bad key encoding")
			}
			body = proxy
		case "api.abuseipdb.com":
			if req.Header.Get("Key") != "test" || req.URL.Query().Get("maxAgeInDays") != "90" {
				t.Fatal("bad abuse request")
			}
			body = abuse
		case "ipwho.is":
			body = `{"success":true,"ip":"1.1.1.1","country_code":"US"}`
		default:
			t.Fatal("unexpected service")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	check := func(last Result) Result { return lookup(context.Background(), c, testSettings, keys, last) }
	r := check(Result{})
	if calls != 3 || r.ScoreText() != "95/100" {
		t.Fatal(calls, r)
	}
	r = check(r)
	if calls != 4 || r.Grade != Safe {
		t.Fatal("expected only an exit recheck", r)
	}
	r.Fetched = time.Now().Add(-TTL)
	r = check(r)
	if calls != 7 || r.Coverage != 100 {
		t.Fatal("cache did not expire")
	}
	exit = "IP: 9.9.9.9"
	if d := check(r); calls != 8 || !d.Changed || !d.Direct || d.Grade != Danger || d.Coverage != 0 {
		t.Fatal("direct override", d)
	}
	exit = "198.18.0.1"
	if d := check(r); calls != 9 || d.Grade != Unknown || d.IP != "" {
		t.Fatal("invalid exit forwarded", d)
	}
	exit = "1.1.1.1"
	abuse = strings.Replace(abuse, "US", "JP", 1)
	if d := check(Result{}); !d.Conflict || d.Grade != Unknown {
		t.Fatal("conflicting geo", d)
	}
	keys.Abuse = ""
	proxy = `{"status":"ok","1.1.1.1":{"risk":102,"type":"Residential"}}`
	if d := check(Result{}); d.Country != "US" || d.Risk != nil || d.Abuse != nil || d.ScoreText() != "—" || d.Grade != Unknown {
		t.Fatal("missing data", d)
	}
	proxy = `{"status":"denied","1.1.1.1":{"risk":0,"type":"Residential"}}`
	if d := check(Result{}); d.Risk != nil || d.Coverage != 0 {
		t.Fatal("denied result accepted", d)
	}
}

func TestProbeFailureStopsLookup(t *testing.T) {
	for _, status := range []int{302, 401, 429, 500, 200} {
		count := 0
		c := &http.Client{Transport: responder(func(req *http.Request) (*http.Response, error) {
			count++
			body := "1.1.1.1"
			if status == 200 {
				body += strings.Repeat(" ", 65536)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		r := lookup(context.Background(), c, testSettings, Keys{}, Result{})
		if count != 1 || r.IP != "" || r.Grade != Unknown {
			t.Fatal(status, r)
		}
	}
}

func TestBasicScore(t *testing.T) {
	zero, hundred := 0, 100
	for _, v := range []struct {
		name, ip, region, network string
		risk                      *int
		conflict                  bool
		score                     string
		grade                     Grade
	}{
		{"business", "1.1.1.1", "US", "Business", &zero, false, "97/100", Safe},
		{"mismatched country", "1.1.1.1", "JP", "Business", &zero, false, "76/100", Warning},
		{"changed exit", "8.8.8.8", "US", "Business", &zero, false, "54/100", Warning},
		{"both mismatch", "8.8.8.8", "JP", "Business", &zero, false, "33/100", Danger},
		{"high risk", "1.1.1.1", "US", "Business", &hundred, false, "76/100", Warning},
		{"no risk", "1.1.1.1", "US", "Business", nil, false, "—", Unknown},
		{"no type", "1.1.1.1", "US", "", &zero, false, "—", Unknown},
		{"conflict", "1.1.1.1", "US", "Business", &zero, true, "—", Unknown},
		{"no country", "1.1.1.1", "", "Business", &zero, false, "—", Unknown},
		{"direct override", "9.9.9.9", "", "", nil, false, "—", Danger},
	} {
		t.Run(v.name, func(t *testing.T) {
			r := evaluate(testSettings, Result{IP: v.ip, Country: v.region, Network: v.network, Risk: v.risk, Conflict: v.conflict, AbusePoints: 30}, "")
			weight := 70
			if v.score == "—" {
				weight = 0
			}
			if r.ScoreText() != v.score || r.Coverage != weight || r.Grade != v.grade || r.AbusePoints != 0 {
				t.Fatalf("unexpected score %+v", r)
			}
		})
	}
}

func TestBasicCacheAndKeyedRetry(t *testing.T) {
	var proxyCalls, abuseCalls int
	c := &http.Client{Transport: responder(func(req *http.Request) (*http.Response, error) {
		var body string
		status := 200
		switch req.URL.Host {
		case "ip.fm":
			body = "1.1.1.1"
		case "proxycheck.io":
			proxyCalls++
			body = `{"status":"ok","1.1.1.1":{"type":"Business","isocode":"US","risk":0}}`
		case "api.abuseipdb.com":
			abuseCalls++
			if abuseCalls == 1 {
				status = 429
			}
			body = `{"data":{"ipAddress":"1.1.1.1","abuseConfidenceScore":0,"countryCode":"US"}}`
		default:
			t.Fatal("unexpected host")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	r := lookup(t.Context(), c, testSettings, Keys{}, Result{})
	r = lookup(t.Context(), c, testSettings, Keys{}, r)
	if r.ScoreText() != "97/100" || r.Coverage != 70 || proxyCalls != 1 || abuseCalls != 0 {
		t.Fatal(r, proxyCalls, abuseCalls)
	}
	keys := Keys{Abuse: "fixture"}
	r = lookup(t.Context(), c, testSettings, keys, r)
	if r.ScoreText() != "97/100" || r.Coverage != 70 || abuseCalls != 1 {
		t.Fatal("rate-limited check", r)
	}
	r = lookup(t.Context(), c, testSettings, keys, r)
	if r.ScoreText() != "98/100" || r.Coverage != 100 || abuseCalls != 2 {
		t.Fatal("full score", r)
	}
	r = lookup(t.Context(), c, testSettings, Keys{}, r)
	if r.Coverage != 70 || r.Abuse != nil || r.ScoreText() != "97/100" {
		t.Fatal("stale keyed result", r)
	}
}
