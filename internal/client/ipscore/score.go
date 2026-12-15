// Package ipscore evaluates the egress observed by an opt-in HTTPS probe.
package ipscore

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const TTL = 10 * time.Minute

type Settings struct {
	ExpectedIP, Country, DirectIP, Proxy string
}

func (s Settings) Valid() bool {
	if !public(s.ExpectedIP) || !country(s.Country) || s.DirectIP != "" && (!public(s.DirectIP) || s.DirectIP == s.ExpectedIP) {
		return false
	}
	if s.Proxy == "TUN" {
		return true
	}
	endpoint, err := netip.ParseAddrPort(s.Proxy)
	return err == nil && endpoint.Addr().IsLoopback() && endpoint.Addr().Zone() == "" && endpoint.Port() != 0
}

func public(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, subnet := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(subnet).Contains(ip) {
			return false
		}
	}
	return true
}

func country(code string) bool {
	return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

type Grade uint8

const (
	Unknown Grade = iota
	Safe
	Warning
	Danger
)

type Result struct {
	IP, Country, Network, ASN                                       string
	Abuse, Risk                                                     *int
	Checked, Fetched                                                time.Time
	Grade                                                           Grade
	Coverage                                                        int // Percentage of the 100-point rubric supported by this result.
	Unexpected, WrongCountry, Direct, Changed, Conflict             bool
	IPPoints, CountryPoints, AbusePoints, RiskPoints, NetworkPoints int
}

// Earned is the unscaled sum of the checks included in the score.
func (r Result) Earned() int {
	if r.Coverage == 0 {
		return 0
	}
	return r.IPPoints + r.CountryPoints + r.AbusePoints + r.RiskPoints + r.NetworkPoints
}

func (r Result) Total() int {
	if r.Coverage == 0 {
		return 0
	}
	return (r.Earned()*100 + r.Coverage/2) / r.Coverage
}

func validScore(n *int) bool { return n != nil && *n >= 0 && *n <= 100 }

func networkPoints(kind string) int {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "residential", "wireless", "mobile", "fixed line isp", "mobile isp", "fixed line isp/mobile isp":
		return 10
	case "business", "corporate", "commercial", "education", "government", "organization", "university":
		return 8
	case "hosting", "datacenter", "hosting/datacenter", "data center/web hosting/transit":
		return 5
	case "vpn", "proxy", "tor", "public proxy", "web proxy", "search engine spider":
		return 0
	default:
		return -1
	}
}

func evaluate(s Settings, r Result, last string) Result {
	r.Coverage, r.IPPoints, r.CountryPoints, r.AbusePoints, r.RiskPoints = 0, 0, 0, 0, 0
	r.Changed = last != "" && r.IP != "" && last != r.IP
	r.Unexpected = r.IP != "" && r.IP != s.ExpectedIP
	r.Direct = r.Unexpected && r.IP == s.DirectIP
	r.WrongCountry = country(r.Country) && r.Country != s.Country
	r.NetworkPoints = networkPoints(r.Network)
	r.Grade = Unknown
	// A basic score still needs all four independent baseline checks.
	// Do not award a high score from the exit address and country alone.
	if public(r.IP) && country(r.Country) && !r.Conflict && validScore(r.Risk) && r.NetworkPoints >= 0 {
		r.Coverage = 70
		if !r.Unexpected {
			r.IPPoints = 30
		}
		if !r.WrongCountry {
			r.CountryPoints = 15
		}
		if validScore(r.Abuse) {
			r.Coverage = 100
			r.AbusePoints = (30*(100-*r.Abuse) + 50) / 100
		}
		r.RiskPoints = (15*(100-*r.Risk) + 50) / 100
		switch {
		case r.Total() < 50:
			r.Grade = Danger
		case r.Total() < 80 || r.Unexpected || r.WrongCountry:
			r.Grade = Warning
		default:
			r.Grade = Safe
		}
	}
	// A known direct address is actionable even when reputation vendors failed.
	if r.Direct {
		r.Grade = Danger
	}
	return r
}

func (r Result) ScoreText() string {
	if r.Coverage == 0 {
		return "—"
	}
	return strconv.Itoa(r.Total()) + "/100"
}
