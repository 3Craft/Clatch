package client

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestCanonicalIPv4(t *testing.T) {
	for input, want := range map[string]string{
		"  192.0.2.7\r\n": "192.0.2.7/32",
		"0.0.0.0/1":       "0.0.0.0/1",
		"198.51.100.0/24": "198.51.100.0/24",
		"255.255.255.255": "255.255.255.255/32",
	} {
		if got, err := CanonicalIPv4(input); err != nil || got != want {
			t.Errorf("canonical(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{
		"", " ", "example.org", "192.0.2", "01.2.3.4", "192.0.2.256", "192.0.2.-1",
		"192.0.2.1/24", "0.0.0.0/0", "192.0.2.1/33", "192.0.2.1//", "192.0.2.1/032",
		"::1", "::ffff:192.0.2.1", "2001:db8::/32", "192.0.2.1\n192.0.2.2",
		"192.0.2.1/32 --help", "192.0.2.1;exit", "$(id)", "192.0.2.1\x00",
	} {
		if got, err := CanonicalIPv4(input); got != "" || !errors.Is(err, ErrInput) {
			t.Errorf("accepted %q as %q (%v)", input, got, err)
		}
	}
}

func TestMinutesBounds(t *testing.T) {
	const maxMinutes = int((1<<63 - 1) / time.Minute)
	for input, want := range map[string]int{" 30 ": 30, "1": 1, strconv.Itoa(maxMinutes): maxMinutes} {
		if n, err := Minutes(input); err != nil || n != want || time.Duration(n)*time.Minute <= 0 {
			t.Errorf("minutes(%q)=%d, %v", input, n, err)
		}
	}
	for _, input := range []string{"", "0", "-1", "1.5", "15m", "1;exit", "1\n1", strconv.Itoa(maxMinutes + 1), "9223372036854775808"} {
		if n, err := Minutes(input); n != 0 || !errors.Is(err, ErrMinutes) {
			t.Errorf("accepted %q as %d (%v)", input, n, err)
		}
	}
}

func TestEditDraftCoverageAndExactRemoval(t *testing.T) {
	const draft = "192.0.2.7\r\n\r\n198.51.100.0/24\r\n192.0.2.7/32"
	for _, tc := range []struct {
		cidr          string
		remove        bool
		want, covered string
		err           error
	}{
		{"198.51.100.20/32", false, draft, "198.51.100.0/24", nil},
		{"192.0.2.7/32", false, draft, "192.0.2.7/32", nil},
		{"198.51.100.20/32", true, draft, "", ErrNotFound},
		{"192.0.2.7/32", true, "198.51.100.0/24", "", nil},
		{"192.0.2.0/24", false, "192.0.2.7\n198.51.100.0/24\n192.0.2.7/32\n192.0.2.0/24", "", nil},
		{"invalid", false, draft, "", ErrInput},
	} {
		got, cover, err := editDraft(draft, tc.cidr, tc.remove)
		if got != tc.want || cover != tc.covered || !errors.Is(err, tc.err) {
			t.Errorf("edit %q (remove=%t): %q, %q, %v", tc.cidr, tc.remove, got, cover, err)
		}
	}
}
