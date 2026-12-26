package proxy

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const validReconnect = `{"primary":"eth2","backup":"eth0","executable":"/opt/openclash/clash_meta","endpoints":["203.0.113.1:443"],"failback_ms":1500}`

func TestReconnectValidation(t *testing.T) {
	cfg, err := ParseReconnectConfig(strings.NewReader(validReconnect))
	if err != nil || cfg.FailbackMS != 1500 {
		t.Fatal(cfg, err)
	}
	for _, v := range []string{"10.0.0.1:80", "192.168.1.1:443", "0.0.0.0:443", "0.1.2.3:443", "224.0.0.1:443", "240.0.0.1:443", "127.0.0.1:999", "100.64.0.1:443", "198.18.0.1:80", "169.254.1.1:443", "host.invalid:443", "[::1]:80", "203.0.113.1:0", "203.0.113.1/24", `203.0.113.1:443","203.0.113.1:443`} {
		if _, err := ParseReconnectConfig(strings.NewReader(strings.Replace(validReconnect, "203.0.113.1:443", v, 1))); err == nil {
			t.Errorf("accepted endpoint %q", v)
		}
	}
	for _, bad := range []string{validReconnect + "{}", strings.Replace(validReconnect, "eth0", "eth2", 1), strings.Replace(validReconnect, "eth0", "lo", 1), strings.Replace(validReconnect, "/opt/openclash/clash_meta", "/bin/sh", 1), strings.Replace(validReconnect, "/opt/openclash/clash_meta", "C:/clash_meta", 1), strings.Replace(validReconnect, "1500", "-1", 1), strings.Replace(validReconnect, "1500", "60001", 1), strings.Replace(validReconnect, "failback_ms", "unknown", 1), strings.Replace(validReconnect, `"203.0.113.1:443"`, "", 1), strings.Replace(validReconnect, `"failback_ms":1500`, `"debounce_ms":-1,"failback_ms":1500`, 1), strings.Replace(validReconnect, `"failback_ms":1500`, `"debounce_ms":5001,"failback_ms":1500`, 1)} {
		if _, err := ParseReconnectConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	withDebounce, err := ParseReconnectConfig(strings.NewReader(strings.Replace(validReconnect, `"failback_ms":1500`, `"debounce_ms":25,"failback_ms":1500`, 1)))
	if err != nil || withDebounce.EffectiveDebounce() != 25*time.Millisecond {
		t.Fatalf("unexpected debounce config: %+v err=%v", withDebounce, err)
	}
}

func TestReconnectExactScope(t *testing.T) {
	cfg, _ := ParseReconnectConfig(strings.NewReader(validReconnect))
	old := netip.MustParseAddr("192.168.11.123")
	other := netip.MustParseAddr("192.168.1.192")
	for _, tt := range []struct {
		src  netip.Addr
		peer string
		want bool
	}{
		{old, "203.0.113.1:443", true}, {other, "203.0.113.1:443", false}, {old, "203.0.113.1:80", false}, {old, "203.0.113.2:443", false}, {old, "192.168.1.1:443", false},
	} {
		if got := cfg.matches(old, tt.src, netip.MustParseAddrPort(tt.peer)); got != tt.want {
			t.Errorf("unexpected scope %v", tt)
		}
	}
}

func TestReconnectTransitions(t *testing.T) {
	cfg, _ := ParseReconnectConfig(strings.NewReader(validReconnect))
	a := uplink{"eth2", 9, netip.MustParseAddr("192.168.11.123")}
	b := uplink{"eth0", 2, netip.MustParseAddr("192.168.1.192")}
	next := uplink{"eth2", 10, netip.MustParseAddr("192.168.11.124")}
	var state tracker
	for _, tt := range []struct {
		ms   int
		path uplink
		old  uplink
	}{
		{0, a, uplink{}}, {125, b, uplink{}}, {180, a, uplink{}}, {220, uplink{}, uplink{}},
		{300, b, uplink{}}, {425, b, a}, {550, b, uplink{}},
		{675, a, uplink{}}, {800, b, uplink{}}, {900, next, uplink{}}, {1100, next, uplink{}},
		{2399, next, uplink{}}, {2400, next, b}, {2500, next, uplink{}},
		{2600, a, uplink{}}, {2800, b, uplink{}}, {3000, b, a},
	} {
		m, changed := state.update(time.UnixMilli(int64(tt.ms)), tt.path, false, cfg)
		if changed != (tt.old.device != "") || m.from != tt.old || changed && m.to != tt.path {
			t.Fatalf("at %d: got %+v, changed=%v", tt.ms, m, changed)
		}
	}
}

func TestReconnectDeadOldUplinkFastPath(t *testing.T) {
	cfg, _ := ParseReconnectConfig(strings.NewReader(validReconnect))
	a := uplink{"eth2", 9, netip.MustParseAddr("192.168.11.123")}
	b := uplink{"eth0", 2, netip.MustParseAddr("192.168.1.192")}
	var state tracker
	if _, ok := state.update(time.UnixMilli(0), a, false, cfg); ok {
		t.Fatal("baseline emitted transition")
	}
	// When old uplink is gone (e.g. USB unplug), confirmation shrinks to 15ms.
	if _, ok := state.update(time.UnixMilli(100), b, true, cfg); ok {
		t.Fatal("fired before shortened confirmation")
	}
	if d, ok := state.nextWait(time.UnixMilli(105), true, cfg); !ok || d != 10*time.Millisecond {
		t.Fatalf("unexpected nextWait: %v %v", d, ok)
	}
	move, ok := state.update(time.UnixMilli(115), b, true, cfg)
	if !ok || move.from != a || move.to != b {
		t.Fatalf("expected fast-path transition at +15ms, got %+v ok=%v", move, ok)
	}
	// If backup later dies during failback to primary, do not stall for failback_ms.
	if _, ok := state.update(time.UnixMilli(200), a, true, cfg); ok {
		t.Fatal("fired before shortened failback confirmation")
	}
	move, ok = state.update(time.UnixMilli(215), a, true, cfg)
	if !ok || move.from != b || move.to != a {
		t.Fatalf("expected dead-backup failback without drain delay, got %+v ok=%v", move, ok)
	}
}

func TestReconnectReversalDuringDrain(t *testing.T) {
	cfg, _ := ParseReconnectConfig(strings.NewReader(validReconnect))
	primary := uplink{"eth2", 9, netip.MustParseAddr("192.168.11.123")}
	backup := uplink{"eth0", 2, netip.MustParseAddr("192.168.1.192")}
	var s tracker
	for i, x := range []uplink{backup, primary, primary, backup, backup, backup} {
		move, ok := s.update(time.UnixMilli(int64(i*120)), x, false, cfg)
		if ok != (i == 4) || ok && (move.from != primary || move.to != backup) {
			t.Fatal(i, move, ok)
		}
	}
	if _, ok := s.update(time.UnixMilli(2000), backup, false, cfg); ok {
		t.Fatal("stale drain fired")
	}
}

func TestReconnectBackupLossDuringDrain(t *testing.T) {
	cfg, _ := ParseReconnectConfig(strings.NewReader(validReconnect))
	primary := uplink{"eth2", 9, netip.MustParseAddr("192.0.2.1")}
	backup := uplink{"eth0", 2, netip.MustParseAddr("198.51.100.1")}
	s := tracker{active: backup}
	for _, ms := range []int64{0, 50, 100} {
		if _, ok := s.update(time.UnixMilli(ms), primary, false, cfg); ok {
			t.Fatal("closed a live backup during the failback delay")
		}
	}
	if remaining, ok := s.nextWait(time.UnixMilli(100), false, cfg); !ok || remaining != 1400*time.Millisecond {
		t.Fatal(remaining, ok)
	}
	move, ok := s.update(time.UnixMilli(101), primary, true, cfg)
	if !ok || move.from != backup || move.to != primary || s.drain != nil {
		t.Fatal(move, ok, s.drain)
	}
}
