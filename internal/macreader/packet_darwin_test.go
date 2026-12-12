package macreader

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"golang.org/x/sys/unix"
)

func TestLogRules(t *testing.T) {
	const main = `@0 anchor "work.ontology.clatch.other" all
@1 anchor "work.ontology.clatch.guard" all`
	const sub = `@4 block drop out log quick inet proto tcp from any to <clatch_lan4:3> port = 853 label "deny_lan_dns"
@5 pass out log quick inet all label "allow_direct"
@6 block drop out quick inet label "deny_destination"
@7 block drop out log quick inet all label "other"
@19 block drop out log quick inet6 all label "deny_ipv6"
@20 block drop out log quick inet all label "deny_destination"`
	r, err := parseLogRules("work.ontology.clatch.guard", main, sub)
	if err != nil || r.parent != 1 || r.name != "work.ontology.c" || len(r.labels) != 3 || r.labels[4] != "deny_lan_dns" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := parseLogRules("work.ontology.clatch.absent", main, sub); !errors.Is(err, client.ErrLogInactive) {
		t.Fatal(err)
	}
	if _, err := parseLogRules("work.ontology.clatch.guard", main, ""); !errors.Is(err, client.ErrLogInactive) {
		t.Fatal(err)
	}
}

func testFrame(v6 bool) []byte {
	frame := make([]byte, 64+52)
	frame[0], frame[1], frame[2], frame[60] = 61, unix.AF_INET, 1, 2
	copy(frame[4:], "en0")
	copy(frame[20:], "work.ontology.c")
	binary.BigEndian.PutUint32(frame[36:], 1)
	binary.BigEndian.PutUint32(frame[40:], 20)
	binary.NativeEndian.PutUint32(frame[56:], 1234) // installer, not the sender
	ip := frame[64:]
	ip[0], ip[3], ip[9] = 0x46, 52, 6 // IPv4 with options
	copy(ip[12:], []byte{192, 168, 1, 8, 203, 0, 113, 42})
	offset := 24
	if v6 {
		frame[1] = unix.AF_INET6
		binary.BigEndian.PutUint32(frame[40:], 19)
		ip[0], ip[3], ip[5], ip[6] = 0x60, 0, 12, 44
		copy(ip[8:], netip.MustParseAddr("2001:db8::1").AsSlice())
		copy(ip[24:], netip.MustParseAddr("2001:db8::8").AsSlice())
		ip[40] = 17
		offset = 48
	}
	binary.BigEndian.PutUint16(ip[offset:], 52000)
	binary.BigEndian.PutUint16(ip[offset+2:], 443)
	return frame
}

func TestDecodeBlockRecords(t *testing.T) {
	r := logRules{1, "work.ontology.c", map[uint32]string{19: "deny_ipv6", 20: "deny_destination"}}
	var data []byte
	for _, v6 := range []bool{false, true} {
		frame := testFrame(v6)
		hdr := make([]byte, 20)
		binary.NativeEndian.PutUint32(hdr, 123)
		binary.NativeEndian.PutUint32(hdr[4:], 123456)
		binary.NativeEndian.PutUint32(hdr[8:], uint32(len(frame)))
		binary.NativeEndian.PutUint32(hdr[12:], 1500+64)
		binary.NativeEndian.PutUint16(hdr[16:], 20)
		data = append(append(data, hdr...), frame...)
	}
	var batch client.BlockBatch
	if err := r.decode(data, &batch); err != nil || len(batch.Entries) != 2 {
		t.Fatalf("%+v %v", batch, err)
	}
	a, b := batch.Entries[0], batch.Entries[1]
	if a.Target.String() != "203.0.113.42:443" || a.Source.String() != "192.168.1.8:52000" || a.PID != 0 || a.Protocol != "TCP" || !a.At.Equal(time.Unix(123, 123456000)) || a.Bytes != 1500 || a.Interface != "en0" {
		t.Fatal(a)
	}
	if b.Target.String() != "[2001:db8::8]:443" || b.Protocol != "UDP" || b.Rule != "deny_ipv6" {
		t.Fatal(b)
	}
	for _, n := range []int{1, 17, 19, 20, len(data) - 1} {
		if err := r.decode(data[:n], &client.BlockBatch{}); err == nil {
			t.Fatalf("accepted truncated record %d", n)
		}
	}
	for offset, value := range map[int]byte{0: 60, 1: 0, 2: 0, 60: 1, 20: 'x', 39: 0, 43: 80, 64: 0x44} {
		f := testFrame(false)
		f[offset] = value
		if _, ok := r.packet(f); ok {
			t.Fatalf("accepted unrelated or invalid packet at offset %d", offset)
		}
	}
	for _, v6 := range []bool{false, true} {
		f := testFrame(v6)
		if v6 {
			f[64+43] = 8
		} else {
			f[64+7] = 1
		}
		if entry, ok := r.packet(f); !ok || entry.Source.Port() != 0 || entry.Target.Port() != 0 {
			t.Fatalf("read ports from noninitial fragment %+v", entry)
		}
	}
}

func TestMatchOwnersRequiresUniqueTuple(t *testing.T) {
	key := flow{"TCP", netip.MustParseAddrPort("192.168.1.8:52000"), netip.MustParseAddrPort("203.0.113.42:443")}
	want := map[flow]owner{key: {}}
	const socket = "\nf7\x00PTCP\x00n192.168.1.8:52000->203.0.113.42:443\x00"
	matchOwners([]byte("p1\x00cOther\x00\nf3\x00PUDP\x00n192.168.1.8:52000->203.0.113.42:443\x00\nf5\x00PTCP\x00n192.168.1.8:52000->203.0.113.41:443\x00"), want)
	if want[key].pid != 0 {
		t.Fatal(want)
	}
	matchOwners([]byte("p15\x00cSome Helper\x00"+socket), want)
	if want[key] != (owner{"Some Helper", 15}) {
		t.Fatal(want)
	}
	matchOwners([]byte("p22\x00cShared\x00"+socket+socket), want)
	if want[key].pid > 0 {
		t.Fatalf("guessed shared owner %v", want)
	}
}
