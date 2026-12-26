package maccli

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestVergeTCPAttribution(t *testing.T) {
	put := binary.NativeEndian.PutUint32
	gen := make([]byte, 24)
	put(gen, 24)
	row := func(pid uint32, local byte, state uint32) []byte {
		var out []byte
		for _, part := range []struct {
			kind uint32
			size int
		}{{16, 104}, {1, 104}, {2, 32}, {4, 32}, {8, 264}, {32, 208}} {
			b := make([]byte, part.size)
			put(b, uint32(len(b)))
			put(b[4:], part.kind)
			switch part.kind {
			case 16:
				b[44] = 1
				copy(b[60:], []byte{8, 8, 8, 8})
				copy(b[76:], []byte{10, 0, 0, local})
			case 1:
				put(b[36:], 6)
				put(b[68:], pid)
			case 32:
				put(b[36:], state)
			}
			out = append(out, b...)
		}
		return out
	}
	old, peer := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("8.8.8.8")
	if oldVergePeers(append(gen, gen...), 123, old) != nil {
		t.Fatal("accepted a restricted TCP dump without socket rows")
	}
	match, other := row(123, 1, 4), row(123, 2, 4)
	for _, tc := range []struct {
		data []byte
		want bool
	}{
		{match, true}, {other, false}, {row(456, 1, 4), false}, {row(123, 1, 3), false},
		{append(match, other...), false}, {append(other, match...), false},
		{append(match, row(456, 2, 4)...), true},
	} {
		data := append(append(append([]byte{}, gen...), tc.data...), gen...)
		got := oldVergePeers(data, 123, old)
		if got == nil || got[peer] != tc.want {
			t.Fatal(got, tc.want)
		}
		if oldVergePeers(data[:len(data)-1], 123, old) != nil {
			t.Fatal("truncated dump")
		}
		put(data[24:], 0)
		if oldVergePeers(data, 123, old) != nil {
			t.Fatal("invalid length")
		}
	}
}
