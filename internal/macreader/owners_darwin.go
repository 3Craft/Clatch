package macreader

import (
	"bytes"
	"context"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode"

	"clatch-gateway/internal/client"
)

type flow struct {
	protocol      string
	local, remote netip.AddrPort
}
type owner struct {
	name string
	pid  int
}

// Only look up sockets for a batch with transport ports. A missing,
// disconnected or shared socket is never guessed from just a port.
func identify(ctx context.Context, blocks []client.Block) {
	wanted := make(map[flow]owner)
	for _, b := range blocks {
		if b.Source.Port() != 0 && b.Target.Port() != 0 {
			wanted[flow{b.Protocol, b.Source, b.Target}] = owner{}
		}
	}
	if len(wanted) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	// NUL-separated fields preserve spaces in process names. Never resolve
	// hosts or services, or request arguments or full paths.
	data, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "+c", "0", "-i", "-F0pcPn").Output()
	if err != nil {
		return
	}
	matchOwners(data, wanted)
	for i, b := range blocks {
		if o := wanted[flow{b.Protocol, b.Source, b.Target}]; o.pid > 0 {
			blocks[i].PID, blocks[i].Process = o.pid, o.name
		}
	}
}

func matchOwners(data []byte, wanted map[flow]owner) {
	var proc owner
	var proto string
	for field := range bytes.SplitSeq(data, []byte{0}) {
		field = bytes.TrimPrefix(field, []byte{'\n'})
		if len(field) == 0 {
			continue
		}
		value := string(field[1:])
		switch field[0] {
		case 'p':
			pid, _ := strconv.Atoi(value)
			proc = owner{pid: pid}
		case 'c':
			if len(value) <= 128 && strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
				proc.name = value
			}
		case 'f':
			proto = ""
		case 'P':
			proto = value
		case 'n':
			local, remote, ok := strings.Cut(value, "->")
			if !ok || proc.pid <= 0 {
				continue
			}
			src, e1 := netip.ParseAddrPort(local)
			dst, e2 := netip.ParseAddrPort(remote)
			if e1 != nil || e2 != nil {
				continue
			}
			key := flow{proto, src, dst}
			if prev, exists := wanted[key]; exists {
				if prev.pid != 0 && prev.pid != proc.pid {
					wanted[key] = owner{pid: -1}
				} else {
					wanted[key] = proc
				}
			}
		}
	}
}
