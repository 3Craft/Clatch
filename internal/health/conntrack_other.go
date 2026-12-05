//go:build !linux

package health

import (
	"fmt"
	"net/netip"
)

func (t TUNProbeExpectation) verify(_ *httpCheck, _, _ netip.AddrPort) error {
	return fmt.Errorf("conntrack TUN verification requires Linux")
}

func inspectMarks(_, _ netip.AddrPort, _ uint32, _ ...string) ([]uint32, error) {
	return nil, fmt.Errorf("conntrack mark inspection requires Linux")
}
