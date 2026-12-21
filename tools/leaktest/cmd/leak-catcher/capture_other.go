//go:build !linux

package main

import (
	"context"
	"fmt"
	"net/netip"

	"clatch-gateway/tools/leaktest/pkg/protocol"
)

func startRawSniffer(_ context.Context, _ string, _ map[netip.Addr]struct{}, _ func(protocol.CatcherEvent)) error {
	return fmt.Errorf("AF_PACKET raw sniffing is only supported on Linux")
}
