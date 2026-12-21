//go:build !darwin && !linux

package main

import (
	"context"
	"fmt"
	"syscall"
	"time"
)

func bindControl(ifaceName string, _ bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return fmt.Errorf("interface binding (%s) is not supported on this OS", ifaceName)
	}
}

func sendBoundICMP(_ context.Context, ifaceName, _ string, _ []byte, _ time.Duration) (bool, error) {
	return false, fmt.Errorf("bound ICMP (%s) is not supported on this OS", ifaceName)
}
