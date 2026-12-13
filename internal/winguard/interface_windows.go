//go:build windows && (amd64 || arm64)

package winguard

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	familyUnspecified = 0
	// GAA_FLAG_INCLUDE_ALL_INTERFACES keeps virtual adapters visible.
	includeAllInterfaces = 0x0100
	errorBufferOverflow  = syscall.Errno(111)
)

// CurrentInterface returns the adapter identity from Windows IP Helper rather
// than trusting a display name or a caller-provided interface index alone.
func CurrentInterface(want InterfaceIdentity) error {
	var size uint32
	err := windows.GetAdaptersAddresses(familyUnspecified, includeAllInterfaces, 0, nil, &size)
	if err != nil && err != errorBufferOverflow {
		return fmt.Errorf("query Windows adapters: %w", err)
	}
	if size == 0 {
		return errorsInterfaceNotFound(want)
	}
	buf := make([]byte, size)
	err = windows.GetAdaptersAddresses(
		familyUnspecified,
		includeAllInterfaces,
		0,
		(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
		&size,
	)
	if err != nil {
		return fmt.Errorf("query Windows adapters: %w", err)
	}
	for ptr := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); ptr != nil; ptr = ptr.Next {
		if ptr.IfIndex == want.Index && ptr.Luid == want.LUID {
			return nil
		}
	}
	return errorsInterfaceNotFound(want)
}

func errorsInterfaceNotFound(want InterfaceIdentity) error {
	return fmt.Errorf("Windows interface index %d with LUID %d is missing or changed", want.Index, want.LUID)
}
