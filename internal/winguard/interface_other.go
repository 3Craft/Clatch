//go:build !windows || (!amd64 && !arm64)

package winguard

import "fmt"

func CurrentInterface(want InterfaceIdentity) error {
	return fmt.Errorf("excluded Windows interface index %d requires Windows amd64 or arm64", want.Index)
}
