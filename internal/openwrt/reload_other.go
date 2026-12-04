//go:build !linux

package openwrt

import "fmt"

func applyLivePolicyReload(_ string) (ReloadResult, error) {
	return ReloadResult{}, fmt.Errorf("live reload requires Linux")
}
