package winhost

import (
	"context"
	"os"
	"path/filepath"

	"clatch-gateway/internal/client"
)

var _ client.LocalProxyDiscoverer = (*Host)(nil)

func (h *Host) DiscoverLocalNodes(ctx context.Context) client.LocalProxyReport {
	dirFn := h.roamingConfigDir
	if dirFn == nil {
		dirFn = os.UserConfigDir
	}
	dir, err := dirFn()
	if err != nil || dir == "" {
		return client.LocalProxyReport{}
	}
	return client.DiscoverProxySources(ctx, dir, filepath.Join("com.follow", "clash"), nil)
}
