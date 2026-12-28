package winhost

import (
	"context"
	"os"
	"path/filepath"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
)

var _ client.LocalProxyDiscoverer = (*Host)(nil)

func (h *Host) DiscoverLocalNodes(context.Context) client.LocalProxyReport {
	dirFn := h.roamingConfigDir
	if dirFn == nil {
		dirFn = os.UserConfigDir
	}
	dir, err := dirFn()
	if err != nil || dir == "" {
		return client.LocalProxyReport{}
	}
	base := filepath.Join(dir, "io.github.clash-verge-rev.clash-verge-rev")
	config, discovered := policy.DiscoverLocalProxyNodes([]string{
		filepath.Join(base, "clash-verge.yaml"),
		filepath.Join(base, "config.yaml"),
	})
	if len(discovered) == 0 {
		return client.LocalProxyReport{}
	}
	nodes := make([]client.LocalProxyNode, len(discovered))
	for i, n := range discovered {
		nodes[i] = client.LocalProxyNode{Host: n.Host, Names: n.Names, IsIP: n.IsIP}
	}
	return client.LocalProxyReport{Source: "Clash Verge", Config: config, Nodes: nodes}
}
