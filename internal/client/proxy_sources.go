package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/policy"

	"go.yaml.in/yaml/v3"
)

// DiscoverProxySources reads one effective configuration per client. Never
// scan saved profiles: they can include inactive or expired subscriptions.
func DiscoverProxySources(ctx context.Context, base, flDir string, vergePaths []string) LocalProxyReport {
	var report LocalProxyReport
	appendSource := func(source, file string, nodes []policy.LocalProxyNode) {
		if len(nodes) == 0 {
			return
		}
		group := LocalProxySource{Source: source, Config: file}
		for _, n := range nodes {
			group.Nodes = append(group.Nodes, LocalProxyNode{Host: n.Host, Names: n.Names, IsIP: n.IsIP})
		}
		report.Sources = append(report.Sources, group)
	}
	add := func(source string, paths ...string) {
		if ctx.Err() != nil {
			return
		}
		file, nodes := policy.DiscoverLocalProxyNodes(paths)
		appendSource(source, file, nodes)
	}
	if !filepath.IsAbs(base) {
		add("Clash Verge", vergePaths...)
		return report
	}
	verge := filepath.Join(base, "io.github.clash-verge-rev.clash-verge-rev")
	add("Clash Verge", append(vergePaths, filepath.Join(verge, "clash-verge.yaml"), filepath.Join(verge, "config.yaml"))...)
	party := filepath.Join(base, "mihomo-party", "work")
	add("Mihomo Party", filepath.Join(party, "config.yaml"), filepath.Join(party, "config.yml"))
	if ctx.Err() != nil {
		return report
	}
	if path, body := flClashConfig(filepath.Join(base, flDir)); body != nil {
		appendSource("FlClash", filepath.Base(path), policy.LocalProxySnapshot(path, body))
	} else if path != "" {
		add("FlClash", path)
	}
	return report
}

// FlClash 0.9 stores the active YAML under a generation ID. Ignore arbitrary
// paths and URLs in the recipe. A broken manifest must not revive old rules.
func flClashConfig(dir string) (string, []byte) {
	meta := filepath.Join(dir, "accepted.json")
	_, err := os.Lstat(meta)
	if os.IsNotExist(err) {
		return filepath.Join(dir, "config.yaml"), nil
	}
	var manifest struct {
		Body struct {
			Generation, SHA256 string
			Len                int
		}
	}
	raw, err := readRegular(meta, 1<<20)
	if err != nil || json.Unmarshal(raw, &manifest) != nil {
		return "", nil
	}
	id := manifest.Body.Generation
	if len(id) != 32 || strings.ToLower(id) != id {
		return "", nil
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", nil
	}
	accepted := filepath.Join(dir, "accepted")
	if fi, err := os.Lstat(accepted); err != nil || !fi.IsDir() {
		return "", nil
	}
	path := filepath.Join(accepted, id+".body")
	body, err := readRegular(path, 16<<20)
	if err != nil || len(body) != manifest.Body.Len {
		return "", nil
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != manifest.Body.SHA256 {
		return "", nil
	}
	return path, body
}

func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, os.ErrInvalid
	}
	return data, nil
}

// Only recognize FlClash's known default. Never turn a CIDR from a user
// configuration into a privileged tunnel selector.
func FlClashTUNEnabled(dir string) bool {
	_, body := flClashConfig(dir)
	var cfg struct {
		Tun struct {
			Enable bool
			Device string
		}
		DNS struct {
			Range string `yaml:"fake-ip-range"`
		}
	}
	return len(body) > 0 && yaml.Unmarshal(body, &cfg) == nil && cfg.Tun.Enable && cfg.Tun.Device == "FlClash" && cfg.DNS.Range == "28.0.0.0/8"
}
