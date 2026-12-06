//go:build darwin

package macos

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"clatch-gateway/internal/policy"
)

// Watch continuously verifies macOS PF enforcement and active proxy utun alignment,
// auto-reloading the PF anchor/table whenever drift is detected.
func Watch(ctx context.Context, opts WatchOptions) (WatchEvent, error) {
	if err := requireRoot("run `clatch watch`"); err != nil {
		return WatchEvent{}, err
	}
	if opts.Interval <= 0 {
		opts.Interval = 3 * time.Second
	}
	var lastProxySig string

	reconcile := func() WatchEvent {
		now := time.Now().UTC().Format(time.RFC3339)
		cfg, err := policy.ReadMacOSConfig(opts.ConfigPath)
		if err != nil {
			return WatchEvent{Timestamp: now, Action: "error", Detail: err.Error()}
		}

		// Optional Mihomo proxy-node sync when proxy_config changes on disk.
		if opts.SyncMihomo && cfg.ProxyConfig != "" {
			if info, sErr := os.Stat(cfg.ProxyConfig); sErr == nil {
				sig := fmt.Sprintf("%d:%d", info.ModTime().UnixNano(), info.Size())
				if sig != lastProxySig {
					lastProxySig = sig
					if res, sErr := syncMihomoNodes(ctx, opts.ConfigPath, cfg, opts.DNSServer); sErr == nil && len(res.Added) > 0 {
						tuns := []string{}
						if res.Reload != nil {
							tuns = nonNilStrings(res.Reload.TUNDevices)
						}
						return WatchEvent{
							Timestamp:      now,
							Action:         "synced_mihomo",
							Anchor:         cfg.Anchor,
							TUNDevices:     tuns,
							DirectNetworks: res.TotalNetworks,
							AddedNodes:     res.Added,
							Detail:         fmt.Sprintf("synced %d new proxy IP(s) from %s and reloaded PF table", len(res.Added), cfg.ProxyConfig),
						}
					}
				}
			}
		}

		verify, err := verifyConfig(opts.ConfigPath, cfg)
		if err != nil {
			return WatchEvent{Timestamp: now, Action: "error", Anchor: cfg.Anchor, Detail: err.Error()}
		}
		if verify.Passed {
			return WatchEvent{
				Timestamp:      now,
				Action:         "healthy",
				Anchor:         cfg.Anchor,
				TUNDevices:     nonNilStrings(verify.DetectedTUNDevices),
				DirectNetworks: verify.LiveTableNetworks,
				Detail:         "PF anchor, direct table, and proxy utun are aligned",
			}
		}

		// Self-heal under WithLock: re-enable PF if disabled, re-attach main anchor, refresh table/TUN.
		needPFEnable := !verify.PFEnabled
		action := "healed_pf"
		if verify.PFEnabled && verify.MainAnchorAttached && !verify.TUNMatches {
			action = "healed_tun"
		}

		reloadRes, rErr := reloadConfig(opts.ConfigPath, cfg, needPFEnable)
		if rErr != nil {
			return WatchEvent{
				Timestamp:  now,
				Action:     "error",
				Anchor:     cfg.Anchor,
				TUNDevices: nonNilStrings(verify.DetectedTUNDevices),
				Detail:     fmt.Sprintf("drift detected (%s); reload failed: %v", strings.Join(verify.Issues, "; "), rErr),
			}
		}
		return WatchEvent{
			Timestamp:      now,
			Action:         action,
			Anchor:         reloadRes.Anchor,
			TUNDevices:     nonNilStrings(reloadRes.TUNDevices),
			DirectNetworks: reloadRes.DirectNetworks,
			Detail:         fmt.Sprintf("reconciled drift (%s)", strings.Join(verify.Issues, "; ")),
		}
	}

	first := reconcile()
	if opts.Once {
		return first, nil
	}
	emitWatchEvent(opts.Out, first, opts.JSON)
	lastAction := first.Action

	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return first, nil
		case <-ticker.C:
			ev := reconcile()
			if ev.Action != "healthy" || lastAction != "healthy" {
				emitWatchEvent(opts.Out, ev, opts.JSON)
			}
			lastAction = ev.Action
		}
	}
}

func syncMihomoNodes(ctx context.Context, cfgPath string, cfg policy.MacOSConfig, dnsServer string) (policy.DirectWhitelistResult, error) {
	extracted, err := policy.ExtractMihomoNodes(cfg.ProxyConfig)
	if err != nil {
		return policy.DirectWhitelistResult{}, err
	}
	inputs := append([]string{}, extracted.ProxyIPv4s...)
	if len(extracted.ProxyDomains) > 0 {
		dns := dnsServer
		if dns == "" && len(extracted.Nameservers) > 0 {
			dns = extracted.Nameservers[0]
		}
		resolved, _ := policy.ResolveDomainsIPv4(ctx, extracted.ProxyDomains, dns)
		inputs = append(inputs, resolved...)
	}
	if len(inputs) == 0 {
		return policy.DirectWhitelistResult{}, nil
	}
	return policy.ManageMacOSDirectWhitelist(policy.DirectWhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     inputs,
		Apply:      true,
	}, Reload)
}
