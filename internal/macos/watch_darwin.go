//go:build darwin

package macos

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// WatchOptions configures the macOS PF / utun / Mihomo self-healing watchdog loop.
type WatchOptions struct {
	ConfigPath string
	Interval   time.Duration
	Once       bool
	SyncMihomo bool
	DNSServer  string
	JSON       bool
	Out        io.Writer
}

// WatchEvent records one watchdog reconciliation outcome.
type WatchEvent struct {
	Timestamp      string   `json:"timestamp"`
	Action         string   `json:"action"` // healthy, healed_pf, healed_tun, synced_mihomo, error
	Anchor         string   `json:"anchor"`
	TUNDevices     []string `json:"tun_devices"`
	DirectNetworks int      `json:"direct_networks"`
	AddedNodes     []string `json:"added_nodes,omitempty"`
	Detail         string   `json:"detail"`
}

// Watch continuously verifies macOS PF enforcement and active proxy utun alignment,
// auto-reloading the PF anchor/table whenever drift is detected.
func Watch(ctx context.Context, opts WatchOptions) (WatchEvent, error) {
	if os.Geteuid() != 0 {
		return WatchEvent{}, fmt.Errorf("root privileges are required to run `clatch watch` (re-run with sudo): %w", os.ErrPermission)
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
					if added, sErr := syncMihomoNodes(ctx, opts.ConfigPath, cfg, opts.DNSServer); sErr == nil && len(added) > 0 {
						tuns, _ := DetectTUNDevices(cfg)
						reloadedCfg, _ := policy.ReadMacOSConfig(opts.ConfigPath)
						return WatchEvent{
							Timestamp:      now,
							Action:         "synced_mihomo",
							Anchor:         cfg.Anchor,
							TUNDevices:     nonNilStrings(tuns),
							DirectNetworks: len(reloadedCfg.DirectPrefixes()),
							AddedNodes:     added,
							Detail:         fmt.Sprintf("synced %d new proxy IP(s) from %s and reloaded PF table", len(added), cfg.ProxyConfig),
						}
					}
				}
			}
		}

		verify, err := Verify(opts.ConfigPath)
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

		// Self-heal: re-enable PF if disabled, re-attach main anchor if flushed, refresh table/TUN.
		needPFEnable := !verify.PFEnabled
		action := "healed_pf"
		if verify.PFEnabled && verify.MainAnchorAttached && !verify.TUNMatches {
			action = "healed_tun"
		}

		if needPFEnable {
			if mkErr := os.MkdirAll(cfg.StateDir, 0700); mkErr != nil {
				return WatchEvent{
					Timestamp: now,
					Action:    "error",
					Anchor:    cfg.Anchor,
					Detail:    fmt.Sprintf("create state dir %s: %v", cfg.StateDir, mkErr),
				}
			}
			tokenPath := filepath.Join(cfg.StateDir, tokenFileName)
			tok, eErr := EnablePF()
			if eErr != nil {
				return WatchEvent{
					Timestamp: now,
					Action:    "error",
					Anchor:    cfg.Anchor,
					Detail:    fmt.Sprintf("re-enable PF: %v", eErr),
				}
			}
			if tok != "" {
				if wErr := system.WriteAtomic(tokenPath, []byte(tok+"\n"), 0600); wErr != nil {
					return WatchEvent{
						Timestamp: now,
						Action:    "error",
						Anchor:    cfg.Anchor,
						Detail:    fmt.Sprintf("persist PF token %s: %v", tokenPath, wErr),
					}
				}
			}
		}

		reloadRes, rErr := Reload(opts.ConfigPath)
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
			// Emit every state transition or non-healthy healing/error event to avoid log spam.
			if ev.Action != "healthy" || lastAction != "healthy" {
				emitWatchEvent(opts.Out, ev, opts.JSON)
			}
			lastAction = ev.Action
		}
	}
}

func syncMihomoNodes(ctx context.Context, cfgPath string, cfg policy.MacOSConfig, dnsServer string) ([]string, error) {
	extracted, err := policy.ExtractMihomoNodes(cfg.ProxyConfig)
	if err != nil {
		return nil, err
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
		return nil, nil
	}
	res, err := policy.ManageMacOSDirectWhitelist(policy.DirectWhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     inputs,
		Apply:      true,
	}, Reload)
	if err != nil {
		return nil, err
	}
	return res.Added, nil
}

func emitWatchEvent(out io.Writer, ev WatchEvent, asJSON bool) {
	if out == nil {
		return
	}
	if asJSON {
		_ = json.NewEncoder(out).Encode(ev)
		return
	}
	fmt.Fprintf(out, "[%s] %-14s anchor=%s tun=%s networks=%d %s\n",
		ev.Timestamp, ev.Action, ev.Anchor, strings.Join(ev.TUNDevices, ","), ev.DirectNetworks, ev.Detail)
}
