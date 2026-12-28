package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

type fileSig struct {
	modTime int64
	size    int64
	ok      bool
}

func statSig(path string) fileSig {
	if path == "" {
		return fileSig{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileSig{}
	}
	return fileSig{modTime: info.ModTime().UnixNano(), size: info.Size(), ok: true}
}

// Watch runs a platform-agnostic, stat-cached reconciliation loop with optional Mihomo node sync.
// Config and 18k-CIDR policy files are cached by (ModTime, Size) so steady-state ticks avoid
// re-reading and re-parsing 18,000 CIDRs every few seconds.
func (e *Engine) Watch(ctx context.Context, opts WatchOptions, explicit bool, out io.Writer) error {
	resolved, _, exists := policy.ResolveConfigPath(opts.ConfigPath, explicit)
	if !exists {
		if _, err := e.Driver("watch", DefaultHostMode()); err != nil {
			return err
		}
		return fmt.Errorf("config file not found: %s", resolved)
	}
	interval := time.Duration(opts.Interval) * time.Second
	if interval <= 0 {
		interval = 3 * time.Second
	}

	var (
		cachedCfg  policy.LoadedConfig
		cfgSig     fileSig
		polSig     fileSig
		mihomoSig  fileSig
		haveCached bool
		lastKey    string
		tickCount  int
		fullEvery  = 20 // network notifications do not advance the periodic schedule
		changes    <-chan struct{}
		subscribed bool
	)

	loadCached := func() (policy.LoadedConfig, bool, error) {
		curCfgSig := statSig(resolved)
		curPolSig := fileSig{}
		if haveCached {
			curPolSig = statSig(cachedCfg.PolicyPath())
		}
		if haveCached && curCfgSig == cfgSig && curPolSig == polSig {
			return cachedCfg, false, nil
		}
		cfg, err := policy.LoadConfig(resolved)
		if err != nil {
			return policy.LoadedConfig{}, true, err
		}
		cachedCfg = cfg
		cfgSig = curCfgSig
		polSig = statSig(cfg.PolicyPath())
		haveCached = true
		return cfg, true, nil
	}

	nodes := nodeRefresh{resolve: policy.ResolveFollowed}
	reconcile := func(networkChanged bool) error {
		cfg, changed, err := loadCached()
		if err != nil {
			ev := WatchEvent{
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Action:    "error",
				Detail:    err.Error(),
			}
			emitWatchEvent(out, ev, opts.JSON)
			return err
		}
		d, err := e.Driver("watch", cfg.Mode)
		if err != nil {
			return err
		}
		wd, ok := d.(WatchDriver)
		if !ok {
			return fmt.Errorf("watch is not supported for %s mode", cfg.Mode)
		}
		if !opts.Once && !subscribed {
			if source, ok := d.(NetworkChangeDriver); ok {
				changes = source.NetworkChanges(ctx)
				subscribed = true
			}
		}

		// Respect active pause leases so `watch` / LaunchDaemon never fights an intentional pause,
		// and automatically restore enforcement if a timed pause lease has expired.
		if insp, pErr := pause.Inspect(pause.LocationsForConfig(cfg), time.Now()); pErr == nil {
			anchor := ""
			if cfg.MacOS != nil {
				anchor = cfg.MacOS.Anchor
			}
			if insp.Active {
				nodes.reset()
				detail := "guard is paused until manual resume"
				if insp.State.ExpiresAt != "" {
					detail = fmt.Sprintf("guard is paused (remaining %s, until %s)", pause.FormatRemaining(insp.Remaining), insp.State.ExpiresAt)
				}
				ev := WatchEvent{
					Timestamp: time.Now().UTC().Format(time.RFC3339),
					Action:    "paused",
					Mode:      string(cfg.Mode),
					Anchor:    anchor,
					Detail:    detail,
				}
				stateKey := "paused|" + insp.State.Nonce
				if stateKey != lastKey || opts.Once {
					emitWatchEvent(out, ev, opts.JSON)
					lastKey = stateKey
				}
				return nil
			}
			if insp.Expired {
				if pd, ok := d.(PauseDriver); ok {
					// A newer pause or the timer may have won the lock since Inspect.
					res, rErr := pd.Resume(ctx, cfg, ResumeOptions{ConfigPath: cfg.Path, ExpectedNonce: insp.State.Nonce})
					if rErr == nil && res.Skipped {
						lastKey = ""
						return nil
					}
					ev := WatchEvent{
						Timestamp: time.Now().UTC().Format(time.RFC3339),
						Mode:      string(cfg.Mode),
						Anchor:    anchor,
					}
					if rErr != nil {
						ev.Action = "error"
						ev.Detail = fmt.Sprintf("auto-resume after expired pause failed: %v", rErr)
						emitWatchEvent(out, ev, opts.JSON)
						lastKey = ""
						if opts.Once {
							return rErr
						}
						return nil
					}
					ev.Action = "resumed"
					ev.Detail = fmt.Sprintf("pause lease expired; guard restored (capture_restored=%t)", res.CaptureRestored)
					emitWatchEvent(out, ev, opts.JSON)
					lastKey = ""
					return nil
				}
			}
		}

		if changed {
			nodes.reset()
		}
		// A network notification only checks protection. Keep DNS refresh and
		// optional profile imports on their existing periodic schedule.
		if cfg.MacOS != nil && !opts.Once && !networkChanged {
			if answers := nodes.poll(ctx, time.Now(), cfg.MacOS.FollowedNodes); answers != nil {
				update, syncErr := policy.ChangeNodes(cfg, "sync", "", answers, true, func(path string) (policy.ReloadResult, error) {
					return e.Reload(ctx, path, true)
				})
				if update.Applied || syncErr != nil {
					ev := WatchEvent{Mode: string(cfg.Mode), Timestamp: time.Now().UTC().Format(time.RFC3339), Action: "nodes_synced", Detail: fmt.Sprintf("updated %d approved nodes", len(answers))}
					if syncErr != nil {
						ev.Action = "error"
						ev.Detail = "node refresh failed; verifying installed rules"
					}
					emitWatchEvent(out, ev, opts.JSON)
					haveCached = false
					cfg, changed, err = loadCached()
					if err != nil {
						return err
					}
				}
			}
		}

		// Optional Mihomo node sync when proxy_config changes on disk.
		if !networkChanged && opts.SyncMihomo && cfg.Mode == policy.ModeMacOS && cfg.MacOS != nil && cfg.MacOS.ProxyConfig != "" {
			curMSig := statSig(cfg.MacOS.ProxyConfig)
			if curMSig.ok && curMSig != mihomoSig {
				if synced, detail := syncMihomoNodes(ctx, e, cfg, opts.DNSServer); synced {
					mihomoSig = curMSig
					haveCached = false // force reload of updated policy
					if reloaded, _, rErr := loadCached(); rErr == nil {
						cfg = reloaded
					}
					ev := WatchEvent{
						Timestamp: time.Now().UTC().Format(time.RFC3339),
						Action:    "mihomo_synced",
						Mode:      string(cfg.Mode),
						Anchor:    cfg.MacOS.Anchor,
						Detail:    detail,
					}
					emitWatchEvent(out, ev, opts.JSON)
					lastKey = ""
				} else if detail != "" {
					mihomoSig = curMSig
				}
			}
		}

		fullVerify := networkChanged || changed || tickCount%fullEvery == 0
		if !networkChanged {
			tickCount++
		}
		ev := wd.ReconcileOnce(ctx, cfg, opts, fullVerify)
		ev.Mode = string(cfg.Mode)
		stateKey := fmt.Sprintf("%s|%s|%d|%s", ev.Action, strings.Join(ev.TUNDevices, ","), ev.DirectNetworks, ev.Detail)
		if ev.Action != "steady" || stateKey != lastKey || opts.Once {
			emitWatchEvent(out, ev, opts.JSON)
			lastKey = stateKey
		}
		if ev.Action == "error" && opts.Once {
			return fmt.Errorf("%s", ev.Detail)
		}
		return nil
	}

	if err := reconcile(false); err != nil && opts.Once {
		return err
	}
	if opts.Once {
		return nil
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var pending <-chan time.Time
	var nextAllowed time.Time
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_ = reconcile(false)
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			// A single link change can generate a burst of address and route
			// updates. Bound the rate without postponing checks indefinitely.
			if pending == nil {
				pending = time.After(max(200*time.Millisecond, time.Until(nextAllowed)))
			}
		case <-pending:
			pending = nil
			if ctx.Err() == nil {
				_ = reconcile(true)
				nextAllowed = time.Now().Add(time.Second)
			}
		}
	}
	return nil
}

func syncMihomoNodes(ctx context.Context, e *Engine, cfg policy.LoadedConfig, dnsServer string) (bool, string) {
	ext, err := policy.ExtractMihomoNodes(cfg.MacOS.ProxyConfig)
	if err != nil {
		return false, ""
	}
	inputs := append([]string(nil), ext.ProxyIPv4s...)
	if len(ext.ProxyDomains) > 0 {
		dns := dnsServer
		if dns == "" && len(ext.Nameservers) > 0 {
			dns = ext.Nameservers[0]
		}
		resolved, _ := policy.ResolveDomainsIPv4(ctx, ext.ProxyDomains, dns)
		inputs = append(inputs, resolved...)
	}
	if len(inputs) == 0 {
		return false, "no_nodes"
	}
	res, err := policy.ManageLoadedWhitelist(cfg, policy.DirectWhitelistRequest{
		ConfigPath: cfg.Path,
		Action:     "import",
		Inputs:     inputs,
		Apply:      true,
	}, func(path string) (policy.ReloadResult, error) {
		return e.Reload(ctx, path, true)
	})
	if err != nil || res.Unchanged || len(res.Added) == 0 {
		return false, "unchanged"
	}
	return true, fmt.Sprintf("imported %d proxy node CIDR(s) from %s", len(res.Added), cfg.MacOS.ProxyConfig)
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

// DNS work cannot block PF or TUN reconciliation. A buffered response belongs
// to exactly one snapshot and is abandoned on a pause or policy edit.
type nodeRefresh struct {
	resolve func(context.Context, policy.NodeBindings) policy.NodeBindings
	started time.Time
	pending chan policy.NodeBindings
}

func (n *nodeRefresh) reset() {
	n.pending = nil
	n.started = time.Time{}
}

func (n *nodeRefresh) poll(ctx context.Context, now time.Time, approved policy.NodeBindings) policy.NodeBindings {
	if len(approved) == 0 || ctx.Err() != nil {
		n.reset()
		return nil
	}
	if now.Unix()-n.started.Unix()-int64(now.Sub(n.started)/time.Second) > 12 {
		n.reset()
	}
	select {
	case result := <-n.pending:
		n.pending = nil
		if !approved.Equal(result) {
			return result
		}
	default:
	}
	if n.pending == nil && (n.started.IsZero() || now.Sub(n.started) >= 30*time.Second) {
		n.started = now
		n.pending = make(chan policy.NodeBindings, 1)
		go func(ch chan policy.NodeBindings) { ch <- n.resolve(ctx, approved) }(n.pending)
	}
	return nil
}
