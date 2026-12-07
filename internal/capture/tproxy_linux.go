//go:build linux

package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
	"clatch-gateway/internal/system"
)

const defaultPort = 12345

var (
	tproxy       = mode{table: firewall.TPROXYTableName, priority: "10048", routeDevice: "lo", statePath: "/run/clatch-tproxy.json", local: true}
	routedTPROXY = mode{table: firewall.RoutedTPROXYTableName, priority: tproxy.priority, routeDevice: "lo", statePath: "/var/run/clatch-openwrt-tproxy.json", local: true}
)

type kernelSnapshot struct {
	tables map[string]bool
	routes []byte
	rules  []byte
}

func captureKernelSnapshot() (kernelSnapshot, error) {
	var (
		nftRaw, routesRaw, rulesRaw []byte
		e1, e2, e3                  error
		wg                          sync.WaitGroup
	)
	wg.Add(3)
	go func() { defer wg.Done(); nftRaw, e1 = system.Command("", "nft", "-j", "list", "tables") }()
	go func() {
		defer wg.Done()
		routesRaw, e2 = system.Command("", "ip", "-j", "-4", "route", "show", "table", "all")
	}()
	go func() { defer wg.Done(); rulesRaw, e3 = system.Command("", "ip", "-j", "-4", "rule", "show") }()
	wg.Wait()
	if err := errors.Join(e1, e2, e3); err != nil {
		return kernelSnapshot{}, err
	}
	var parsed struct {
		Objects []struct {
			Table struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(nftRaw, &parsed); err != nil {
		return kernelSnapshot{}, err
	}
	tables := make(map[string]bool, len(parsed.Objects))
	for _, o := range parsed.Objects {
		if o.Table.Family == "inet" {
			tables[o.Table.Name] = true
		}
	}
	return kernelSnapshot{tables: tables, routes: routesRaw, rules: rulesRaw}, nil
}

func (c mode) inspectSnapshot(snap kernelSnapshot) (reserved, error) {
	res := reserved{nft: snap.tables[c.table]}
	if err := c.parseRoutesJSON(snap.routes, &res); err != nil {
		return res, err
	}
	return res, c.parseRulesJSON(snap.rules, &res)
}

func StartTPROXY(configPath string, port uint16) (state, error) {
	var owner state
	err := gateway.WithLock(func() error {
		gate, err := gateway.OpenStandalone(configPath)
		if err != nil {
			return err
		}
		if gate.Config.IsTUN() {
			return fmt.Errorf("TPROXY capture requires standalone TPROXY mode")
		}
		if _, err := gate.Verify(); err != nil {
			return err
		}
		actual, err := listener(gate.Config, port)
		if err != nil {
			return err
		}
		path, err := resolve(configPath)
		if err != nil {
			return err
		}
		owner = state{Config: path, Port: actual}
		rules, err := firewall.RenderTPROXY(policy.Elements(gate.Approved.Prefixes, 32), actual)
		if err != nil {
			return err
		}
		return tproxy.start(owner, rules, managedTUN, routedTPROXY)
	})
	return owner, err
}

func StopTPROXY() error { return stopMode(tproxy) }

func StartRoutedTPROXY(configPath string, port uint16) error {
	if port < 1024 {
		return fmt.Errorf("TPROXY port must be 1024 or higher")
	}
	cfg, err := policy.ReadRoutedConfig(configPath)
	if err != nil {
		return err
	}
	if cfg.ProxyDevice != "" {
		return fmt.Errorf("TPROXY and a TUN device cannot share the same gateway profile")
	}
	path, err := resolve(configPath)
	if err != nil {
		return err
	}
	rules, err := firewall.RenderRoutedTPROXY(firewall.QuoteDevices(cfg.LANDevices), cfg.LAN4Elements(), cfg.Direct4Elements(), port)
	if err != nil {
		return err
	}
	return gateway.WithRoutedLock(func() error {
		if err := gateway.VerifyRoutedAll(cfg); err != nil {
			return err
		}
		return gateway.WithLock(func() error {
			return routedTPROXY.start(state{Config: path, Port: port}, rules, managedTUN, tproxy)
		})
	})
}

func StopRoutedTPROXY() error {
	return gateway.WithRoutedLock(func() error { return stopMode(routedTPROXY) })
}

func resolve(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func stopMode(c mode) error {
	return gateway.WithLock(func() error {
		_, owned, err := c.readState()
		if err != nil {
			return err
		}
		snap, err := captureKernelSnapshot()
		if err != nil {
			return err
		}
		kernel, err := c.inspectSnapshot(snap)
		if err != nil {
			return err
		}
		if !owned && kernel != (reserved{}) {
			return fmt.Errorf("unowned TPROXY state exists")
		}
		if owned {
			if err := c.remove(kernel); err != nil {
				return err
			}
			return os.Remove(c.statePath)
		}
		return nil
	})
}

func listener(config policy.Config, requested uint16) (uint16, error) {
	contract, err := proxy.InspectContract(config)
	if err != nil {
		return 0, err
	}
	if contract.TPROXYPort != 0 {
		if requested != 0 && requested != contract.TPROXYPort {
			return 0, fmt.Errorf("requested TPROXY port %d differs from %s configuration port %d", requested, config.Proxy.Kind, contract.TPROXYPort)
		}
		return contract.TPROXYPort, nil
	}
	if requested == 0 {
		return defaultPort, nil
	}
	if requested < 1024 {
		return 0, fmt.Errorf("TPROXY port must be 1024 or higher")
	}
	return requested, nil
}

func (c mode) readState() (state, bool, error) {
	data, err := os.ReadFile(c.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return state{}, false, nil
	}
	if err != nil {
		return state{}, false, err
	}
	var owner state
	if err := json.Unmarshal(data, &owner); err != nil {
		return state{}, false, err
	}
	return owner, true, c.validateState(owner)
}

func (c mode) start(owner state, rules string, conflicts ...mode) error {
	snap, err := captureKernelSnapshot()
	if err != nil {
		return err
	}
	prior, owned, err := c.readState()
	if err != nil {
		return err
	}
	for _, conflicting := range conflicts {
		if _, present, err := conflicting.readState(); err != nil {
			return err
		} else if present {
			return fmt.Errorf("other transparent interception mode owns resources")
		}
		if k, err := conflicting.inspectSnapshot(snap); err != nil {
			return err
		} else if owned && conflicting.priority == c.priority && conflicting.local == c.local && conflicting.routeDevice == c.routeDevice {
			// TPROXY and routed-TPROXY share table/priority 10048 on lo; during an in-place
			// refresh by the active owner, only the other mode's nft table indicates a conflict.
			if k.nft {
				return fmt.Errorf("conflicting transparent interception resources already exist")
			}
		} else if k != (reserved{}) {
			return fmt.Errorf("conflicting transparent interception resources already exist")
		}
	}
	kernel, err := c.inspectSnapshot(snap)
	if err != nil {
		return err
	}
	if owned && prior != owner || !owned && kernel != (reserved{}) {
		return fmt.Errorf("reserved TPROXY resources already have another owner")
	}
	if err := firewall.CheckRules(rules); err != nil {
		return err
	}
	if !owned {
		if err := system.WriteJSONAtomic(c.statePath, owner, 0600); err != nil {
			return err
		}
	}
	previous := kernel
	err = c.install(&kernel, rules)
	if err == nil {
		return nil
	}
	added := reserved{routes: kernel.routes - previous.routes, rules: kernel.rules - previous.rules, nft: kernel.nft && !previous.nft}
	recovery := c.remove(added)
	if !owned && recovery == nil {
		recovery = os.Remove(c.statePath)
	}
	return errors.Join(err, recovery)
}

func (c mode) install(kernel *reserved, rules string) error {
	if !c.local {
		if _, err := system.Command("", "ip", "link", "set", "dev", c.routeDevice, "up"); err != nil {
			return err
		}
	}
	if kernel.routes == 0 {
		if _, err := system.Command("", "ip", c.routeArgs("add")...); err != nil {
			return err
		}
		kernel.routes = 1
	}
	if kernel.rules == 0 {
		markExpr := firewall.CaptureMark + "/" + firewall.CaptureMarkMask
		if _, err := system.Command("", "ip", "-4", "rule", "add", "priority", c.priority, "fwmark", markExpr, "lookup", c.priority); err != nil {
			return err
		}
		kernel.rules = 1
	}
	if _, err := system.Command(rules, "nft", "-f", "-"); err != nil {
		return err
	}
	kernel.nft = true
	return nil
}

func (c mode) remove(kernel reserved) error {
	if kernel.nft {
		if _, err := system.Command("", "nft", "delete", "table", "inet", c.table); err != nil {
			return err
		}
	}
	if kernel.rules != 0 {
		markExpr := firewall.CaptureMark + "/" + firewall.CaptureMarkMask
		if _, err := system.Command("", "ip", "-4", "rule", "del", "priority", c.priority, "fwmark", markExpr, "lookup", c.priority); err != nil {
			return err
		}
	}
	if kernel.routes != 0 {
		if _, err := system.Command("", "ip", c.routeArgs("del")...); err != nil {
			return err
		}
	}
	return nil
}
