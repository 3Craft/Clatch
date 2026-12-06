//go:build linux

package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
	"clatch-gateway/internal/system"
)

const defaultPort = 12345

var tproxy = mode{
	table: firewall.TPROXYTableName, priority: "10048", routeDevice: "lo",
	statePath: "/run/clatch-tproxy.json", local: true,
}

var routedTPROXY = mode{
	table: firewall.RoutedTPROXYTableName, priority: tproxy.priority, routeDevice: "lo",
	statePath: "/var/run/clatch-openwrt-tproxy.json", local: true,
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

func StopTPROXY() error {
	return stopMode(tproxy)
}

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
	owner := state{Config: path, Port: port}
	rules, err := firewall.RenderRoutedTPROXY(firewall.QuoteDevices(cfg.LANDevices), cfg.LAN4Elements(), cfg.Direct4Elements(), port)
	if err != nil {
		return err
	}
	return gateway.WithRoutedLock(func() error {
		if err := gateway.VerifyRoutedAll(cfg); err != nil {
			return err
		}
		return gateway.WithLock(func() error {
			return routedTPROXY.start(owner, rules, managedTUN, tproxy)
		})
	})
}

func StopRoutedTPROXY() error {
	return gateway.WithRoutedLock(func() error {
		return stopMode(routedTPROXY)
	})
}

func resolve(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func stopMode(capture mode) error {
	return gateway.WithLock(func() error {
		_, owned, err := capture.readState()
		if err != nil {
			return err
		}
		kernel, err := capture.inspect()
		if err != nil {
			return err
		}
		if !owned && kernel != (reserved{}) {
			return fmt.Errorf("unowned TPROXY state exists")
		}
		if owned {
			return capture.stop(kernel)
		}
		return nil
	})
}

func listener(config policy.Config, requested uint16) (uint16, error) {
	if config.Proxy.Kind == "mihomo" {
		mihomo, err := proxy.ReadMihomo(config)
		if err != nil {
			return 0, err
		}
		if requested != 0 && requested != mihomo.TPROXYPort {
			return 0, fmt.Errorf("requested TPROXY port differs from the mihomo configuration")
		}
		return mihomo.TPROXYPort, nil
	}
	if requested == 0 {
		return defaultPort, nil
	}
	if requested < 1024 {
		return 0, fmt.Errorf("TPROXY port must be 1024 or higher")
	}
	return requested, nil
}

func (capture mode) readState() (state, bool, error) {
	data, err := os.ReadFile(capture.statePath)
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
	if err := capture.validateState(owner); err != nil {
		return state{}, false, err
	}
	return owner, true, nil
}

func (capture mode) start(owner state, rules string, conflicts ...mode) error {
	for _, conflicting := range conflicts {
		if err := conflicting.requireIdle(); err != nil {
			return err
		}
	}
	prior, owned, err := capture.readState()
	if err != nil {
		return err
	}
	kernel, err := capture.inspect()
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
		if err := system.WriteJSONAtomic(capture.statePath, owner, 0600); err != nil {
			return err
		}
	}
	previous := kernel
	err = capture.install(&kernel, rules)
	if err == nil {
		return nil
	}
	// Roll back only the resources this start attempt added.
	added := reserved{routes: kernel.routes - previous.routes, rules: kernel.rules - previous.rules, nft: kernel.nft && !previous.nft}
	recovery := capture.remove(added)
	if !owned && recovery == nil {
		recovery = os.Remove(capture.statePath)
	}
	return errors.Join(err, recovery)
}

func (capture mode) requireIdle() error {
	if _, present, err := capture.readState(); err != nil {
		return err
	} else if present {
		return fmt.Errorf("other transparent interception mode owns resources")
	}
	if kernel, err := capture.inspect(); err != nil {
		return err
	} else if kernel != (reserved{}) {
		return fmt.Errorf("conflicting transparent interception resources already exist")
	}
	return nil
}

func (capture mode) install(kernel *reserved, rules string) error {
	if !capture.local {
		if _, err := system.Command("", "ip", "link", "set", "dev", capture.routeDevice, "up"); err != nil {
			return err
		}
	}
	if kernel.routes == 0 {
		if _, err := system.Command("", "ip", capture.routeArgs("add")...); err != nil {
			return err
		}
		kernel.routes = 1
	}
	if kernel.rules == 0 {
		markExpr := firewall.CaptureMark + "/" + firewall.CaptureMarkMask
		if _, err := system.Command("", "ip", "-4", "rule", "add", "priority", capture.priority, "fwmark", markExpr, "lookup", capture.priority); err != nil {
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

func (capture mode) stop(kernel reserved) error {
	if err := capture.remove(kernel); err != nil {
		return err
	}
	return os.Remove(capture.statePath)
}

func (capture mode) remove(kernel reserved) error {
	if kernel.nft {
		if _, err := system.Command("", "nft", "delete", "table", "inet", capture.table); err != nil {
			return err
		}
	}
	if kernel.rules != 0 {
		markExpr := firewall.CaptureMark + "/" + firewall.CaptureMarkMask
		if _, err := system.Command("", "ip", "-4", "rule", "del", "priority", capture.priority, "fwmark", markExpr, "lookup", capture.priority); err != nil {
			return err
		}
	}
	if kernel.routes != 0 {
		if _, err := system.Command("", "ip", capture.routeArgs("del")...); err != nil {
			return err
		}
	}
	return nil
}

func (capture mode) inspect() (reserved, error) {
	var resources reserved
	exists, err := firewall.TableExists("inet", capture.table)
	if err != nil {
		return resources, err
	}
	resources.nft = exists
	if err := capture.inspectRoutes(&resources); err != nil {
		return resources, err
	}
	if err := capture.inspectRules(&resources); err != nil {
		return resources, err
	}
	return resources, nil
}

func (capture mode) inspectRoutes(resources *reserved) error {
	data, err := system.Command("", "ip", "-j", "-4", "route", "show", "table", "all")
	if err != nil {
		return err
	}
	return capture.parseRoutesJSON(data, resources)
}

func (capture mode) inspectRules(resources *reserved) error {
	data, err := system.Command("", "ip", "-j", "-4", "rule", "show")
	if err != nil {
		return err
	}
	return capture.parseRulesJSON(data, resources)
}
