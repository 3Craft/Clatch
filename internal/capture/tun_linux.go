//go:build linux

package capture

import (
	"fmt"

	"clatch-gateway/internal/device"
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
)

var managedTUN = mode{
	table: firewall.ManagedTUNTableName, priority: "10049", routeDevice: device.ManagedTUN,
	statePath: "/run/clatch-mihomo-tun.json",
}

func StartManagedTUN(configPath string) (state, error) {
	var owner state
	err := gateway.WithLock(func() error {
		gate, err := gateway.OpenStandalone(configPath)
		if err != nil {
			return err
		}
		if !gate.Config.IsTUN() {
			return fmt.Errorf("managed TUN capture requires a mihomo TUN profile")
		}
		if _, err := gate.Verify(); err != nil {
			return err
		}
		identity, err := device.VerifyManaged()
		if err != nil {
			return err
		}
		path, err := resolve(configPath)
		if err != nil {
			return err
		}
		owner = state{
			Mode: "mihomo-managed-tun", Config: path,
			Ifindex: identity.Ifindex, Interface: gate.Config.Interface,
		}
		direct := policy.Elements(gate.Approved.Prefixes, 32)
		rules, err := firewall.RenderManagedTUN(direct, gate.Config.Interface)
		if err != nil {
			return err
		}
		return managedTUN.start(owner, rules, tproxy, routedTPROXY)
	})
	return owner, err
}

func StopManagedTUN() error {
	return stopMode(managedTUN)
}
