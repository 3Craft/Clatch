//go:build linux

package capture

import (
	"fmt"

	"clatch-gateway/internal/pause"
)

// StopActiveSingleArm stops any active Clatch-managed single-arm capture (TPROXY or managed TUN)
// and returns its descriptor so `clatch resume` can restore it.
func StopActiveSingleArm() (*pause.SavedCapture, error) {
	if st, owned, err := tproxy.readState(); err != nil {
		return nil, err
	} else if owned {
		if err := StopTPROXY(); err != nil {
			return nil, err
		}
		return &pause.SavedCapture{Kind: "tproxy", Config: st.Config, Port: st.Port}, nil
	}
	if st, owned, err := managedTUN.readState(); err != nil {
		return nil, err
	} else if owned {
		if err := StopManagedTUN(); err != nil {
			return nil, err
		}
		return &pause.SavedCapture{Kind: "managed_tun", Config: st.Config}, nil
	}
	return nil, nil
}

// RestoreSingleArm restarts a previously paused single-arm capture mode.
func RestoreSingleArm(saved *pause.SavedCapture) error {
	if saved == nil {
		return nil
	}
	switch saved.Kind {
	case "tproxy":
		_, err := StartTPROXY(saved.Config, saved.Port)
		return err
	case "managed_tun":
		_, err := StartManagedTUN(saved.Config)
		return err
	default:
		return fmt.Errorf("unknown saved single-arm capture kind %q", saved.Kind)
	}
}

// RefreshActiveSingleArm atomically reloads the nftables direct4 set for any active
// Clatch-managed single-arm capture (TPROXY or managed TUN) after a policy update.
func RefreshActiveSingleArm(configPath string) error {
	if st, owned, err := tproxy.readState(); err != nil {
		return err
	} else if owned {
		_, err := StartTPROXY(st.Config, st.Port)
		return err
	}
	if st, owned, err := managedTUN.readState(); err != nil {
		return err
	} else if owned {
		_, err := StartManagedTUN(st.Config)
		return err
	}
	return nil
}

// StopActiveRouted stops active OpenWrt/routed TPROXY capture if owned by Clatch and returns its descriptor.
func StopActiveRouted() (*pause.SavedCapture, error) {
	st, owned, err := routedTPROXY.readState()
	if err != nil {
		return nil, err
	}
	if !owned {
		return nil, nil
	}
	if err := StopRoutedTPROXY(); err != nil {
		return nil, err
	}
	return &pause.SavedCapture{Kind: "routed_tproxy", Config: st.Config, Port: st.Port}, nil
}

// RestoreRouted restarts a previously paused OpenWrt/routed TPROXY capture mode.
func RestoreRouted(saved *pause.SavedCapture) error {
	if saved == nil {
		return nil
	}
	switch saved.Kind {
	case "routed_tproxy":
		return StartRoutedTPROXY(saved.Config, saved.Port)
	default:
		return fmt.Errorf("unknown saved routed capture kind %q", saved.Kind)
	}
}
