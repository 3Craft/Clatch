//go:build linux

package bootstrap

import (
	"clatch-gateway/internal/capture"
	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
)

// NewEngine registers the host drivers available on this platform.
func NewEngine() *engine.Engine {
	reg := engine.NewRegistry()
	reg.Register(gateway.SingleArmDriver{
		UninstallFn: func(opts engine.UninstallOptions) (engine.UninstallReport, error) {
			res, err := deploy.Uninstall(deploy.UninstallOptions{
				ConfigPath: opts.ConfigPath, KeepConfig: opts.KeepConfig, Apply: opts.Apply,
				StopCaptureFn: capture.StopActiveSingleArm,
			})
			return engine.UninstallReport{
				Mode: string(policy.ModeSingleArm), GuardMode: "tcx+nftables",
				Config: res.ConfigPath, Applied: res.Applied, KeepConfig: res.KeepConfig,
				Actions: res.Actions, Warnings: res.Warnings,
			}, err
		},
		LocalInfoFn: func(cfg policy.Config) map[string]any {
			if st, err := deploy.LocalStatus(cfg); err == nil {
				return map[string]any{"deployment": st}
			}
			return nil
		},
		Capture: gateway.CaptureHooks{
			Stop:    capture.StopActiveSingleArm,
			Restore: capture.RestoreSingleArm,
			Refresh: capture.RefreshActiveSingleArm,
		},
	})
	reg.Register(gateway.RoutedDriver{
		Capture: gateway.CaptureHooks{
			Stop:    capture.StopActiveRouted,
			Restore: capture.RestoreRouted,
		},
	})
	return engine.New(reg)
}
