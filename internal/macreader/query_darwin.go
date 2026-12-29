// Package macreader implements read-only queries in the launchd job.
// Keep privileged engine access out of the desktop application.
package macreader

import (
	"context"
	"encoding/json"
	"errors"

	"clatch-gateway/internal/bootstrap"
	"clatch-gateway/internal/macos"
	"clatch-gateway/internal/macreader/protocol"
	"clatch-gateway/internal/policy"
)

// Read uses the same engine and fixed configuration as the CLI, without a command
// interpreter, configurable paths, watch loop, apply flag or reload callback.
func Read(ctx context.Context, action string) ([]byte, error) {
	switch action {
	case "status":
		report, err := bootstrap.NewEngine().Status(ctx, policy.DefaultConfigPath, false)
		if err != nil {
			return nil, err
		}
		return json.Marshal(report)
	case "show":
		report, err := policy.ManageMacOSDirectWhitelist(policy.DirectWhitelistRequest{
			ConfigPath: policy.DefaultConfigPath, Action: "show",
		}, nil)
		if err != nil {
			return nil, err
		}
		return json.Marshal(report)
	case "plan":
		report, err := macos.InstallPlan(policy.DefaultConfigPath)
		if err != nil {
			return nil, err
		}
		return json.Marshal(report)
	default:
		ip, flow, ok := protocol.ParseQuery(action)
		if !ok {
			return nil, errors.New("unsupported read")
		}
		report, err := bootstrap.NewEngine().ExplainFlow(ctx, policy.DefaultConfigPath, true, ip.String(), flow, true)
		if err != nil {
			return nil, err
		}
		return json.Marshal(report)
	}
}
