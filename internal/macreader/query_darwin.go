// Package macreader implements the two read-only queries in the launchd job.
// Keep engine and policy dependencies out of the desktop application.
package macreader

import (
	"context"
	"encoding/json"
	"errors"

	"clatch-gateway/internal/bootstrap"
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
	default:
		return nil, errors.New("unsupported read")
	}
}
