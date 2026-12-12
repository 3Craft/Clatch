//go:build darwin

package bootstrap

import (
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/macos"
)

// NewEngine registers the host drivers available on this platform.
func NewEngine() *engine.Engine {
	reg := engine.NewRegistry()
	reg.Register(macos.NewDriver())
	return engine.New(reg)
}
