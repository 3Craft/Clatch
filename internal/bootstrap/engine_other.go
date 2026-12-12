//go:build !linux && !darwin

package bootstrap

import "clatch-gateway/internal/engine"

// NewEngine leaves engine.Driver unbound on offline targets and Windows.
// Windows host operations use winguard independently.
func NewEngine() *engine.Engine {
	return engine.New(nil)
}
