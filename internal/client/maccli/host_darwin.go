package maccli

import "clatch-gateway/internal/system"

// New uses the system's administrator prompt. Neither the executable path nor
// the process launcher is configurable by callers or by desktop preferences.
func New() *Host {
	return &Host{run: system.CommandStdoutContext}
}
