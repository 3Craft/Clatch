package winguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrNotInstalled distinguishes a missing Clatch sublayer from a failed
// inspection, including missing permissions or unexpected filter contents.
var ErrNotInstalled = errors.New("Windows egress guard is not installed")

// ReadConfig reads the same strict policy format for the CLI and desktop app.
func ReadConfig(path string) (Config, error) {
	var cfg Config
	file, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("read Windows guard config: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return cfg, errors.New("trailing JSON in Windows guard config")
	}
	if cfg.DirectCIDRs == nil {
		return cfg, errors.New("Windows guard config requires a direct_cidrs array")
	}
	if err := validateInterfaceIdentity(cfg.ExcludedInterface); err != nil {
		return cfg, err
	}
	return cfg, nil
}
