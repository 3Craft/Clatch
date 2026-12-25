//go:build !linux

package cli

import "io"

func runHandoff(args []string, _ io.Writer) (inspection, error) {
	return inspection{jsonMode: wantJSON(args)}, unsupportedPlatformError("handoff")
}
