//go:build !linux

package cli

import "io"

func runReconnect(args []string, _ io.Writer) (inspection, error) {
	return inspection{jsonMode: wantJSON(args)}, unsupportedPlatformError("reconnect")
}
