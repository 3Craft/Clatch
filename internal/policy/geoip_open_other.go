//go:build !unix

package policy

import "os"

func openGeoIPFile(path string) (*os.File, error) { return os.Open(path) }
