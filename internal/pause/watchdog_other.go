//go:build !unix

package pause

import "time"

func StartWatchdog(_, _ string, _ time.Duration) (int, error) { return 0, nil }
func CancelWatchdog(_ int)                                    {}
