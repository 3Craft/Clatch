//go:build !unix

package system

import (
	"path/filepath"
	"sync"
)

var (
	fallbackLocksMu sync.Mutex
	fallbackLocks   = map[string]*sync.Mutex{}
)

// WithLock serializes callers per lock path on non-Unix platforms lacking flock(2).
func WithLock(path string, action func() error) error {
	key := filepath.Clean(path)
	fallbackLocksMu.Lock()
	mu, ok := fallbackLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		fallbackLocks[key] = mu
	}
	fallbackLocksMu.Unlock()

	mu.Lock()
	defer mu.Unlock()
	return action()
}
