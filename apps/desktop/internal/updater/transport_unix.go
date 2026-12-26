//go:build darwin || linux

package updater

import (
	"net/http"

	"github.com/egoist/mygo/netproxy"
)

func transport() http.RoundTripper { return netproxy.Transport() }
