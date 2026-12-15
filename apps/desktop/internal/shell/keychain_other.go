//go:build (windows && (amd64 || arm64)) || (linux && !android && (amd64 || arm64))

package shell

func (a *application) bindScoreKeychain() {}
