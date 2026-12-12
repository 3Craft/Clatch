// Package identity owns Clatch's product identifiers. Packaging manifests
// that cannot import Go are checked against these constants by contract tests.
package identity

const (
	Root    = "work.ontology.clatch"
	Menu    = Root + ".menu"
	Reader  = Root + ".reader"
	Watch   = Root + ".watch"
	Guard   = Root + ".guard"
	CLI     = Root + ".cli"
	Desktop = Root + ".desktop"

	// Compatibility with existing installations. The old watch label followed the PF anchor.
	LegacyMenu   = "org.3craft.clatch.menu"
	LegacyReader = "org.3craft.clatch.reader"
	LegacyGuard  = "com.clatch.guard"
)
