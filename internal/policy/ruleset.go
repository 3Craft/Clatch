package policy

import "net/netip"

// Policy rule flags shared across all Clatch topologies and encoded identically
// into the Linux eBPF LPM trie (see bpf/guard.h).
const (
	FlagDirect uint32 = 1 << iota
	FlagLAN
	FlagLocal
	FlagDiagnosticClient
	FlagDiagnosticDestination
)

// Capacity limits aligned with bpf/guard.h (POLICY_MAX = 20000).
const (
	MaxPolicyEntries  = 20000
	MaxSourcePrefixes = 18999
)

// RuleSet maps canonical network prefixes to their Clatch policy flag bitmask.
// It is platform-agnostic; internal/guard converts it to/from eBPF LPM keys.
type RuleSet map[netip.Prefix]uint32

// EnforcementLayer identifies which data-plane mechanism enforces a RuleSet.
type EnforcementLayer string

const (
	EnforcementLinuxDualLayer EnforcementLayer = "linux"
	EnforcementMacOSPF        EnforcementLayer = "macos_pf"
)

// ExplainOptions customizes human-readable explanations for a topology.
type ExplainOptions struct {
	Enforcement EnforcementLayer
	BlockLANDNS bool
}
