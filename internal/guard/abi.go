package guard

// ABI constants matching bpf/guard.h and bpf/guard.bpf.c.
const (
	// EmbeddedObjectPath selects the in-binary embedded eBPF ELF object.
	EmbeddedObjectPath = "-"

	ProgramGateway = "gateway_egress"
	ProgramWAN     = "wan_egress"

	MapPolicySets = "policy_sets"
	MapSettings   = "settings"
	MapCounters   = "counters"

	PrefixKeySize      = 24
	MapKeySize         = 4
	MapValueSize       = 4
	SettingsSize       = 12
	LegacySettingsSize = 8
	CounterValueSize   = 8
)

// Settings matches struct guard_settings in bpf/guard.h (12 bytes).
type Settings struct {
	DiagnosticUID     uint32 `json:"diagnostic_uid"`
	PublicIPv6        uint32 `json:"public_ipv6"`
	TrustedTUNIfindex uint32 `json:"trusted_tun_ifindex"`
}

var mapNames = [...]string{MapPolicySets, MapSettings, MapCounters}

var counterNames = [...]string{
	"allow_direct", "allow_return", "allow_diagnostic", "allow_arp", "allow_ndp",
	"deny_destination", "deny_return", "deny_parse", "deny_ipv6", "deny_policy",
}
