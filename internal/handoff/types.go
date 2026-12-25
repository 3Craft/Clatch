package handoff

import (
	"context"
	"net/netip"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
)

const (
	EventSchemaVersion = 1

	DirectionFailover = "failover"
	DirectionFailback = "failback"
	DirectionSwitch   = "switch"
	DirectionBaseline = "baseline"

	GuardStatusVerified    = "verified"
	GuardStatusUnprotected = "unprotected"
	GuardStatusQuarantined = "quarantined"
	GuardStatusUnknown     = "unknown"

	ConfidenceConfirmed  = "confirmed"
	ConfidenceEstimated  = "estimated"
	ConfidenceUnobserved = "unobserved"
	ConfidenceTimeout    = "timeout"
	ConfidenceDegraded   = "degraded"

	OriginNetlinkLinkDown = "netlink_link_down"
	OriginNetlinkRoute    = "netlink_route_change"
	OriginPollDetect      = "poll_detect"
	OriginManualCheck     = "manual_check"
	OriginFailbackDrain   = "failback_drain_timer"
)

// UplinkRef identifies an uplink at a point in time without leaking user targets or secrets.
type UplinkRef struct {
	Network string `json:"network,omitempty"`
	Device  string `json:"device,omitempty"`
	Ifindex int    `json:"ifindex,omitempty"`
}

// UplinkState represents the live kernel link/address view of one configured uplink.
type UplinkState struct {
	Network    string     `json:"network"`
	Device     string     `json:"device"`
	Present    bool       `json:"present"`
	Up         bool       `json:"up"`
	Carrier    bool       `json:"carrier"`
	Ifindex    int        `json:"ifindex,omitempty"`
	IPv4       netip.Addr `json:"ipv4,omitempty"`
	Gateway    netip.Addr `json:"gateway,omitempty"`
	GuardState string     `json:"guard_state,omitempty"`
}

// Snapshot is a point-in-time observation of routed uplinks and actual proxy routing.
type Snapshot struct {
	ObservedAt        time.Time              `json:"observed_at"`
	Origin            string                 `json:"origin"`
	DefaultDevice     string                 `json:"default_device,omitempty"`
	ProxyDevice       string                 `json:"proxy_device,omitempty"`
	ProxyRouteVia     string                 `json:"proxy_route_via,omitempty"`
	ProxyRouteUnknown bool                   `json:"proxy_route_unknown,omitempty"`
	Uplinks           map[string]UplinkState `json:"uplinks"`
	KernelDrops       map[string]uint64      `json:"kernel_drops,omitempty"`
}

// A missing or split proxy route must never fall back to an unrelated default route.
func (s Snapshot) ActiveUplinkDevice() string {
	if s.ProxyRouteUnknown {
		return ""
	}
	if s.ProxyDevice != "" {
		return s.ProxyDevice
	}
	return s.DefaultDevice
}

// GuardCheckResult represents an independent check of shared rules plus one target uplink.
type GuardCheckResult struct {
	CommonOK    bool   `json:"common_ok"`
	Protected   bool   `json:"protected"`
	Quarantined bool   `json:"quarantined,omitempty"`
	Present     bool   `json:"present"`
	Ifindex     int    `json:"ifindex,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// CleanupRequest describes an old-uplink preview. The Linux implementation
// rejects any non-dry-run request. Only the separate reconnect command acts.
type CleanupRequest struct {
	OldDevice         string
	OldSourceIP       netip.Addr
	ProxyProcesses    []string
	ProtectedPrefixes []netip.Prefix
	// OnlyDestinations restricts both directions to operator-supplied proxy peers.
	OnlyDestinations []netip.Prefix
	DryRun           bool
}

// CleanupResult reports exact counts for kernel socket and conntrack inspection/cleanup.
type CleanupResult struct {
	SocketCandidates    int    `json:"socket_candidates"`
	SocketsClosed       int    `json:"sockets_closed"`
	SocketsRemaining    int    `json:"sockets_remaining"`
	ConntrackCandidates int    `json:"conntrack_candidates"`
	ConntrackClosed     int    `json:"conntrack_closed"`
	ConntrackRemaining  int    `json:"conntrack_remaining"`
	SkippedReason       string `json:"skipped_reason,omitempty"`
	Error               string `json:"error,omitempty"`
}

// ProbeResult captures business recovery measurements through the real proxy path.
type ProbeResult struct {
	Attempted        bool   `json:"attempted"`
	Succeeded        bool   `json:"succeeded"`
	DirectForbidden  bool   `json:"direct_forbidden"`
	Attempts         int    `json:"attempts"`
	HTTPStatus       int    `json:"http_status,omitempty"`
	LocalProxyTCPMS  *int64 `json:"local_proxy_tcp_ms,omitempty"`
	ProxyTCPMS       *int64 `json:"proxy_tcp_ms,omitempty"`
	ProxyReadyMS     *int64 `json:"proxy_ready_ms,omitempty"`
	Confidence       string `json:"confidence"`
	ConfidenceReason string `json:"confidence_reason,omitempty"`
	Error            string `json:"error,omitempty"`
}

// Event is the generic, sanitized structured NDJSON record emitted for each handoff decision.
// It intentionally excludes credentials, subscriptions, client IPs, user targets, and full socket tuples,
// and does not couple to any specific external log platform.
type Event struct {
	Schema            int    `json:"schema"`
	Timestamp         string `json:"timestamp"`
	ClockDomain       string `json:"clock_domain"`
	ObservationOrigin string `json:"observation_origin"`

	EventID       string    `json:"event_id"`
	Generation    uint64    `json:"generation"`
	Direction     string    `json:"direction"`
	TriggerReason string    `json:"trigger_reason"`
	Mode          string    `json:"mode"`
	EffectiveMode string    `json:"effective_mode"`
	OldUplink     UplinkRef `json:"old_uplink"`
	NewUplink     UplinkRef `json:"new_uplink"`

	GuardStatus string `json:"guard_status"`
	GuardReason string `json:"guard_reason,omitempty"`
	Action      string `json:"action"`

	CandidateCount       int    `json:"candidate_count"`
	ConntrackMatches     int    `json:"conntrack_matches,omitempty"`
	MihomoHints          int    `json:"mihomo_hints,omitempty"`
	ClosedCount          int    `json:"closed_count"`
	RemainingCount       int    `json:"remaining_count"`
	SocketClosedCount    int    `json:"socket_closed_count"`
	ConntrackClosedCount int    `json:"conntrack_closed_count"`
	MihomoClosedCount    int    `json:"mihomo_closed_count"`
	SkipReason           string `json:"skip_reason,omitempty"`

	RouteSeenMS     *int64 `json:"route_seen_ms,omitempty"`
	LocalProxyTCPMS *int64 `json:"local_proxy_tcp_ms,omitempty"`
	ProxyTCPMS      *int64 `json:"proxy_tcp_ms,omitempty"`
	ProxyReadyMS    *int64 `json:"proxy_ready_ms,omitempty"`
	DrainMS         *int64 `json:"drain_ms,omitempty"`

	Confidence       string `json:"confidence"`
	ConfidenceReason string `json:"confidence_reason,omitempty"`

	KernelGuardDropsDelta    uint64 `json:"kernel_guard_drops_delta"`
	ExternalLeakVerification string `json:"external_leak_verification"`
}

// MihomoStatusSummary summarizes read-only inspection of the external Mihomo controller.
type MihomoStatusSummary struct {
	Configured        bool   `json:"configured"`
	Reachable         bool   `json:"reachable"`
	Version           string `json:"version,omitempty"`
	Meta              bool   `json:"meta,omitempty"`
	ConnectionCount   int    `json:"connection_count,omitempty"`
	EvidenceAvailable bool   `json:"evidence_available"`
	AttributionNote   string `json:"attribution_note,omitempty"`
	Error             string `json:"error,omitempty"`
}

// StatusReport is the read-only inspection payload returned by `clatch handoff status`.
type StatusReport struct {
	Config            string                 `json:"config"`
	Mode              string                 `json:"mode"`
	EffectiveMode     string                 `json:"effective_mode"`
	HandoverConfirmed bool                   `json:"handover_confirmed"`
	ActiveUplink      UplinkRef              `json:"active_uplink"`
	DefaultDevice     string                 `json:"default_device,omitempty"`
	ProxyDevice       string                 `json:"proxy_device,omitempty"`
	Guard             GuardCheckResult       `json:"guard"`
	Uplinks           map[string]UplinkState `json:"uplinks,omitempty"`
	Mihomo            MihomoStatusSummary    `json:"mihomo"`
	Issues            []string               `json:"issues,omitempty"`
	Warnings          []string               `json:"warnings,omitempty"`
}

// Interfaces for dependency injection and deterministic offline testing.

type Snapshotter interface {
	Snapshot(ctx context.Context, origin string) (Snapshot, error)
}

type GuardChecker interface {
	VerifyTarget(ctx context.Context, network, device string, enforceQuarantine bool) (GuardCheckResult, error)
}

type Cleaner interface {
	InspectAndClean(ctx context.Context, req CleanupRequest) CleanupResult
}

type MihomoController interface {
	Version(ctx context.Context) (proxy.MihomoVersion, error)
	Connections(ctx context.Context) (proxy.MihomoConnectionsSnapshot, error)
}

type Prober interface {
	Probe(ctx context.Context, cfg policy.RoutedConfig, start time.Time) ProbeResult
}

type EventSink interface {
	Emit(ev Event) error
}

// TransitionTrigger represents an external link/route/poll notification delivered to the coordinator.
type TransitionTrigger struct {
	Origin     string
	Reason     string
	ObservedAt time.Time
}
