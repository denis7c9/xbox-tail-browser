package lan

import "time"

const (
	DefaultPort       = "8744"
	APIVersion        = "1"
	PairWindowTTL     = 120 * time.Second
	MaxPairFailures   = 3
	MaxTrustedDevices = 16
	MaxClientName     = 64
	MaxBodyBytes      = 16384
	MaxResponseBytes  = 131072
	DeviceTokenPrefix = "xtb1_"
)

// FailureKind classifies Tailscale startup, registration, exit-node, and route failures.
const (
	FailureNone                 = ""
	FailureNetworkUnreachable   = "network_unreachable"
	FailureRegistrationRequired = "registration_required"
	FailureAuthFailed           = "auth_failed"
	FailureApprovalPending      = "approval_pending"
	FailureExitNodeUnavailable  = "exit_node_unavailable"
	FailureInvalidExitNode      = "invalid_exit_node"
	FailureRouteUnavailable     = "route_unavailable"
	FailureCanceled             = "canceled"
	FailureInternal             = "internal"
)

// TailscaleStatus is the public, secret-free status of the embedded tsnet tunnel on Xbox.
type TailscaleStatus struct {
	State           string    `json:"state"`
	Registered      bool      `json:"registered"`
	Connected       bool      `json:"connected"`
	HasExit         bool      `json:"has_exit"`
	ExitIP          string    `json:"exit_ip,omitempty"`
	ExitNodeID      string    `json:"exit_node_id,omitempty"`
	ExitOnline      bool      `json:"exit_online"`
	RouteReady      bool      `json:"route_ready"`
	TailscaleIPs    []string  `json:"tailscale_ips,omitempty"`
	Hostname        string    `json:"hostname,omitempty"`
	Generation      int64     `json:"generation"`
	Stability       string    `json:"stability,omitempty"`
	FailureKind     string    `json:"failure_kind,omitempty"`
	Message         string    `json:"message,omitempty"`
	Hint            string    `json:"hint,omitempty"`
	RecoveryAttempt int       `json:"recovery_attempt,omitempty"`
	RecoveryMax     int       `json:"recovery_max,omitempty"`
	AutoRecovering  bool      `json:"auto_recovering,omitempty"`
	UIStage         string    `json:"ui_stage,omitempty"`
	WorkerStage     string    `json:"worker_stage,omitempty"`
	UIHeartbeatAt   time.Time `json:"ui_heartbeat_at,omitempty"`
	FetchCount      int64     `json:"fetch_count,omitempty"`
	FetchInflight   int64     `json:"fetch_inflight,omitempty"`
	FetchLastStatus int       `json:"fetch_last_status,omitempty"`
	FetchLastError  string    `json:"fetch_last_error,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ExitNodeInfo describes a candidate Exit Node on the tailnet.
type ExitNodeInfo struct {
	ID           string   `json:"id,omitempty"`
	Hostname     string   `json:"hostname"`
	DNSName      string   `json:"dns_name,omitempty"`
	IP           string   `json:"ip"`
	TailscaleIPs []string `json:"tailscale_ips,omitempty"`
	Online       bool     `json:"online"`
	Active       bool     `json:"active"`
}

// SetupRequest is sent by a paired, trusted PC over pinned TLS 1.3 to configure Xbox.
// AuthKey is optional and must only be supplied when Xbox is not yet registered.
type SetupRequest struct {
	AuthKey   string `json:"auth_key,omitempty"`
	ExitIP    string `json:"exit_ip,omitempty"`
	ClearExit bool   `json:"clear_exit,omitempty"`
}

// ExitNodeSetRequest switches or clears the Exit Node on Xbox.
type ExitNodeSetRequest struct {
	ExitIP string `json:"exit_ip"`
}

// ActionResponse is returned by LAN management endpoints.
type ActionResponse struct {
	OK      bool            `json:"ok"`
	Code    string          `json:"code"`
	Message string          `json:"message,omitempty"`
	Hint    string          `json:"hint,omitempty"`
	Status  TailscaleStatus `json:"status"`
}

// ExitNodesResponse is returned by GET /v1/exit-nodes.
type ExitNodesResponse struct {
	OK        bool           `json:"ok"`
	ActiveIP  string         `json:"active_ip,omitempty"`
	ExitNodes []ExitNodeInfo `json:"exit_nodes"`
}

// TrustedDevice is persisted on Xbox with only the SHA-256 hash of the bearer token.
type TrustedDevice struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	IP              string    `json:"ip"`
	TokenHash       string    `json:"token_hash"`
	ClientPubSHA256 string    `json:"client_pub_sha256,omitempty"`
	PairedAt        time.Time `json:"paired_at"`
	LastSeen        time.Time `json:"last_seen"`
}

// PublicDevice is the secret-free view returned by GET /v1/devices.
type PublicDevice struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	IP              string    `json:"ip"`
	ClientPubSHA256 string    `json:"client_pub_sha256,omitempty"`
	PairedAt        time.Time `json:"paired_at"`
	LastSeen        time.Time `json:"last_seen"`
}

// PendingPairView describes a mutually verified pairing request awaiting explicit TV approval.
type PendingPairView struct {
	ID                string `json:"id"`
	ClientName        string `json:"client_name"`
	ClientIP          string `json:"client_ip"`
	SAS               string `json:"sas"`
	ClientFingerprint string `json:"client_fingerprint"`
	RemainingSec      int    `json:"remaining_sec"`
}

// Snapshot is polled by the Xbox UWP UI via tailbridge.dll.
type Snapshot struct {
	Seq                 uint64           `json:"seq"`
	LANReady            bool             `json:"lan_ready"`
	LANPort             string           `json:"lan_port,omitempty"`
	LANAddresses        []string         `json:"lan_addresses,omitempty"`
	LANError            string           `json:"lan_error,omitempty"`
	CertFingerprint     string           `json:"cert_fingerprint,omitempty"`
	TrustedCount        int              `json:"trusted_count"`
	PairingOpen         bool             `json:"pairing_open"`
	PairingCode         string           `json:"pairing_code,omitempty"`
	PairingRemainingSec int              `json:"pairing_remaining_sec,omitempty"`
	PendingPair         *PendingPairView `json:"pending_pair,omitempty"`
	Tailscale           TailscaleStatus  `json:"tailscale"`
}
