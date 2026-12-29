package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/tunnelidentity"
)

const (
	TunnelStateActive    = "active"
	TunnelStateDraining  = "draining"
	TunnelStateSuspended = "suspended"

	ForwardDesiredActive   = "active"
	ForwardDesiredInactive = "inactive"
	ForwardDesiredDeleted  = "deleted"

	ForwardObservedPending        = "pending"
	ForwardObservedProvisioning   = "provisioning"
	ForwardObservedActive         = "active"
	ForwardObservedSuspended      = "suspended"
	ForwardObservedCleanupPending = "cleanup_pending"
	ForwardObservedError          = "error"

	ForwardNetworkTCP    = "tcp"
	ForwardNetworkUDP    = "udp"
	ForwardNetworkTCPUDP = "tcp_udp"

	ForwardSourcePortECMPOff        = "off"
	ForwardSourcePortECMPObserve    = "observe"
	ForwardSourcePortECMPAuto       = "auto"
	ForwardSourcePortECMPPercentile = "percentile"
)

func NormalizeForwardSourcePortECMPMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ForwardSourcePortECMPAuto:
		return ForwardSourcePortECMPAuto, true
	case ForwardSourcePortECMPOff:
		return ForwardSourcePortECMPOff, true
	case ForwardSourcePortECMPObserve:
		return ForwardSourcePortECMPObserve, true
	case ForwardSourcePortECMPPercentile:
		return ForwardSourcePortECMPPercentile, true
	default:
		return "", false
	}
}

var (
	ErrTunnelTemplateNotFound        = errors.New("tunnel template not found")
	ErrTunnelGrantNotFound           = errors.New("tunnel grant not found")
	ErrUserForwardNotFound           = errors.New("forward not found")
	ErrForwardingConflict            = errors.New("forwarding resource conflict")
	ErrForwardingForbidden           = errors.New("forwarding operation is not allowed")
	ErrForwardingLimit               = errors.New("forwarding limit reached")
	ErrForwardingInvalid             = errors.New("invalid forwarding argument")
	ErrForwardingBillingModeConflict = fmt.Errorf(
		"%w: billing mode cannot change after usage is recorded", ErrForwardingConflict,
	)
)

const forwardBilledUsageExpression = `(CASE f.billing_mode_snapshot
 WHEN 'both' THEN u.uplink_bytes + u.downlink_bytes
 WHEN 'upload' THEN u.uplink_bytes
 WHEN 'download' THEN u.downlink_bytes
 ELSE 0 END) * f.traffic_multiplier_milli_snapshot / 1000`

type TunnelTemplate struct {
	ID                      int64               `json:"id"`
	PublicID                string              `json:"public_id"`
	Name                    string              `json:"name"`
	Description             string              `json:"description"`
	State                   string              `json:"state"`
	Network                 string              `json:"network"`
	BillingMode             string              `json:"billing_mode"`
	TrafficMultiplierMilli  int                 `json:"traffic_multiplier_milli"`
	MaxTotalForwards        int                 `json:"max_total_forwards"`
	AllowManagedTarget      bool                `json:"allow_managed_target"`
	AllowCustomPublicTarget bool                `json:"allow_custom_public_target"`
	PortRangeStart          int                 `json:"port_range_start"`
	PortRangeEnd            int                 `json:"port_range_end"`
	ECMPSensitivity         string              `json:"ecmp_sensitivity"`
	Version                 int64               `json:"version"`
	CreatedBy               string              `json:"created_by"`
	CreatedAt               time.Time           `json:"created_at"`
	UpdatedAt               time.Time           `json:"updated_at"`
	Hops                    []TunnelTemplateHop `json:"hops"`
}

const (
	TunnelStrategySingle        = "single"
	TunnelStrategyFailover      = "failover"
	TunnelStrategyRoundRobin    = "round_robin"
	TunnelStrategyLowestLatency = "lowest_latency"

	TunnelECMPSensitivityStandard = "standard"
	TunnelECMPSensitivityHigh     = "high"
	TunnelECMPSensitivityUltra    = "ultra"
)

type TunnelHopMember struct {
	ServerID    int64  `json:"server_id"`
	ServerName  string `json:"server_name,omitempty"`
	Priority    int    `json:"priority"`
	Weight      int    `json:"weight"`
	ConnectHost string `json:"connect_host,omitempty"`
}

// TunnelTemplateHop is one hop group: one or more parallel member servers.
// ServerID/ServerName/ConnectHost mirror the first member for compatibility.
type TunnelTemplateHop struct {
	ID          int64             `json:"id"`
	TunnelID    int64             `json:"tunnel_id"`
	Position    int               `json:"position"`
	ServerID    int64             `json:"server_id"`
	ServerName  string            `json:"server_name,omitempty"`
	ConnectHost string            `json:"connect_host,omitempty"`
	Strategy    string            `json:"strategy"`
	Members     []TunnelHopMember `json:"members,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
}

// EffectiveMembers returns the member list, synthesizing a single member
// from the legacy fields when Members is empty.
func (h TunnelTemplateHop) EffectiveMembers() []TunnelHopMember {
	if len(h.Members) > 0 {
		return h.Members
	}
	return []TunnelHopMember{{ServerID: h.ServerID, ServerName: h.ServerName, ConnectHost: h.ConnectHost, Weight: 1}}
}

func (h TunnelTemplateHop) EffectiveStrategy() string {
	if h.Strategy != "" {
		return h.Strategy
	}
	if len(h.EffectiveMembers()) > 1 {
		return TunnelStrategyFailover
	}
	return TunnelStrategySingle
}

type UserTunnelGrant struct {
	ID                        int64           `json:"id"`
	PublicID                  string          `json:"public_id"`
	Username                  string          `json:"username"`
	TunnelID                  int64           `json:"tunnel_id"`
	Enabled                   bool            `json:"enabled"`
	StartsAt                  time.Time       `json:"starts_at"`
	ExpiresAt                 *time.Time      `json:"expires_at,omitempty"`
	MaxActiveForwards         int             `json:"max_active_forwards"`
	PerForwardSpeedMbps       float64         `json:"per_forward_speed_mbps"`
	PerForwardConnectionLimit int             `json:"per_forward_connection_limit"`
	TrafficLimitBytes         int64           `json:"traffic_limit_bytes"`
	BillingModeOverride       *string         `json:"billing_mode_override,omitempty"`
	AllowManagedTarget        bool            `json:"allow_managed_target"`
	AllowCustomPublicTarget   bool            `json:"allow_custom_public_target"`
	SourceType                string          `json:"source_type"`
	SourcePackageID           *int64          `json:"source_package_id,omitempty"`
	Version                   int64           `json:"version"`
	CreatedBy                 string          `json:"created_by"`
	CreatedAt                 time.Time       `json:"created_at"`
	UpdatedAt                 time.Time       `json:"updated_at"`
	Tunnel                    *TunnelTemplate `json:"tunnel,omitempty"`
	ActiveForwardCount        int             `json:"active_forward_count"`
	UsedBytes                 int64           `json:"used_bytes"`
	State                     string          `json:"state"`
}

func (g UserTunnelGrant) StateAt(now time.Time, userEnabled bool, tunnelState string, usedBytes int64) string {
	if !userEnabled {
		return "user_disabled"
	}
	if now.Before(g.StartsAt) {
		return "scheduled"
	}
	if g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
		return "expired"
	}
	if !g.Enabled {
		return "suspended"
	}
	if g.TrafficLimitBytes > 0 && usedBytes >= g.TrafficLimitBytes {
		return "over_limit"
	}
	switch tunnelState {
	case TunnelStateActive:
		return "active"
	case TunnelStateDraining:
		return "tunnel_draining"
	default:
		return "tunnel_unavailable"
	}
}

type UserForwardRule struct {
	ID                             int64            `json:"id"`
	PublicID                       string           `json:"public_id"`
	GrantID                        int64            `json:"grant_id"`
	Username                       string           `json:"username"`
	Name                           string           `json:"name"`
	TargetType                     string           `json:"target_type"`
	TargetNodeID                   int64            `json:"target_node_id"`
	TargetHost                     string           `json:"target_host"`
	TargetPort                     int              `json:"target_port"`
	Network                        string           `json:"network"`
	SourcePortECMPMode             string           `json:"source_port_ecmp_mode"`
	SourceCIDRs                    []string         `json:"source_cidrs"`
	RequestedEntryPort             int              `json:"requested_entry_port"`
	AllocatedEntryPort             int              `json:"allocated_entry_port"`
	DesiredState                   string           `json:"desired_state"`
	ObservedState                  string           `json:"observed_state"`
	SuspendReason                  string           `json:"suspend_reason"`
	Generation                     int64            `json:"generation"`
	AppliedGeneration              int64            `json:"applied_generation"`
	EffectiveExpiresAt             *time.Time       `json:"effective_expires_at,omitempty"`
	BillingModeSnapshot            string           `json:"billing_mode_snapshot"`
	TrafficMultiplierMilliSnapshot int              `json:"traffic_multiplier_milli_snapshot"`
	LastErrorCode                  string           `json:"last_error_code,omitempty"`
	LastErrorDetail                string           `json:"last_error_detail,omitempty"`
	CreatedAt                      time.Time        `json:"created_at"`
	UpdatedAt                      time.Time        `json:"updated_at"`
	Hops                           []UserForwardHop `json:"hops,omitempty"`
}

type UserForwardHop struct {
	ID                int64     `json:"id"`
	ForwardID         int64     `json:"forward_id"`
	TemplateHopID     int64     `json:"template_hop_id"`
	Position          int       `json:"position"`
	MemberIndex       int       `json:"member_index"`
	Priority          int       `json:"priority"`
	Weight            int       `json:"weight"`
	Strategy          string    `json:"strategy,omitempty"`
	ConnectHost       string    `json:"connect_host,omitempty"`
	ServerID          int64     `json:"server_id"`
	ServerName        string    `json:"server_name,omitempty"`
	ResourceID        string    `json:"resource_id"`
	ResourceTag       string    `json:"resource_tag"`
	ListenPort        int       `json:"listen_port"`
	NextHost          string    `json:"next_host"`
	NextPort          int       `json:"next_port"`
	DesiredState      string    `json:"desired_state"`
	ObservedState     string    `json:"observed_state"`
	Generation        int64     `json:"generation"`
	AppliedGeneration int64     `json:"applied_generation"`
	RetryCount        int       `json:"retry_count"`
	LastError         string    `json:"last_error,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type ForwardUsage struct {
	ForwardID      int64     `json:"forward_id"`
	CycleStartedAt time.Time `json:"cycle_started_at"`
	UplinkBytes    int64     `json:"uplink_bytes"`
	DownlinkBytes  int64     `json:"downlink_bytes"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type ForwardAuditEvent struct {
	ID         int64     `json:"id"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	EntityType string    `json:"entity_type"`
	EntityID   int64     `json:"entity_id"`
	Username   string    `json:"username"`
	Details    string    `json:"details,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

func forwardingID(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%s%x", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(b)
}

func (r *TrafficRepository) migrateForwarding() error {
	const schema = `
CREATE TABLE IF NOT EXISTS node_forward_targets (
 node_id INTEGER PRIMARY KEY, target_node_id INTEGER NOT NULL,
 target_host TEXT NOT NULL DEFAULT '',
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(node_id != target_node_id)
);
CREATE TABLE IF NOT EXISTS tunnel_templates (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','draining','suspended')),
 network TEXT NOT NULL DEFAULT 'tcp_udp' CHECK(network IN ('tcp','tcp_udp')),
 billing_mode TEXT NOT NULL DEFAULT 'both' CHECK(billing_mode IN ('download','upload','both')),
 traffic_multiplier_milli INTEGER NOT NULL DEFAULT 1000 CHECK(traffic_multiplier_milli > 0),
 max_total_forwards INTEGER NOT NULL DEFAULT 0 CHECK(max_total_forwards >= 0),
 allow_managed_target INTEGER NOT NULL DEFAULT 1 CHECK(allow_managed_target IN (0,1)),
 allow_custom_public_target INTEGER NOT NULL DEFAULT 0 CHECK(allow_custom_public_target IN (0,1)),
	port_range_start INTEGER NOT NULL DEFAULT 1024 CHECK(port_range_start BETWEEN 1 AND 65535),
	port_range_end INTEGER NOT NULL DEFAULT 65535 CHECK(port_range_end BETWEEN 1 AND 65535),
 version INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(port_range_start <= port_range_end)
);
CREATE TABLE IF NOT EXISTS tunnel_template_hops (
 id INTEGER PRIMARY KEY AUTOINCREMENT, tunnel_id INTEGER NOT NULL,
 position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7), server_id INTEGER NOT NULL,
 connect_host TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 member_index INTEGER NOT NULL DEFAULT 0, priority INTEGER NOT NULL DEFAULT 0,
 weight INTEGER NOT NULL DEFAULT 1, strategy TEXT NOT NULL DEFAULT 'single',
 UNIQUE(tunnel_id, position, member_index)
);
CREATE INDEX IF NOT EXISTS idx_tunnel_hops_server ON tunnel_template_hops(server_id);
CREATE TABLE IF NOT EXISTS user_tunnel_grants (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 username TEXT NOT NULL, tunnel_id INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
 starts_at TIMESTAMP NOT NULL, expires_at TIMESTAMP,
 max_active_forwards INTEGER NOT NULL DEFAULT 1 CHECK(max_active_forwards >= 0),
 per_forward_speed_mbps REAL NOT NULL DEFAULT 0 CHECK(per_forward_speed_mbps >= 0),
 per_forward_connection_limit INTEGER NOT NULL DEFAULT 0 CHECK(per_forward_connection_limit >= 0),
 traffic_limit_bytes INTEGER NOT NULL DEFAULT 0 CHECK(traffic_limit_bytes >= 0),
 billing_mode_override TEXT NOT NULL CHECK(billing_mode_override IN ('download','upload','both')),
 allow_managed_target INTEGER NOT NULL DEFAULT 1,
 allow_custom_public_target INTEGER NOT NULL DEFAULT 0 CHECK(allow_custom_public_target IN (0,1)),
 source_type TEXT NOT NULL DEFAULT 'manual', source_package_id INTEGER,
 version INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(username, tunnel_id)
);
CREATE INDEX IF NOT EXISTS idx_tunnel_grants_user ON user_tunnel_grants(username, enabled);
CREATE TABLE IF NOT EXISTS user_forward_rules (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 grant_id INTEGER NOT NULL, username TEXT NOT NULL, name TEXT NOT NULL,
 target_type TEXT NOT NULL DEFAULT 'managed_node' CHECK(target_type IN ('managed_node', 'custom')), target_node_id INTEGER NOT NULL DEFAULT 0,
 target_host TEXT NOT NULL, target_port INTEGER NOT NULL CHECK(target_port BETWEEN 1 AND 65535),
 network TEXT NOT NULL DEFAULT 'tcp_udp' CHECK(network IN ('tcp','tcp_udp')),
 source_cidrs TEXT NOT NULL DEFAULT '[]',
	requested_entry_port INTEGER NOT NULL DEFAULT 0 CHECK(requested_entry_port = 0 OR requested_entry_port BETWEEN 1 AND 65535),
 allocated_entry_port INTEGER NOT NULL DEFAULT 0,
 desired_state TEXT NOT NULL DEFAULT 'active' CHECK(desired_state IN ('active','inactive','deleted')),
 observed_state TEXT NOT NULL DEFAULT 'pending' CHECK(observed_state IN ('pending','provisioning','active','suspended','cleanup_pending','error')),
 suspend_reason TEXT NOT NULL DEFAULT 'none', generation INTEGER NOT NULL DEFAULT 1,
 applied_generation INTEGER NOT NULL DEFAULT 0, effective_expires_at TIMESTAMP,
 billing_mode_snapshot TEXT NOT NULL CHECK(billing_mode_snapshot IN ('download','upload','both')),
 traffic_multiplier_milli_snapshot INTEGER NOT NULL,
 last_error_code TEXT NOT NULL DEFAULT '', last_error_detail TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_forwards_user ON user_forward_rules(username, desired_state);
CREATE INDEX IF NOT EXISTS idx_forwards_grant ON user_forward_rules(grant_id, desired_state);
CREATE TABLE IF NOT EXISTS user_forward_hops (
 id INTEGER PRIMARY KEY AUTOINCREMENT, forward_id INTEGER NOT NULL, template_hop_id INTEGER NOT NULL,
 position INTEGER NOT NULL, server_id INTEGER NOT NULL, resource_id TEXT NOT NULL UNIQUE,
 resource_tag TEXT NOT NULL UNIQUE,
 listen_port INTEGER NOT NULL, next_host TEXT NOT NULL DEFAULT '', next_port INTEGER NOT NULL DEFAULT 0,
 desired_state TEXT NOT NULL DEFAULT 'active', observed_state TEXT NOT NULL DEFAULT 'pending',
 generation INTEGER NOT NULL DEFAULT 1, applied_generation INTEGER NOT NULL DEFAULT 0,
 retry_count INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 member_index INTEGER NOT NULL DEFAULT 0, priority INTEGER NOT NULL DEFAULT 0,
 weight INTEGER NOT NULL DEFAULT 1, strategy TEXT NOT NULL DEFAULT 'single',
 connect_host TEXT NOT NULL DEFAULT '',
 UNIQUE(forward_id, position, member_index)
);
CREATE INDEX IF NOT EXISTS idx_forward_hops_server ON user_forward_hops(server_id, desired_state);
CREATE TABLE IF NOT EXISTS server_port_allocations (
 id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, network TEXT NOT NULL,
 port INTEGER NOT NULL, owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL,
 state TEXT NOT NULL DEFAULT 'reserved', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(server_id, network, port), UNIQUE(owner_type, owner_id, network)
);
CREATE TABLE IF NOT EXISTS user_forward_usage (
 forward_id INTEGER PRIMARY KEY, cycle_started_at TIMESTAMP NOT NULL,
 uplink_bytes INTEGER NOT NULL DEFAULT 0, downlink_bytes INTEGER NOT NULL DEFAULT 0,
 last_raw_uplink INTEGER NOT NULL DEFAULT 0, last_raw_downlink INTEGER NOT NULL DEFAULT 0,
 counter_epoch TEXT NOT NULL DEFAULT '', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS user_tunnel_grant_usage_archive (
 grant_id INTEGER PRIMARY KEY, billed_bytes INTEGER NOT NULL DEFAULT 0 CHECK(billed_bytes >= 0),
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS tunnel_audit_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL,
 entity_type TEXT NOT NULL, entity_id INTEGER NOT NULL, username TEXT NOT NULL DEFAULT '',
 details TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tunnel_audit_entity ON tunnel_audit_events(entity_type, entity_id, created_at DESC);
`
	if _, err := r.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate forwarding: %w", err)
	}
	if err := r.ensureTableColumn("node_forward_targets", "target_host", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate forwarding target host: %w", err)
	}
	if err := r.ensureTableColumn("user_forward_rules", "source_cidrs", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate user_forward_rules.source_cidrs: %w", err)
	}
	// These columns must exist before the constraint rebuild copies the grant
	// table. Fresh databases already have them; older databases gain them here.
	if err := r.ensureTableColumn("user_tunnel_grants", "source_type", "TEXT NOT NULL DEFAULT 'manual'"); err != nil {
		return fmt.Errorf("migrate tunnel grant source type: %w", err)
	}
	if err := r.ensureTableColumn("user_tunnel_grants", "source_package_id", "INTEGER"); err != nil {
		return fmt.Errorf("migrate tunnel grant source package: %w", err)
	}
	if err := r.migrateForwardingChecks(); err != nil {
		return err
	}
	if err := r.ensureTableColumn("user_forward_hops", "resource_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate user_forward_hops.resource_id: %w", err)
	}
	if err := r.ensureTableColumn("user_forward_rules", "source_port_ecmp_mode", "TEXT NOT NULL DEFAULT 'auto'"); err != nil {
		return fmt.Errorf("migrate user_forward_rules.source_port_ecmp_mode: %w", err)
	}
	if err := r.ensureTableColumn("tunnel_templates", "ecmp_sensitivity", "TEXT NOT NULL DEFAULT 'standard'"); err != nil {
		return fmt.Errorf("migrate tunnel_templates.ecmp_sensitivity: %w", err)
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_tunnel_grants_package_source ON user_tunnel_grants(username, source_package_id) WHERE source_type = 'package'`); err != nil {
		return fmt.Errorf("migrate tunnel grant source index: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_forward_hops_resource_id ON user_forward_hops(resource_id) WHERE resource_id != ''`); err != nil {
		return fmt.Errorf("migrate user_forward_hops.resource_id index: %w", err)
	}
	if err := r.migrateTunnelHopGroups(); err != nil {
		return err
	}
	if err := r.migrateLegacyForwardedNodes(context.Background()); err != nil {
		return err
	}
	return nil
}

// migrateTunnelHopGroups upgrades hop tables to member rows: each existing
// hop becomes a single-member group (member_index=0, strategy='single'),
// preserving behavior exactly.
func (r *TrafficRepository) migrateTunnelHopGroups() error {
	for _, col := range []struct{ table, name, def string }{
		{"tunnel_template_hops", "member_index", "INTEGER NOT NULL DEFAULT 0"},
		{"tunnel_template_hops", "priority", "INTEGER NOT NULL DEFAULT 0"},
		{"tunnel_template_hops", "weight", "INTEGER NOT NULL DEFAULT 1"},
		{"tunnel_template_hops", "strategy", "TEXT NOT NULL DEFAULT 'single'"},
		{"user_forward_hops", "member_index", "INTEGER NOT NULL DEFAULT 0"},
		{"user_forward_hops", "priority", "INTEGER NOT NULL DEFAULT 0"},
		{"user_forward_hops", "weight", "INTEGER NOT NULL DEFAULT 1"},
		{"user_forward_hops", "strategy", "TEXT NOT NULL DEFAULT 'single'"},
		{"user_forward_hops", "connect_host", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := r.ensureTableColumn(col.table, col.name, col.def); err != nil {
			return fmt.Errorf("migrate %s.%s: %w", col.table, col.name, err)
		}
	}
	// Old schemas have UNIQUE(tunnel_id,position) / UNIQUE(forward_id,position)
	// which forbid member rows; rebuild those tables without them.
	for _, rebuild := range []struct{ table, create, cols string }{
		{"tunnel_template_hops", `CREATE TABLE tunnel_template_hops_new (
 id INTEGER PRIMARY KEY AUTOINCREMENT, tunnel_id INTEGER NOT NULL,
 position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7), server_id INTEGER NOT NULL,
 connect_host TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 member_index INTEGER NOT NULL DEFAULT 0, priority INTEGER NOT NULL DEFAULT 0,
 weight INTEGER NOT NULL DEFAULT 1, strategy TEXT NOT NULL DEFAULT 'single',
 UNIQUE(tunnel_id, position, member_index))`,
			"id,tunnel_id,position,server_id,connect_host,created_at,member_index,priority,weight,strategy"},
		{"user_forward_hops", `CREATE TABLE user_forward_hops_new (
 id INTEGER PRIMARY KEY AUTOINCREMENT, forward_id INTEGER NOT NULL, template_hop_id INTEGER NOT NULL,
 position INTEGER NOT NULL, server_id INTEGER NOT NULL, resource_id TEXT NOT NULL UNIQUE,
 resource_tag TEXT NOT NULL UNIQUE,
 listen_port INTEGER NOT NULL, next_host TEXT NOT NULL DEFAULT '', next_port INTEGER NOT NULL DEFAULT 0,
 desired_state TEXT NOT NULL DEFAULT 'active', observed_state TEXT NOT NULL DEFAULT 'pending',
 generation INTEGER NOT NULL DEFAULT 1, applied_generation INTEGER NOT NULL DEFAULT 0,
 retry_count INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 member_index INTEGER NOT NULL DEFAULT 0, priority INTEGER NOT NULL DEFAULT 0,
 weight INTEGER NOT NULL DEFAULT 1, strategy TEXT NOT NULL DEFAULT 'single',
 connect_host TEXT NOT NULL DEFAULT '',
 UNIQUE(forward_id, position, member_index))`,
			"id,forward_id,template_hop_id,position,server_id,resource_id,resource_tag,listen_port,next_host,next_port,desired_state,observed_state,generation,applied_generation,retry_count,last_error,updated_at,member_index,priority,weight,strategy,connect_host"},
	} {
		var sqlText string
		err := r.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, rebuild.table).Scan(&sqlText)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", rebuild.table, err)
		}
		if strings.Contains(sqlText, "member_index") && strings.Contains(sqlText, "position, member_index") {
			continue
		}
		tx, err := r.db.Begin()
		if err != nil {
			return err
		}
		stmts := []string{
			rebuild.create,
			fmt.Sprintf(`INSERT INTO %s_new(%s) SELECT %s FROM %s`, rebuild.table, rebuild.cols, rebuild.cols, rebuild.table),
			fmt.Sprintf(`DROP TABLE %s`, rebuild.table),
			fmt.Sprintf(`ALTER TABLE %s_new RENAME TO %s`, rebuild.table, rebuild.table),
		}
		for _, stmt := range stmts {
			if _, err := tx.Exec(stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("rebuild %s: %w", rebuild.table, err)
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("rebuild %s commit: %w", rebuild.table, err)
		}
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_tunnel_hops_server ON tunnel_template_hops(server_id);
CREATE INDEX IF NOT EXISTS idx_forward_hops_server ON user_forward_hops(server_id, desired_state);
CREATE UNIQUE INDEX IF NOT EXISTS idx_forward_hops_resource_id ON user_forward_hops(resource_id) WHERE resource_id != ''`); err != nil {
		return fmt.Errorf("migrate hop group indexes: %w", err)
	}
	return nil
}

// migrateLegacyForwardedNodes classifies tunnel clones created before nodes
// persisted their provenance in node_type. The active desired inbound is the
// database's authoritative definition for the remote listener. The source
// endpoint and cloned config fingerprint prove the node was derived from that
// tunnel target, without relying on a mutable name, primary tag, or tag prefix.
func (r *TrafficRepository) migrateLegacyForwardedNodes(ctx context.Context) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy forwarded node migration: %w", err)
	}
	defer tx.Rollback()

	const legacyForwardedPredicate = `
LOWER(COALESCE(NULLIF(TRIM(COALESCE(nodes.node_type, '')), ''), 'physical')) = 'physical'
AND nodes.parent_node_id IS NULL
AND LOWER(TRIM(COALESCE(nodes.protocol, ''))) NOT IN ('tunnel', 'dokodemo-door')
AND TRIM(COALESCE(nodes.original_server, '')) != ''
AND TRIM(COALESCE(nodes.inbound_tag, '')) != ''
AND EXISTS (
    SELECT 1
    FROM remote_servers AS server
    JOIN remote_inbound_desired AS desired ON desired.server_id = server.id
    WHERE server.name = TRIM(nodes.original_server)
      AND desired.inbound_tag = TRIM(nodes.inbound_tag)
      AND desired.desired_state = 'active'
      AND json_valid(desired.inbound_json) = 1
      AND json_valid(nodes.clash_config) = 1
      AND json_type(nodes.clash_config, '$.server') = 'text'
      AND TRIM(json_extract(nodes.clash_config, '$.server')) != ''
      AND TRIM(json_extract(nodes.clash_config, '$.server')) IN (
          TRIM(COALESCE(server.domain, '')),
          TRIM(COALESCE(server.pull_address, '')),
          TRIM(COALESCE(server.ip_address, ''))
      )
      AND json_type(nodes.clash_config, '$.port') = 'integer'
      AND json_type(desired.inbound_json, '$.port') = 'integer'
      AND CAST(json_extract(desired.inbound_json, '$.port') AS INTEGER) BETWEEN 1 AND 65535
      AND CAST(json_extract(nodes.clash_config, '$.port') AS INTEGER) =
          CAST(json_extract(desired.inbound_json, '$.port') AS INTEGER)
      AND (
          SELECT COUNT(*)
          FROM nodes AS same_inbound
          WHERE same_inbound.original_server = nodes.original_server
            AND same_inbound.inbound_tag = nodes.inbound_tag
            AND LOWER(COALESCE(NULLIF(TRIM(COALESCE(same_inbound.node_type, '')), ''), 'physical')) = 'physical'
            AND same_inbound.parent_node_id IS NULL
            AND LOWER(TRIM(COALESCE(same_inbound.protocol, ''))) NOT IN ('tunnel', 'dokodemo-door')
      ) = 1
      AND LOWER(TRIM(COALESCE(CASE
          WHEN json_valid(desired.inbound_json) = 1
          THEN json_extract(desired.inbound_json, '$.protocol')
      END, '')))
          IN ('tunnel', 'dokodemo-door')
      AND json_type(desired.inbound_json, '$.settings.address') = 'text'
      AND TRIM(json_extract(desired.inbound_json, '$.settings.address')) != ''
      AND json_type(desired.inbound_json, '$.settings.port') = 'integer'
      AND CAST(json_extract(desired.inbound_json, '$.settings.port') AS INTEGER) BETWEEN 1 AND 65535
      AND EXISTS (
          SELECT 1
          FROM nodes AS source
          WHERE source.id != nodes.id
            AND LOWER(TRIM(COALESCE(source.protocol, ''))) = LOWER(TRIM(COALESCE(nodes.protocol, '')))
            AND json_valid(source.clash_config) = 1
            AND json_type(source.clash_config, '$.server') = 'text'
            AND TRIM(json_extract(source.clash_config, '$.server')) =
                TRIM(json_extract(desired.inbound_json, '$.settings.address'))
            AND json_type(source.clash_config, '$.port') = 'integer'
            AND CAST(json_extract(source.clash_config, '$.port') AS INTEGER) =
                CAST(json_extract(desired.inbound_json, '$.settings.port') AS INTEGER)
            AND json_remove(source.clash_config, '$.name', '$.server', '$.port') =
                json_remove(nodes.clash_config, '$.name', '$.server', '$.port')
      )
)`

	// An offer created while the clone still looked physical must stop granting
	// access in the same transaction that records the corrected provenance.
	if _, err := tx.ExecContext(ctx, `UPDATE self_service_node_offers
SET enabled = 0, updated_at = CURRENT_TIMESTAMP
WHERE enabled = 1
  AND node_id IN (SELECT nodes.id FROM nodes WHERE `+legacyForwardedPredicate+`)`); err != nil {
		return fmt.Errorf("disable legacy forwarded node offers: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE nodes
SET node_type = 'forwarded', updated_at = CURRENT_TIMESTAMP
WHERE `+legacyForwardedPredicate)
	if err != nil {
		return fmt.Errorf("backfill legacy forwarded node provenance: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read legacy forwarded node migration count: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit legacy forwarded node migration: %w", err)
	}
	if changed > 0 {
		r.invalidateTrafficBillingCache()
	}
	return nil
}

func (r *TrafficRepository) migrateForwardingChecks() error {
	ctx := context.Background()
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire forwarding migration connection: %w", err)
	}
	defer conn.Close()
	if err := beginForwardingImmediate(ctx, conn); err != nil {
		return fmt.Errorf("begin forwarding constraint migration: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var templateSQL, grantSQL, forwardSQL string
	if err := conn.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='tunnel_templates'`).Scan(&templateSQL); err != nil {
		return fmt.Errorf("inspect tunnel_templates: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='user_tunnel_grants'`).Scan(&grantSQL); err != nil {
		return fmt.Errorf("inspect user_tunnel_grants: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='user_forward_rules'`).Scan(&forwardSQL); err != nil {
		return fmt.Errorf("inspect user_forward_rules: %w", err)
	}
	normTemplateSQL := strings.Join(strings.Fields(strings.ToLower(templateSQL)), " ")
	normGrantSQL := strings.Join(strings.Fields(strings.ToLower(grantSQL)), " ")
	normForwardSQL := strings.Join(strings.Fields(strings.ToLower(forwardSQL)), " ")
	needsTemplateRebuild := !strings.Contains(normTemplateSQL, ForwardNetworkTCPUDP) ||
		strings.Contains(normTemplateSQL, "between 39000 and 40000") || !strings.Contains(normTemplateSQL, "'upload'") ||
		strings.Contains(normTemplateSQL, "allow_custom_public_target = 0") ||
		!strings.Contains(normTemplateSQL, "check(port_range_start between 1 and 65535)") ||
		!strings.Contains(normTemplateSQL, "check(port_range_end between 1 and 65535)")
	needsGrantRebuild := !strings.Contains(normGrantSQL, "'upload'") ||
		!strings.Contains(normGrantSQL, "billing_mode_override text not null") ||
		strings.Contains(normGrantSQL, "allow_custom_public_target = 0")
	hasRequestedEntryPort := strings.Contains(normForwardSQL, "requested_entry_port")
	needsForwardRebuild := !strings.Contains(normForwardSQL, ForwardNetworkTCPUDP) ||
		!hasRequestedEntryPort || !strings.Contains(normForwardSQL, "'upload'") ||
		!strings.Contains(normForwardSQL, "'custom'") ||
		!strings.Contains(normForwardSQL, "between 1 and 65535)") ||
		strings.Contains(normForwardSQL, "1024 and 65535")

	if needsTemplateRebuild {
		if _, err := conn.ExecContext(ctx, `DROP TABLE IF EXISTS tunnel_templates_forwarding_new;
CREATE TABLE tunnel_templates_forwarding_new (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','draining','suspended')),
 network TEXT NOT NULL DEFAULT 'tcp_udp' CHECK(network IN ('tcp','tcp_udp')),
 billing_mode TEXT NOT NULL DEFAULT 'both' CHECK(billing_mode IN ('download','upload','both')),
 traffic_multiplier_milli INTEGER NOT NULL DEFAULT 1000 CHECK(traffic_multiplier_milli > 0),
 max_total_forwards INTEGER NOT NULL DEFAULT 0 CHECK(max_total_forwards >= 0),
 allow_managed_target INTEGER NOT NULL DEFAULT 1 CHECK(allow_managed_target IN (0,1)),
 allow_custom_public_target INTEGER NOT NULL DEFAULT 0 CHECK(allow_custom_public_target IN (0,1)),
 port_range_start INTEGER NOT NULL DEFAULT 1024 CHECK(port_range_start BETWEEN 1 AND 65535),
 port_range_end INTEGER NOT NULL DEFAULT 65535 CHECK(port_range_end BETWEEN 1 AND 65535),
 version INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(port_range_start <= port_range_end)
);
INSERT INTO tunnel_templates_forwarding_new(id,public_id,name,description,state,network,billing_mode,traffic_multiplier_milli,max_total_forwards,allow_managed_target,allow_custom_public_target,port_range_start,port_range_end,version,created_by,created_at,updated_at)
SELECT id,public_id,name,description,state,network,billing_mode,traffic_multiplier_milli,max_total_forwards,allow_managed_target,allow_custom_public_target,port_range_start,port_range_end,version,created_by,created_at,updated_at FROM tunnel_templates;
DROP TABLE tunnel_templates;
ALTER TABLE tunnel_templates_forwarding_new RENAME TO tunnel_templates;`); err != nil {
			return fmt.Errorf("rebuild tunnel_templates constraints: %w", err)
		}
	}

	if needsGrantRebuild {
		if _, err := conn.ExecContext(ctx, `DROP TABLE IF EXISTS user_tunnel_grants_forwarding_new;
CREATE TABLE user_tunnel_grants_forwarding_new (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 username TEXT NOT NULL, tunnel_id INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
 starts_at TIMESTAMP NOT NULL, expires_at TIMESTAMP,
 max_active_forwards INTEGER NOT NULL DEFAULT 1 CHECK(max_active_forwards >= 0),
 per_forward_speed_mbps REAL NOT NULL DEFAULT 0 CHECK(per_forward_speed_mbps >= 0),
 per_forward_connection_limit INTEGER NOT NULL DEFAULT 0 CHECK(per_forward_connection_limit >= 0),
 traffic_limit_bytes INTEGER NOT NULL DEFAULT 0 CHECK(traffic_limit_bytes >= 0),
 billing_mode_override TEXT NOT NULL CHECK(billing_mode_override IN ('download','upload','both')),
 allow_managed_target INTEGER NOT NULL DEFAULT 1,
 allow_custom_public_target INTEGER NOT NULL DEFAULT 0 CHECK(allow_custom_public_target IN (0,1)),
 source_type TEXT NOT NULL DEFAULT 'manual', source_package_id INTEGER,
 version INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(username, tunnel_id)
);
INSERT INTO user_tunnel_grants_forwarding_new(
 id,public_id,username,tunnel_id,enabled,starts_at,expires_at,max_active_forwards,
 per_forward_speed_mbps,per_forward_connection_limit,traffic_limit_bytes,billing_mode_override,
 allow_managed_target,allow_custom_public_target,source_type,source_package_id,version,created_by,created_at,updated_at)
SELECT g.id,g.public_id,g.username,g.tunnel_id,g.enabled,g.starts_at,g.expires_at,g.max_active_forwards,
 g.per_forward_speed_mbps,g.per_forward_connection_limit,g.traffic_limit_bytes,
 COALESCE(NULLIF(LOWER(TRIM(g.billing_mode_override)),''),t.billing_mode,'both'),
 g.allow_managed_target,g.allow_custom_public_target,COALESCE(NULLIF(g.source_type,''),'manual'),
 g.source_package_id,g.version,g.created_by,g.created_at,g.updated_at
FROM user_tunnel_grants g LEFT JOIN tunnel_templates t ON t.id=g.tunnel_id;
DROP TABLE user_tunnel_grants;
ALTER TABLE user_tunnel_grants_forwarding_new RENAME TO user_tunnel_grants;
CREATE INDEX IF NOT EXISTS idx_tunnel_grants_user ON user_tunnel_grants(username, enabled);`); err != nil {
			return fmt.Errorf("rebuild user_tunnel_grants billing constraints: %w", err)
		}
	}

	if err := materializePackageForwardingBillingModes(ctx, conn); err != nil {
		return err
	}

	if needsForwardRebuild {
		requestedEntryPortSelect := "0"
		if hasRequestedEntryPort {
			requestedEntryPortSelect = "requested_entry_port"
		}
		forwardRebuildSQL := fmt.Sprintf(`DROP TABLE IF EXISTS user_forward_rules_forwarding_new;
CREATE TABLE user_forward_rules_forwarding_new (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 grant_id INTEGER NOT NULL, username TEXT NOT NULL, name TEXT NOT NULL,
 target_type TEXT NOT NULL DEFAULT 'managed_node' CHECK(target_type IN ('managed_node', 'custom')), target_node_id INTEGER NOT NULL DEFAULT 0,
 target_host TEXT NOT NULL, target_port INTEGER NOT NULL CHECK(target_port BETWEEN 1 AND 65535),
 network TEXT NOT NULL DEFAULT 'tcp_udp' CHECK(network IN ('tcp','tcp_udp')),
 source_cidrs TEXT NOT NULL DEFAULT '[]',
 requested_entry_port INTEGER NOT NULL DEFAULT 0 CHECK(requested_entry_port = 0 OR requested_entry_port BETWEEN 1 AND 65535),
 allocated_entry_port INTEGER NOT NULL DEFAULT 0,
 desired_state TEXT NOT NULL DEFAULT 'active' CHECK(desired_state IN ('active','inactive','deleted')),
 observed_state TEXT NOT NULL DEFAULT 'pending' CHECK(observed_state IN ('pending','provisioning','active','suspended','cleanup_pending','error')),
 suspend_reason TEXT NOT NULL DEFAULT 'none', generation INTEGER NOT NULL DEFAULT 1,
 applied_generation INTEGER NOT NULL DEFAULT 0, effective_expires_at TIMESTAMP,
 billing_mode_snapshot TEXT NOT NULL CHECK(billing_mode_snapshot IN ('download','upload','both')),
 traffic_multiplier_milli_snapshot INTEGER NOT NULL,
 last_error_code TEXT NOT NULL DEFAULT '', last_error_detail TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO user_forward_rules_forwarding_new(id,public_id,grant_id,username,name,target_type,target_node_id,target_host,target_port,network,source_cidrs,requested_entry_port,allocated_entry_port,desired_state,observed_state,suspend_reason,generation,applied_generation,effective_expires_at,billing_mode_snapshot,traffic_multiplier_milli_snapshot,last_error_code,last_error_detail,created_at,updated_at)
SELECT id,public_id,grant_id,username,name,target_type,target_node_id,target_host,target_port,network,source_cidrs,%s,allocated_entry_port,desired_state,observed_state,suspend_reason,generation,applied_generation,effective_expires_at,billing_mode_snapshot,traffic_multiplier_milli_snapshot,last_error_code,last_error_detail,created_at,updated_at FROM user_forward_rules;
DROP TABLE user_forward_rules;
ALTER TABLE user_forward_rules_forwarding_new RENAME TO user_forward_rules;
CREATE INDEX IF NOT EXISTS idx_forwards_user ON user_forward_rules(username, desired_state);
CREATE INDEX IF NOT EXISTS idx_forwards_grant ON user_forward_rules(grant_id, desired_state);`, requestedEntryPortSelect)
		if _, err := conn.ExecContext(ctx, forwardRebuildSQL); err != nil {
			return fmt.Errorf("rebuild user_forward_rules constraints: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `UPDATE user_forward_hops
SET generation=generation+1, applied_generation=0, observed_state='pending', last_error='', updated_at=CURRENT_TIMESTAMP
WHERE forward_id IN (
  SELECT id FROM user_forward_rules WHERE network='tcp' AND desired_state='active'
);
UPDATE user_forward_rules
SET network='tcp_udp',
    generation=CASE WHEN desired_state='active' THEN generation+1 ELSE generation END,
    applied_generation=CASE WHEN desired_state='active' THEN 0 ELSE applied_generation END,
    observed_state=CASE WHEN desired_state='active' THEN 'pending' ELSE observed_state END,
    last_error_code=CASE WHEN desired_state='active' THEN '' ELSE last_error_code END,
    last_error_detail=CASE WHEN desired_state='active' THEN '' ELSE last_error_detail END,
    updated_at=CURRENT_TIMESTAMP
WHERE network='tcp';
UPDATE tunnel_templates SET network='tcp_udp',updated_at=CURRENT_TIMESTAMP WHERE network='tcp';`); err != nil {
		return fmt.Errorf("canonicalize forwarding networks: %w", err)
	}
	for _, network := range []string{ForwardNetworkTCP, ForwardNetworkUDP} {
		if _, err := conn.ExecContext(ctx, `INSERT INTO server_port_allocations(server_id,network,port,owner_type,owner_id)
SELECT h.server_id,?,h.listen_port,'forward_hop',h.id
FROM user_forward_hops h
JOIN user_forward_rules f ON f.id=h.forward_id
WHERE f.network=?
  AND NOT EXISTS (
    SELECT 1 FROM server_port_allocations a
    WHERE a.owner_type='forward_hop' AND a.owner_id=h.id AND a.network=?
  )
  AND NOT EXISTS (
    SELECT 1 FROM server_port_allocations a
    WHERE a.server_id=h.server_id AND a.network=? AND a.port=h.listen_port
  )`, network, ForwardNetworkTCPUDP, network, network); err != nil {
			return fmt.Errorf("backfill %s forwarding port allocations: %w", network, err)
		}
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit forwarding constraint migration: %w", err)
	}
	committed = true
	return nil
}

// materializePackageForwardingBillingModes upgrades the former nullable
// "inherit tunnel" package setting into an explicit snapshot of the tunnel's
// current mode. It runs in the same immediate transaction as the table
// constraint migration, so package templates and materialized grants cannot
// temporarily disagree during startup.
func materializePackageForwardingBillingModes(ctx context.Context, conn *sql.Conn) error {
	tunnelModes := make(map[int64]string)
	rows, err := conn.QueryContext(ctx, `SELECT id,billing_mode FROM tunnel_templates`)
	if err != nil {
		return fmt.Errorf("list tunnel billing modes for package migration: %w", err)
	}
	for rows.Next() {
		var id int64
		var mode string
		if err := rows.Scan(&id, &mode); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan tunnel billing mode for package migration: %w", err)
		}
		tunnelModes[id] = mode
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close tunnel billing modes for package migration: %w", err)
	}

	type packageBillingUpdate struct {
		id  int64
		raw string
	}
	rows, err = conn.QueryContext(ctx, `SELECT id,COALESCE(forwarding_grants,'[]') FROM packages`)
	if err != nil {
		return fmt.Errorf("list package forwarding grants for billing migration: %w", err)
	}
	updates := make([]packageBillingUpdate, 0)
	for rows.Next() {
		var packageID int64
		var raw string
		if err := rows.Scan(&packageID, &raw); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan package forwarding grants for billing migration: %w", err)
		}
		if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) == "null" {
			updates = append(updates, packageBillingUpdate{id: packageID, raw: "[]"})
			continue
		}
		var entries []map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			_ = rows.Close()
			return fmt.Errorf("decode package %d forwarding grants for billing migration: %w", packageID, err)
		}
		changed := false
		for i, entry := range entries {
			if entry == nil {
				_ = rows.Close()
				return fmt.Errorf("package %d forwarding grant %d is not an object", packageID, i)
			}
			var mode string
			rawMode, hasMode := entry["billing_mode_override"]
			if hasMode && string(rawMode) != "null" {
				if err := json.Unmarshal(rawMode, &mode); err != nil {
					_ = rows.Close()
					return fmt.Errorf("decode package %d forwarding grant %d billing mode: %w", packageID, i, err)
				}
			}
			mode = strings.ToLower(strings.TrimSpace(mode))
			if mode == "" {
				var tunnelID int64
				if err := json.Unmarshal(entry["tunnel_id"], &tunnelID); err != nil || tunnelID <= 0 {
					_ = rows.Close()
					return fmt.Errorf("package %d forwarding grant %d has invalid tunnel id", packageID, i)
				}
				var ok bool
				mode, ok = tunnelModes[tunnelID]
				if !ok {
					_ = rows.Close()
					return fmt.Errorf("package %d forwarding grant references missing tunnel %d", packageID, tunnelID)
				}
				changed = true
			}
			if !isForwardingBillingMode(mode) {
				_ = rows.Close()
				return fmt.Errorf("package %d forwarding grant %d has invalid billing mode %q", packageID, i, mode)
			}
			normalized, err := json.Marshal(mode)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("encode package %d forwarding grant %d billing mode: %w", packageID, i, err)
			}
			if !hasMode || string(rawMode) != string(normalized) {
				entry["billing_mode_override"] = normalized
				changed = true
			}
		}
		if changed {
			normalized, err := json.Marshal(entries)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("encode package %d forwarding grants after billing migration: %w", packageID, err)
			}
			updates = append(updates, packageBillingUpdate{id: packageID, raw: string(normalized)})
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close package forwarding grants for billing migration: %w", err)
	}
	for _, update := range updates {
		if _, err := conn.ExecContext(ctx, `UPDATE packages SET forwarding_grants=? WHERE id=?`, update.raw, update.id); err != nil {
			return fmt.Errorf("materialize package %d forwarding billing modes: %w", update.id, err)
		}
	}
	return nil
}

func beginForwardingImmediate(ctx context.Context, conn *sql.Conn) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if _, err = conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err == nil {
			return nil
		}
		message := strings.ToLower(err.Error())
		if !strings.Contains(message, "busy") && !strings.Contains(message, "locked") {
			return err
		}
		delay := time.Duration(attempt+1) * 25 * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

func forwardingInitialized(r *TrafficRepository) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	return nil
}

func isForwardingBillingMode(mode string) bool {
	switch mode {
	case ManagedBillingBoth, ManagedBillingUpload, ManagedBillingDownload:
		return true
	default:
		return false
	}
}

func normalizeForwardingBillingMode(mode *string) error {
	if mode == nil {
		return ErrForwardingInvalid
	}
	normalized := strings.ToLower(strings.TrimSpace(*mode))
	if !isForwardingBillingMode(normalized) {
		return ErrForwardingInvalid
	}
	*mode = normalized
	return nil
}

func isValidTargetHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 255 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsValid() {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeTemplate(t *TunnelTemplate) error {
	t.Name = strings.TrimSpace(t.Name)
	t.Description = strings.TrimSpace(t.Description)
	if t.Name == "" || len(t.Hops) < 1 || len(t.Hops) > 8 {
		return ErrForwardingInvalid
	}
	if t.State == "" {
		t.State = TunnelStateActive
	}
	if t.Network == "" || t.Network == ForwardNetworkTCP {
		t.Network = ForwardNetworkTCPUDP
	}
	t.BillingMode = strings.ToLower(strings.TrimSpace(t.BillingMode))
	if t.BillingMode == "" {
		t.BillingMode = ManagedBillingBoth
	}
	if t.TrafficMultiplierMilli == 0 {
		t.TrafficMultiplierMilli = 1000
	}
	if t.PortRangeStart == 0 {
		t.PortRangeStart = 1024
	}
	if t.PortRangeEnd == 0 {
		t.PortRangeEnd = 65535
	}
	t.ECMPSensitivity = strings.ToLower(strings.TrimSpace(t.ECMPSensitivity))
	if t.ECMPSensitivity == "" {
		t.ECMPSensitivity = TunnelECMPSensitivityStandard
	}
	if t.State != TunnelStateActive && t.State != TunnelStateDraining && t.State != TunnelStateSuspended ||
		t.Network != ForwardNetworkTCPUDP || !isForwardingBillingMode(t.BillingMode) ||
		(t.ECMPSensitivity != TunnelECMPSensitivityStandard && t.ECMPSensitivity != TunnelECMPSensitivityHigh && t.ECMPSensitivity != TunnelECMPSensitivityUltra) ||
		t.TrafficMultiplierMilli <= 0 || t.MaxTotalForwards < 0 || t.PortRangeStart < 1 ||
		t.PortRangeEnd > 65535 || t.PortRangeStart > t.PortRangeEnd {
		return ErrForwardingInvalid
	}
	t.AllowManagedTarget = true
	seen := map[int64]bool{}
	for i := range t.Hops {
		members := t.Hops[i].EffectiveMembers()
		if len(members) < 1 || len(members) > 8 {
			return ErrForwardingInvalid
		}
		strategy := strings.ToLower(strings.TrimSpace(t.Hops[i].Strategy))
		if strategy == "" {
			if len(members) > 1 {
				strategy = TunnelStrategyFailover
			} else {
				strategy = TunnelStrategySingle
			}
		}
		switch strategy {
		case TunnelStrategySingle:
			if len(members) != 1 {
				return ErrForwardingInvalid
			}
		case TunnelStrategyFailover, TunnelStrategyRoundRobin, TunnelStrategyLowestLatency:
		default:
			return ErrForwardingInvalid
		}
		for j := range members {
			if members[j].ServerID <= 0 || seen[members[j].ServerID] {
				return ErrForwardingInvalid
			}
			members[j].ConnectHost = strings.TrimSpace(members[j].ConnectHost)
			if members[j].ConnectHost != "" && !isValidTargetHost(members[j].ConnectHost) {
				return ErrForwardingInvalid
			}
			if members[j].Weight < 0 || members[j].Weight > 100 {
				return ErrForwardingInvalid
			}
			if members[j].Weight == 0 {
				members[j].Weight = 1
			}
			members[j].Priority = j
			seen[members[j].ServerID] = true
		}
		t.Hops[i].Members = members
		t.Hops[i].Strategy = strategy
		t.Hops[i].ServerID = members[0].ServerID
		t.Hops[i].ServerName = members[0].ServerName
		t.Hops[i].ConnectHost = members[0].ConnectHost
		t.Hops[i].Position = i
	}
	return nil
}

func insertTunnelHopRowsTx(ctx context.Context, tx *sql.Tx, tunnelID int64, hops []TunnelTemplateHop) error {
	for _, hop := range hops {
		for j, member := range hop.EffectiveMembers() {
			if _, err := tx.ExecContext(ctx, `INSERT INTO tunnel_template_hops(tunnel_id,position,server_id,connect_host,member_index,priority,weight,strategy) VALUES(?,?,?,?,?,?,?,?)`,
				tunnelID, hop.Position, member.ServerID, strings.TrimSpace(member.ConnectHost), j, member.Priority, member.Weight, hop.EffectiveStrategy()); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateTunnelServersTx(ctx context.Context, tx *sql.Tx, hops []TunnelTemplateHop) error {
	for _, hop := range hops {
		for _, member := range hop.EffectiveMembers() {
			hop := TunnelTemplateHop{ServerID: member.ServerID}
		var status, host string
		var xrayRunning, locallyOwned int
		err := tx.QueryRowContext(ctx, `SELECT status, COALESCE(xray_running, 0),
       COALESCE(NULLIF(ip_address, ''), NULLIF(ip_address_v6, ''), ''),
       NOT EXISTS(SELECT 1 FROM federated_servers fs WHERE fs.server_id=remote_servers.id)
FROM remote_servers WHERE id = ? AND xray_mode <> ? AND deleted_at IS NULL`, hop.ServerID, XrayModeProbe).Scan(&status, &xrayRunning, &host, &locallyOwned)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrForwardingInvalid
		}
		if err != nil {
			return fmt.Errorf("validate tunnel server: %w", err)
		}
		if (status != "online" && status != "connected") || xrayRunning == 0 || locallyOwned == 0 || !isValidTargetHost(strings.TrimSpace(host)) {
			return ErrForwardingInvalid
		}
		}
	}
	return nil
}

func (r *TrafficRepository) CreateTunnelTemplate(ctx context.Context, t TunnelTemplate) (*TunnelTemplate, error) {
	if err := forwardingInitialized(r); err != nil {
		return nil, err
	}
	if err := normalizeTemplate(&t); err != nil {
		return nil, err
	}
	t.PublicID, t.CreatedBy = forwardingID("tun_"), strings.TrimSpace(t.CreatedBy)
	if t.CreatedBy == "" {
		return nil, ErrForwardingInvalid
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := validateTunnelServersTx(ctx, tx, t.Hops); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO tunnel_templates(public_id,name,description,state,network,billing_mode,traffic_multiplier_milli,max_total_forwards,allow_managed_target,allow_custom_public_target,port_range_start,port_range_end,ecmp_sensitivity,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.PublicID, t.Name, t.Description, t.State, t.Network, t.BillingMode, t.TrafficMultiplierMilli, t.MaxTotalForwards, 1, 0, t.PortRangeStart, t.PortRangeEnd, t.ECMPSensitivity, t.CreatedBy)
	if err != nil {
		return nil, fmt.Errorf("create tunnel template: %w", err)
	}
	t.ID, _ = res.LastInsertId()
	if err := insertTunnelHopRowsTx(ctx, tx, t.ID, t.Hops); err != nil {
		return nil, fmt.Errorf("create tunnel hop: %w", err)
	}
	if err := insertForwardAudit(ctx, tx, t.CreatedBy, "create", "tunnel_template", t.ID, "", ""); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetTunnelTemplate(ctx, t.PublicID)
}

const selectTunnelTemplate = `SELECT id,public_id,name,description,state,network,billing_mode,traffic_multiplier_milli,max_total_forwards,allow_managed_target,allow_custom_public_target,port_range_start,port_range_end,COALESCE(NULLIF(ecmp_sensitivity,''),'standard'),version,created_by,created_at,updated_at FROM tunnel_templates`

func scanTunnelTemplate(s rowScanner) (TunnelTemplate, error) {
	var t TunnelTemplate
	var managed, custom int
	err := s.Scan(&t.ID, &t.PublicID, &t.Name, &t.Description, &t.State, &t.Network, &t.BillingMode, &t.TrafficMultiplierMilli, &t.MaxTotalForwards, &managed, &custom, &t.PortRangeStart, &t.PortRangeEnd, &t.ECMPSensitivity, &t.Version, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	t.AllowManagedTarget, t.AllowCustomPublicTarget = managed != 0, custom != 0
	return t, err
}

func (r *TrafficRepository) loadTunnelHops(ctx context.Context, t *TunnelTemplate) error {
	rows, err := r.db.QueryContext(ctx, `SELECT h.id,h.tunnel_id,h.position,h.server_id,COALESCE(rs.name,''),h.connect_host,h.created_at,h.member_index,h.priority,h.weight,h.strategy FROM tunnel_template_hops h LEFT JOIN remote_servers rs ON rs.id=h.server_id WHERE h.tunnel_id=? ORDER BY h.position,h.member_index`, t.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, tunnelID, serverID int64
		var position, memberIndex, priority, weight int
		var serverName, connectHost, strategy string
		var createdAt time.Time
		if err := rows.Scan(&id, &tunnelID, &position, &serverID, &serverName, &connectHost, &createdAt, &memberIndex, &priority, &weight, &strategy); err != nil {
			return err
		}
		member := TunnelHopMember{ServerID: serverID, ServerName: serverName, Priority: priority, Weight: weight, ConnectHost: connectHost}
		if len(t.Hops) > 0 && t.Hops[len(t.Hops)-1].Position == position {
			t.Hops[len(t.Hops)-1].Members = append(t.Hops[len(t.Hops)-1].Members, member)
			continue
		}
		t.Hops = append(t.Hops, TunnelTemplateHop{
			ID: id, TunnelID: tunnelID, Position: position, ServerID: serverID,
			ServerName: serverName, ConnectHost: connectHost, Strategy: strategy,
			Members: []TunnelHopMember{member}, CreatedAt: createdAt,
		})
	}
	return rows.Err()
}

func (r *TrafficRepository) GetTunnelTemplate(ctx context.Context, publicID string) (*TunnelTemplate, error) {
	if err := forwardingInitialized(r); err != nil {
		return nil, err
	}
	t, err := scanTunnelTemplate(r.db.QueryRowContext(ctx, selectTunnelTemplate+` WHERE public_id=?`, strings.TrimSpace(publicID)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTunnelTemplateNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := r.loadTunnelHops(ctx, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (r *TrafficRepository) GetTunnelTemplateByID(ctx context.Context, id int64) (*TunnelTemplate, error) {
	t, err := scanTunnelTemplate(r.db.QueryRowContext(ctx, selectTunnelTemplate+` WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTunnelTemplateNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := r.loadTunnelHops(ctx, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (r *TrafficRepository) ListTunnelTemplates(ctx context.Context) ([]TunnelTemplate, error) {
	rows, err := r.db.QueryContext(ctx, selectTunnelTemplate+` ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TunnelTemplate{}
	for rows.Next() {
		t, err := scanTunnelTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	for i := range out {
		if err := r.loadTunnelHops(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

func (r *TrafficRepository) UpdateTunnelTemplate(ctx context.Context, publicID string, in TunnelTemplate, expectedVersion int64, actor string) (*TunnelTemplate, error) {
	if err := normalizeTemplate(&in); err != nil {
		return nil, err
	}
	current, err := r.GetTunnelTemplate(ctx, publicID)
	if err != nil {
		return nil, err
	}
	if len(current.Hops) != len(in.Hops) {
		var n int
		r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id IN(SELECT id FROM user_tunnel_grants WHERE tunnel_id=?) AND desired_state!='deleted'`, current.ID).Scan(&n)
		if n > 0 {
			return nil, ErrForwardingConflict
		}
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := validateTunnelServersTx(ctx, tx, in.Hops); err != nil {
		return nil, err
	}
	if in.PortRangeStart != current.PortRangeStart || in.PortRangeEnd != current.PortRangeEnd {
		if err := validateTunnelPortRangeForExistingForwardsTx(ctx, tx, current.ID, in.PortRangeStart, in.PortRangeEnd); err != nil {
			return nil, err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE tunnel_templates SET name=?,description=?,state=?,network=?,billing_mode=?,traffic_multiplier_milli=?,max_total_forwards=?,port_range_start=?,port_range_end=?,ecmp_sensitivity=?,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND version=?`, in.Name, in.Description, in.State, in.Network, in.BillingMode, in.TrafficMultiplierMilli, in.MaxTotalForwards, in.PortRangeStart, in.PortRangeEnd, in.ECMPSensitivity, current.ID, expectedVersion)
	if err != nil {
		return nil, fmt.Errorf("update tunnel template: %w", err)
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return nil, ErrForwardingConflict
	}
	pathChanged := current.Network != in.Network || len(current.Hops) != len(in.Hops)
	if !pathChanged {
		for i := range in.Hops {
			if in.Hops[i].EffectiveStrategy() != current.Hops[i].EffectiveStrategy() ||
				len(in.Hops[i].EffectiveMembers()) != len(current.Hops[i].EffectiveMembers()) {
				pathChanged = true
				break
			}
			for j, member := range in.Hops[i].EffectiveMembers() {
				if member.ServerID != current.Hops[i].EffectiveMembers()[j].ServerID {
					pathChanged = true
				}
			}
		}
	}
	if pathChanged {
		var active int
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id IN(SELECT id FROM user_tunnel_grants WHERE tunnel_id=?) AND desired_state!='deleted'`, current.ID).Scan(&active)
		if active > 0 {
			return nil, ErrForwardingConflict
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM tunnel_template_hops WHERE tunnel_id=?`, current.ID); err != nil {
			return nil, err
		}
		if err = insertTunnelHopRowsTx(ctx, tx, current.ID, in.Hops); err != nil {
			return nil, ErrForwardingInvalid
		}
	}
	if in.ECMPSensitivity != current.ECMPSensitivity {
		if _, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET generation=generation+1, updated_at=CURRENT_TIMESTAMP WHERE grant_id IN (SELECT id FROM user_tunnel_grants WHERE tunnel_id=?) AND desired_state='active'`, current.ID); err != nil {
			return nil, fmt.Errorf("bump forwards for ecmp_sensitivity change: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_forward_hops SET generation=generation+1, updated_at=CURRENT_TIMESTAMP WHERE position=0 AND forward_id IN (SELECT id FROM user_forward_rules WHERE grant_id IN (SELECT id FROM user_tunnel_grants WHERE tunnel_id=?) AND desired_state='active')`, current.ID); err != nil {
			return nil, fmt.Errorf("bump entry hops for ecmp_sensitivity change: %w", err)
		}
	}
	if err := insertForwardAudit(ctx, tx, actor, "update", "tunnel_template", current.ID, "", ""); err != nil {
		return nil, fmt.Errorf("audit tunnel template update: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit tunnel template update: %w", err)
	}
	return r.GetTunnelTemplate(ctx, publicID)
}

func (r *TrafficRepository) DeleteTunnelTemplate(ctx context.Context, publicID, actor string) error {
	t, err := r.GetTunnelTemplate(ctx, publicID)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id IN(SELECT id FROM user_tunnel_grants WHERE tunnel_id=?) AND desired_state!='deleted'`, t.ID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrForwardingConflict
	}
	var packageRefs int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM packages
WHERE EXISTS(SELECT 1 FROM json_each(COALESCE(forwarding_grants, '[]')) entry
WHERE CAST(json_extract(entry.value, '$.tunnel_id') AS INTEGER)=?)`, t.ID).Scan(&packageRefs); err != nil {
		return err
	}
	if packageRefs > 0 {
		return ErrForwardingConflict
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM user_tunnel_grants WHERE tunnel_id=?`, t.ID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tunnel_template_hops WHERE tunnel_id=?`, t.ID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tunnel_templates WHERE id=?`, t.ID); err != nil {
		return err
	}
	_ = insertForwardAudit(ctx, tx, actor, "delete", "tunnel_template", t.ID, "", "")
	return tx.Commit()
}

func (r *TrafficRepository) SetTunnelTemplateState(ctx context.Context, publicID, state string, expectedVersion int64, actor string) (*TunnelTemplate, error) {
	if state != TunnelStateActive && state != TunnelStateDraining && state != TunnelStateSuspended {
		return nil, ErrForwardingInvalid
	}
	template, err := r.GetTunnelTemplate(ctx, publicID)
	if err != nil {
		return nil, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE tunnel_templates SET state=?,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND version=?`, state, template.ID, expectedVersion)
	if err != nil {
		return nil, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return nil, ErrForwardingConflict
	}
	if err := insertForwardAudit(ctx, tx, actor, "state_"+state, "tunnel_template", template.ID, "", ""); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetTunnelTemplate(ctx, publicID)
}

func normalizeTunnelGrant(g *UserTunnelGrant) error {
	g.Username = strings.TrimSpace(g.Username)
	g.SourceType = strings.ToLower(strings.TrimSpace(g.SourceType))
	if g.SourceType == "" {
		g.SourceType = GrantSourceManual
	}
	if g.Username == "" || g.TunnelID <= 0 || g.MaxActiveForwards < 0 || g.PerForwardSpeedMbps < 0 || math.IsNaN(g.PerForwardSpeedMbps) || math.IsInf(g.PerForwardSpeedMbps, 0) || g.PerForwardConnectionLimit < 0 || g.TrafficLimitBytes < 0 || g.StartsAt.IsZero() {
		return ErrForwardingInvalid
	}
	g.AllowManagedTarget = true
	if g.ExpiresAt != nil {
		v := g.ExpiresAt.UTC()
		g.ExpiresAt = &v
		if !g.ExpiresAt.After(g.StartsAt) {
			return ErrForwardingInvalid
		}
	}
	if err := normalizeForwardingBillingMode(g.BillingModeOverride); err != nil {
		return ErrForwardingInvalid
	}
	if g.SourceType != GrantSourceManual && g.SourceType != GrantSourcePackage {
		return ErrForwardingInvalid
	}
	if g.SourceType == GrantSourcePackage {
		if g.SourcePackageID == nil || *g.SourcePackageID <= 0 {
			return ErrForwardingInvalid
		}
	} else {
		if g.SourcePackageID != nil {
			return ErrForwardingInvalid
		}
	}
	return nil
}

const selectTunnelGrant = `SELECT id,public_id,username,tunnel_id,enabled,starts_at,expires_at,max_active_forwards,per_forward_speed_mbps,per_forward_connection_limit,traffic_limit_bytes,billing_mode_override,allow_managed_target,allow_custom_public_target,COALESCE(source_type,'manual'),source_package_id,version,created_by,created_at,updated_at FROM user_tunnel_grants`

func scanTunnelGrant(s rowScanner) (UserTunnelGrant, error) {
	var g UserTunnelGrant
	var enabled, managed, custom int
	var expires, billing sql.NullString
	var sourcePackageID sql.NullInt64
	err := s.Scan(&g.ID, &g.PublicID, &g.Username, &g.TunnelID, &enabled, &g.StartsAt, &expires, &g.MaxActiveForwards, &g.PerForwardSpeedMbps, &g.PerForwardConnectionLimit, &g.TrafficLimitBytes, &billing, &managed, &custom, &g.SourceType, &sourcePackageID, &g.Version, &g.CreatedBy, &g.CreatedAt, &g.UpdatedAt)
	g.Enabled = enabled != 0
	g.AllowManagedTarget = managed != 0
	g.AllowCustomPublicTarget = custom != 0
	g.ExpiresAt = managedParseNullTime(expires)
	if billing.Valid {
		g.BillingModeOverride = &billing.String
	}
	if sourcePackageID.Valid {
		id := sourcePackageID.Int64
		g.SourcePackageID = &id
	}
	return g, err
}

func recordedTunnelGrantTrafficTx(ctx context.Context, tx *sql.Tx, grantID int64) (int64, error) {
	var recorded int64
	err := tx.QueryRowContext(ctx, `SELECT
COALESCE((SELECT billed_bytes FROM user_tunnel_grant_usage_archive WHERE grant_id=?),0)+
COALESCE((SELECT SUM(u.uplink_bytes+u.downlink_bytes)
 FROM user_forward_usage u JOIN user_forward_rules f ON f.id=u.forward_id
 WHERE f.grant_id=?),0)`, grantID, grantID).Scan(&recorded)
	return recorded, err
}

func (r *TrafficRepository) CreateUserTunnelGrant(ctx context.Context, g UserTunnelGrant) (*UserTunnelGrant, error) {
	if err := normalizeTunnelGrant(&g); err != nil {
		return nil, err
	}
	g.PublicID = forwardingID("grt_")
	g.CreatedBy = strings.TrimSpace(g.CreatedBy)
	if g.CreatedBy == "" {
		return nil, ErrForwardingInvalid
	}
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, g.Username)
	if err != nil {
		return nil, err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	if _, err := r.GetTunnelTemplateByID(ctx, g.TunnelID); err != nil {
		return nil, err
	}
	var created *UserTunnelGrant
	err = r.WithUserProvisioningLease(ctx, g.Username, func() error {
		if g.SourceType == GrantSourceManual {
			if err := requireUserAuthorizationMode(ctx, r.db, g.Username, AuthorizationModeCustom); err != nil {
				return err
			}
			var tombstoneID int64
			var tombstoneVersion int64
			tombstoneErr := r.db.QueryRowContext(ctx, `SELECT id,version FROM user_tunnel_grants
WHERE username=? AND tunnel_id=? AND source_type='package' AND enabled=0`, g.Username, g.TunnelID).Scan(&tombstoneID, &tombstoneVersion)
			if tombstoneErr != nil && !errors.Is(tombstoneErr, sql.ErrNoRows) {
				return tombstoneErr
			}
			if tombstoneErr == nil {
				res, updateErr := r.db.ExecContext(ctx, `UPDATE user_tunnel_grants SET public_id=?,enabled=?,starts_at=?,expires_at=?,
max_active_forwards=?,per_forward_speed_mbps=?,per_forward_connection_limit=?,traffic_limit_bytes=?,billing_mode_override=?,
allow_managed_target=1,allow_custom_public_target=0,source_type='manual',source_package_id=NULL,version=version+1,
created_by=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND version=? AND source_type='package' AND enabled=0`,
					g.PublicID, forwardingBoolInt(g.Enabled), g.StartsAt.UTC(), g.ExpiresAt, g.MaxActiveForwards,
					g.PerForwardSpeedMbps, g.PerForwardConnectionLimit, g.TrafficLimitBytes, *g.BillingModeOverride,
					g.CreatedBy, tombstoneID, tombstoneVersion)
				if updateErr != nil {
					return updateErr
				}
				if affected, _ := res.RowsAffected(); affected != 1 {
					return ErrForwardingConflict
				}
				g.ID = tombstoneID
				if _, updateErr = r.db.ExecContext(ctx, `INSERT INTO tunnel_audit_events(actor,action,entity_type,entity_id,username) VALUES(?,?,?,?,?)`, g.CreatedBy, "grant.adopted_from_package", "tunnel_grant", g.ID, g.Username); updateErr != nil {
					return updateErr
				}
				created, updateErr = r.GetUserTunnelGrant(ctx, g.PublicID, g.Username)
				return updateErr
			}
		}
		res, err := r.db.ExecContext(ctx, `INSERT INTO user_tunnel_grants(public_id,username,tunnel_id,enabled,starts_at,expires_at,max_active_forwards,per_forward_speed_mbps,per_forward_connection_limit,traffic_limit_bytes,billing_mode_override,allow_managed_target,allow_custom_public_target,source_type,source_package_id,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, g.PublicID, g.Username, g.TunnelID, forwardingBoolInt(g.Enabled), g.StartsAt.UTC(), g.ExpiresAt, g.MaxActiveForwards, g.PerForwardSpeedMbps, g.PerForwardConnectionLimit, g.TrafficLimitBytes, *g.BillingModeOverride, 1, 0, g.SourceType, g.SourcePackageID, g.CreatedBy)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return ErrForwardingConflict
			}
			return err
		}
		g.ID, _ = res.LastInsertId()
		_, _ = r.db.ExecContext(ctx, `INSERT INTO tunnel_audit_events(actor,action,entity_type,entity_id,username) VALUES(?,?,?,?,?)`, g.CreatedBy, "create", "tunnel_grant", g.ID, g.Username)
		created, err = r.GetUserTunnelGrant(ctx, g.PublicID, g.Username)
		return err
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func forwardingBoolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (r *TrafficRepository) EnsureAdminTunnelGrant(ctx context.Context, username string, tunnelID int64) (*UserTunnelGrant, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	existing, err := scanTunnelGrant(r.db.QueryRowContext(ctx, selectTunnelGrant+` WHERE username=? AND tunnel_id=?`, username, tunnelID))
	if err == nil {
		if !existing.Enabled {
			_, _ = r.db.ExecContext(ctx, `UPDATE user_tunnel_grants SET enabled=1, updated_at=CURRENT_TIMESTAMP WHERE id=?`, existing.ID)
			existing.Enabled = true
		}
		return &existing, nil
	}
	// Verify tunnel template exists
	if _, err := r.GetTunnelTemplateByID(ctx, tunnelID); err != nil {
		return nil, err
	}
	billing := "both"
	pubID := forwardingID("grt_")
	now := time.Now().UTC()
	res, err := r.db.ExecContext(ctx, `INSERT INTO user_tunnel_grants(
public_id,username,tunnel_id,enabled,starts_at,expires_at,max_active_forwards,
per_forward_speed_mbps,per_forward_connection_limit,traffic_limit_bytes,billing_mode_override,
allow_managed_target,allow_custom_public_target,source_type,source_package_id,created_by)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		pubID, username, tunnelID, 1, now, nil, 1000, 0, 0, 0, billing, 1, 1, GrantSourceManual, nil, username)
	if err != nil {
		row := r.db.QueryRowContext(ctx, selectTunnelGrant+` WHERE username=? AND tunnel_id=?`, username, tunnelID)
		g, scanErr := scanTunnelGrant(row)
		if scanErr == nil {
			return &g, nil
		}
		return nil, err
	}
	gID, _ := res.LastInsertId()
	created, err := r.GetUserTunnelGrantByID(ctx, gID)
	if err != nil {
		return r.GetUserTunnelGrant(ctx, pubID, username)
	}
	return created, nil
}

func (r *TrafficRepository) GetUserTunnelGrant(ctx context.Context, publicID, username string) (*UserTunnelGrant, error) {
	q := selectTunnelGrant + ` WHERE public_id=?`
	args := []any{strings.TrimSpace(publicID)}
	if username != "" {
		q += ` AND username=?`
		args = append(args, strings.TrimSpace(username))
	}
	g, err := scanTunnelGrant(r.db.QueryRowContext(ctx, q, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTunnelGrantNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}
func (r *TrafficRepository) GetUserTunnelGrantByID(ctx context.Context, id int64) (*UserTunnelGrant, error) {
	g, err := scanTunnelGrant(r.db.QueryRowContext(ctx, selectTunnelGrant+` WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTunnelGrantNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func (r *TrafficRepository) ListUserTunnelGrants(ctx context.Context, username string) ([]UserTunnelGrant, error) {
	username = strings.TrimSpace(username)
	q := selectTunnelGrant
	args := []any{}
	if username != "" {
		q += ` WHERE username=?`
		args = append(args, username)
	}
	q += ` ORDER BY id DESC`
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserTunnelGrant{}
	for rows.Next() {
		g, err := scanTunnelGrant(rows)
		if err != nil {
			return nil, err
		}
		_ = r.db.QueryRowContext(ctx, `SELECT
COALESCE((SELECT billed_bytes FROM user_tunnel_grant_usage_archive WHERE grant_id=?),0)+
COALESCE((SELECT SUM(`+forwardBilledUsageExpression+`) FROM user_forward_usage u JOIN user_forward_rules f ON f.id=u.forward_id WHERE f.grant_id=?),0)`, g.ID, g.ID).Scan(&g.UsedBytes)
		_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id=? AND desired_state='active'`, g.ID).Scan(&g.ActiveForwardCount)
		g.Tunnel, _ = r.GetTunnelTemplateByID(ctx, g.TunnelID)
		var active int
		_ = r.db.QueryRowContext(ctx, `SELECT is_active FROM users WHERE username=?`, g.Username).Scan(&active)
		state := TunnelStateSuspended
		if g.Tunnel != nil {
			state = g.Tunnel.State
		}
		g.State = g.StateAt(time.Now().UTC(), active != 0, state, g.UsedBytes)
		out = append(out, g)
	}
	return out, rows.Err()
}

func (r *TrafficRepository) UpdateUserTunnelGrant(ctx context.Context, publicID, username string, in UserTunnelGrant, expectedVersion int64, actor string) (*UserTunnelGrant, error) {
	username = strings.TrimSpace(username)
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return nil, err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	var updated *UserTunnelGrant
	err = r.WithUserProvisioningLease(ctx, username, func() error {
		current, err := r.GetUserTunnelGrant(ctx, publicID, username)
		if err != nil {
			return err
		}
		if current.SourceType == GrantSourcePackage {
			return ErrAuthorizationModeConflict
		}
		in.Username = current.Username
		in.TunnelID = current.TunnelID
		in.SourceType = current.SourceType
		in.SourcePackageID = current.SourcePackageID
		if err := normalizeTunnelGrant(&in); err != nil {
			return err
		}
		if in.SourceType == GrantSourceManual && in.Enabled {
			if err := requireUserAuthorizationMode(ctx, r.db, in.Username, AuthorizationModeCustom); err != nil {
				return err
			}
		}
		billingChanged := current.BillingModeOverride == nil ||
			*current.BillingModeOverride != *in.BillingModeOverride
		if in.MaxActiveForwards > 0 {
			var active int
			_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id=? AND desired_state='active'`, current.ID).Scan(&active)
			if active > in.MaxActiveForwards {
				return ErrForwardingConflict
			}
		}
		tx, err := r.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if billingChanged {
			recorded, err := recordedTunnelGrantTrafficTx(ctx, tx, current.ID)
			if err != nil {
				return err
			}
			if recorded > 0 {
				return ErrForwardingBillingModeConflict
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE user_tunnel_grants SET enabled=?,starts_at=?,expires_at=?,max_active_forwards=?,per_forward_speed_mbps=?,per_forward_connection_limit=?,traffic_limit_bytes=?,billing_mode_override=?,allow_managed_target=1,allow_custom_public_target=0,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND version=?`, forwardingBoolInt(in.Enabled), in.StartsAt.UTC(), in.ExpiresAt, in.MaxActiveForwards, in.PerForwardSpeedMbps, in.PerForwardConnectionLimit, in.TrafficLimitBytes, *in.BillingModeOverride, current.ID, expectedVersion)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return ErrForwardingConflict
		}
		if billingChanged {
			if _, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET effective_expires_at=?,billing_mode_snapshot=?,generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE grant_id=? AND desired_state!='deleted'`, in.ExpiresAt, *in.BillingModeOverride, current.ID); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET effective_expires_at=?,generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE grant_id=? AND desired_state!='deleted'`, in.ExpiresAt, current.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_forward_hops SET generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE forward_id IN(SELECT id FROM user_forward_rules WHERE grant_id=? AND desired_state!='deleted')`, current.ID); err != nil {
			return err
		}
		if err := insertForwardAudit(ctx, tx, actor, "update", "tunnel_grant", current.ID, current.Username, ""); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		updated, err = r.GetUserTunnelGrant(ctx, publicID, username)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (r *TrafficRepository) DeleteUserTunnelGrant(ctx context.Context, publicID, username, actor string) error {
	username = strings.TrimSpace(username)
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()

	g, err := r.GetUserTunnelGrant(ctx, publicID, username)
	if err != nil {
		return err
	}
	if g.SourceType == GrantSourcePackage {
		return ErrAuthorizationModeConflict
	}
	var n int
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id=? AND desired_state!='deleted'`, g.ID).Scan(&n)
	if n > 0 {
		return ErrForwardingConflict
	}
	res, err := r.db.ExecContext(ctx, `DELETE FROM user_tunnel_grants WHERE id=?`, g.ID)
	if err != nil {
		return err
	}
	a, _ := res.RowsAffected()
	if a != 1 {
		return ErrTunnelGrantNotFound
	}
	_, _ = r.db.ExecContext(ctx, `INSERT INTO tunnel_audit_events(actor,action,entity_type,entity_id,username) VALUES(?,?,?,?,?)`, actor, "delete", "tunnel_grant", g.ID, g.Username)
	return nil
}

type CreateUserForwardInput struct {
	Username, Name, GrantPublicID, TargetHost string
	TargetType                                string
	TargetNodeID                              int64
	TargetPort                                int
	RequestedEntryPort                        int
	SourcePortECMPMode                        string
	SourceCIDRs                               []string
	TunnelVersion                             int64
	EffectiveExpiresAt                        *time.Time
	Actor                                     string
}

func (r *TrafficRepository) CreateUserForward(ctx context.Context, in CreateUserForwardInput) (*UserForwardRule, error) {
	in.Username = strings.TrimSpace(in.Username)
	in.Name = strings.TrimSpace(in.Name)
	in.TargetHost = strings.TrimSpace(in.TargetHost)
	in.TargetType = strings.TrimSpace(in.TargetType)
	if in.TargetType == "" {
		in.TargetType = "managed_node"
	}
	if in.TargetType == "managed_node" {
		if in.TargetNodeID <= 0 {
			return nil, ErrForwardingInvalid
		}
	} else if in.TargetType == "custom" {
		in.TargetNodeID = 0
	} else {
		return nil, ErrForwardingForbidden
	}
	if in.Username == "" || in.Name == "" || in.TargetHost == "" || in.TargetPort < 1 || in.TargetPort > 65535 || in.RequestedEntryPort < 0 || in.RequestedEntryPort > 65535 {
		return nil, ErrForwardingInvalid
	}
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, in.Username)
	if err != nil {
		return nil, err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	g, err := scanTunnelGrant(tx.QueryRowContext(ctx, selectTunnelGrant+` WHERE public_id=? AND username=?`, in.GrantPublicID, in.Username))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTunnelGrantNotFound
	}
	if err != nil {
		return nil, err
	}
	t, err := scanTunnelTemplate(tx.QueryRowContext(ctx, selectTunnelTemplate+` WHERE id=?`, g.TunnelID))
	if err != nil {
		return nil, ErrTunnelTemplateNotFound
	}
	if in.TunnelVersion > 0 && t.Version != in.TunnelVersion {
		return nil, ErrForwardingConflict
	}
	forwardNetwork := ForwardNetworkTCPUDP
	if in.RequestedEntryPort != 0 && (in.RequestedEntryPort < t.PortRangeStart || in.RequestedEntryPort > t.PortRangeEnd) {
		return nil, ErrForwardingInvalid
	}
	var userEnabled int
	if err := tx.QueryRowContext(ctx, `SELECT is_active FROM users WHERE username=?`, in.Username).Scan(&userEnabled); err != nil {
		return nil, ErrUserNotFound
	}
	var used int64
	_ = tx.QueryRowContext(ctx, `SELECT
COALESCE((SELECT billed_bytes FROM user_tunnel_grant_usage_archive WHERE grant_id=?),0)+
COALESCE((SELECT SUM(`+forwardBilledUsageExpression+`) FROM user_forward_usage u JOIN user_forward_rules f ON f.id=u.forward_id WHERE f.grant_id=?),0)`, g.ID, g.ID).Scan(&used)
	if g.StateAt(time.Now().UTC(), userEnabled != 0, t.State, used) != "active" {
		return nil, ErrForwardingForbidden
	}
	var active int
	_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id=? AND desired_state='active'`, g.ID).Scan(&active)
	if g.MaxActiveForwards > 0 && active >= g.MaxActiveForwards {
		return nil, ErrForwardingLimit
	}
	if t.MaxTotalForwards > 0 {
		var total int
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id IN(SELECT id FROM user_tunnel_grants WHERE tunnel_id=?) AND desired_state='active'`, t.ID).Scan(&total)
		if total >= t.MaxTotalForwards {
			return nil, ErrForwardingLimit
		}
	}
	var expectedHops int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tunnel_template_hops WHERE tunnel_id=?`, t.ID).Scan(&expectedHops); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT h.id,h.position,h.server_id,COALESCE(h.connect_host,''),COALESCE(rs.name,''),COALESCE(NULLIF(rs.ip_address,''),NULLIF(rs.ip_address_v6,''),''),rs.status,COALESCE(rs.xray_running,0),EXISTS(SELECT 1 FROM federated_servers fs WHERE fs.server_id=rs.id),h.member_index,h.priority,h.weight,h.strategy FROM tunnel_template_hops h JOIN remote_servers rs ON rs.id=h.server_id AND rs.deleted_at IS NULL WHERE h.tunnel_id=? ORDER BY h.position,h.member_index`, t.ID)
	if err != nil {
		return nil, err
	}
	type hopSeed struct {
		id                   int64
		pos                  int
		sid                  int64
		override, name, host string
		status               string
		xrayRunning          int
		federated            int
		memberIndex          int
		priority             int
		weight               int
		strategy             string
	}
	seeds := []hopSeed{}
	for rows.Next() {
		var s hopSeed
		if err := rows.Scan(&s.id, &s.pos, &s.sid, &s.override, &s.name, &s.host, &s.status, &s.xrayRunning, &s.federated, &s.memberIndex, &s.priority, &s.weight, &s.strategy); err != nil {
			rows.Close()
			return nil, err
		}
		if s.override != "" {
			s.host = s.override
		}
		if !isValidTargetHost(s.host) || (s.status != "online" && s.status != "connected") || s.xrayRunning == 0 || s.federated != 0 {
			rows.Close()
			return nil, ErrForwardingInvalid
		}
		seeds = append(seeds, s)
	}
	rows.Close()
	groupCount := 0
	for i, seed := range seeds {
		if i == 0 || seed.pos != seeds[i-1].pos {
			groupCount++
		}
	}
	if len(seeds) < 1 || groupCount > 8 || len(seeds) != expectedHops {
		return nil, ErrForwardingInvalid
	}
	if err := normalizeForwardingBillingMode(g.BillingModeOverride); err != nil {
		return nil, err
	}
	billing := *g.BillingModeOverride
	spMode, ok := NormalizeForwardSourcePortECMPMode(in.SourcePortECMPMode)
	if !ok {
		return nil, ErrForwardingInvalid
	}
	publicID := forwardingID("fwd_")
	sourceCIDRs, err := json.Marshal(in.SourceCIDRs)
	if err != nil {
		return nil, ErrForwardingInvalid
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO user_forward_rules(public_id,grant_id,username,name,target_type,target_node_id,target_host,target_port,network,source_port_ecmp_mode,source_cidrs,requested_entry_port,effective_expires_at,billing_mode_snapshot,traffic_multiplier_milli_snapshot) VALUES(?,?,?,?, ?,?,?,?,?,?,?,?,?,?,?)`, publicID, g.ID, in.Username, in.Name, in.TargetType, in.TargetNodeID, in.TargetHost, in.TargetPort, forwardNetwork, spMode, string(sourceCIDRs), in.RequestedEntryPort, in.EffectiveExpiresAt, billing, t.TrafficMultiplierMilli)
	if err != nil {
		return nil, err
	}
	forwardID, _ := res.LastInsertId()
	// Group seeds by position; every member of a group listens on the same
	// logical port, chosen free on all member servers (global server+port
	// allocation check). The entry group port is the fixed entry port.
	type seedGroup struct {
		pos     int
		members []int // indexes into seeds
	}
	groups := []seedGroup{}
	for i, seed := range seeds {
		if len(groups) == 0 || groups[len(groups)-1].pos != seed.pos {
			groups = append(groups, seedGroup{pos: seed.pos})
		}
		groups[len(groups)-1].members = append(groups[len(groups)-1].members, i)
	}
	groupServerIDs := func(g seedGroup) []int64 {
		ids := make([]int64, len(g.members))
		for i, idx := range g.members {
			ids[i] = seeds[idx].sid
		}
		return ids
	}
	entryPort, err := findCommonForwardPortTx(ctx, tx, groupServerIDs(groups[0]), forwardNetwork, t.PortRangeStart, t.PortRangeEnd, in.RequestedEntryPort, nil)
	if err != nil {
		return nil, err
	}
	hopPorts := make([]int, len(seeds))
	for gi, g := range groups {
		port := entryPort
		if gi > 0 {
			excluded := map[int]bool{entryPort: true}
			port, err = findCommonForwardPortTx(ctx, tx, groupServerIDs(g), forwardNetwork, t.PortRangeStart, t.PortRangeEnd, 0, excluded)
			if err != nil && errors.Is(err, ErrForwardingLimit) {
				port, err = findCommonForwardPortTx(ctx, tx, groupServerIDs(g), forwardNetwork, t.PortRangeStart, t.PortRangeEnd, 0, nil)
			}
			if err != nil {
				return nil, err
			}
		}
		for _, idx := range g.members {
			hopPorts[idx] = port
		}
	}
	hopIDs := make([]int64, len(seeds))
	resourceTags := make([]string, len(seeds))
	for i, s := range seeds {
		port := hopPorts[i]
		allocationIDs, err := reserveForwardPortTx(ctx, tx, s.sid, forwardNetwork, port)
		if err != nil {
			return nil, err
		}
		resourceID := fmt.Sprintf("rd_%s_h%d", strings.TrimPrefix(publicID, "fwd_"), i)
		if s.memberIndex > 0 {
			resourceID = fmt.Sprintf("rd_%s_h%dm%d", strings.TrimPrefix(publicID, "fwd_"), s.pos, s.memberIndex)
		}
		resourceTags[i] = tunnelidentity.Tag(resourceID)
		hopIDRes, err := tx.ExecContext(ctx, `INSERT INTO user_forward_hops(forward_id,template_hop_id,position,server_id,resource_id,resource_tag,listen_port,next_host,next_port,member_index,priority,weight,strategy,connect_host) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, forwardID, s.id, s.pos, s.sid, resourceID, resourceTags[i], port, "", 0, s.memberIndex, s.priority, s.weight, s.strategy, s.override)
		if err != nil {
			return nil, err
		}
		hopIDs[i], _ = hopIDRes.LastInsertId()
		for _, allocationID := range allocationIDs {
			if _, err = tx.ExecContext(ctx, `UPDATE server_port_allocations SET owner_id=? WHERE id=?`, hopIDs[i], allocationID); err != nil {
				return nil, err
			}
		}
	}
	for i := range seeds {
		nextHost, nextPort := in.TargetHost, in.TargetPort
		// Next group = first seed with a greater position.
		for j := i + 1; j < len(seeds); j++ {
			if seeds[j].pos > seeds[i].pos {
				nextHost = seeds[j].host
				nextPort = hopPorts[j]
				break
			}
		}
		if _, err = tx.ExecContext(ctx, `UPDATE user_forward_hops SET next_host=?,next_port=? WHERE id=?`, nextHost, nextPort, hopIDs[i]); err != nil {
			return nil, err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE user_forward_rules SET allocated_entry_port=? WHERE id=?`, entryPort, forwardID); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO user_forward_usage(forward_id,cycle_started_at) VALUES(?,?)`, forwardID, time.Now().UTC()); err != nil {
		return nil, err
	}
	// Seed the collector baseline before Guard enables the entry inbounds. The
	// generic collector intentionally treats an unseen tag's first sample as a
	// baseline, which would otherwise discard the tunnel's initial traffic.
	// Every entry-group member is billed, so seed each member's tag.
	for i, s := range seeds {
		if s.pos != groups[0].pos {
			continue
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO node_traffic(server_id,tag,type,uplink,downlink,total_uplink,total_downlink,last_uplink,last_downlink)
VALUES(?,?,'inbound',0,0,0,0,0,0)
ON CONFLICT(server_id,tag,type) DO NOTHING`, s.sid, resourceTags[i]); err != nil {
			return nil, err
		}
	}
	if err := insertForwardAudit(ctx, tx, in.Actor, "create", "user_forward", forwardID, in.Username, ""); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetUserForward(ctx, publicID, in.Username)
}

func forwardReservationNetworks(network string) ([]string, []string, error) {
	switch network {
	case ForwardNetworkTCP:
		return []string{ForwardNetworkTCP}, []string{ForwardNetworkTCP, ForwardNetworkTCPUDP}, nil
	case ForwardNetworkTCPUDP:
		return []string{ForwardNetworkTCP, ForwardNetworkUDP}, []string{ForwardNetworkTCP, ForwardNetworkUDP, ForwardNetworkTCPUDP}, nil
	default:
		return nil, nil, ErrForwardingInvalid
	}
}

func validateTunnelPortRangeForExistingForwardsTx(ctx context.Context, tx *sql.Tx, tunnelID int64, start, end int) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT f.id, f.name, f.allocated_entry_port, f.requested_entry_port, COALESCE(h.listen_port, 0)
		FROM user_forward_rules f
		JOIN user_tunnel_grants g ON g.id = f.grant_id
		LEFT JOIN user_forward_hops h ON h.forward_id = f.id
		WHERE g.tunnel_id = ?
		  AND f.desired_state != 'deleted'
		  AND (
			(f.allocated_entry_port > 0 AND (f.allocated_entry_port < ? OR f.allocated_entry_port > ?))
			OR (f.requested_entry_port > 0 AND (f.requested_entry_port < ? OR f.requested_entry_port > ?))
			OR (COALESCE(h.listen_port, 0) > 0 AND (h.listen_port < ? OR h.listen_port > ?))
		  )
		ORDER BY f.id, h.position
	`, tunnelID, start, end, start, end, start, end)
	if err != nil {
		return fmt.Errorf("check existing forward ports: %w", err)
	}
	defer rows.Close()

	seen := make(map[string]bool)
	var conflicts []string
	for rows.Next() {
		var fid int64
		var name string
		var entryPort, requestedPort, hopPort int
		if err := rows.Scan(&fid, &name, &entryPort, &requestedPort, &hopPort); err != nil {
			return err
		}
		displayName := strings.TrimSpace(name)
		if displayName == "" {
			displayName = fmt.Sprintf("#%d", fid)
		}
		for _, port := range []int{entryPort, requestedPort, hopPort} {
			if port <= 0 || (port >= start && port <= end) {
				continue
			}
			key := fmt.Sprintf("%d:%d", fid, port)
			if seen[key] {
				continue
			}
			seen[key] = true
			conflicts = append(conflicts, fmt.Sprintf("%s:%d", displayName, port))
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(conflicts) == 0 {
		return nil
	}
	summary := strings.Join(conflicts, "、")
	if len(conflicts) > 5 {
		summary = strings.Join(conflicts[:5], "、") + fmt.Sprintf(" 等 %d 个端口", len(conflicts))
	}
	return fmt.Errorf("%w: 已有转发端口超出新范围（%d–%d）：%s，请先调整或删除相关转发", ErrForwardingConflict, start, end, summary)
}

func findCommonForwardPortTx(ctx context.Context, tx *sql.Tx, serverIDs []int64, network string, start, end, requested int, excluded map[int]bool) (int, error) {
	span := end - start + 1
	if len(serverIDs) == 0 || start < 1 || end > 65535 || span <= 0 || requested < 0 || requested > 65535 {
		return 0, ErrForwardingInvalid
	}
	_, conflictNetworks, err := forwardReservationNetworks(network)
	if err != nil {
		return 0, err
	}
	serverPlaceholders := strings.TrimSuffix(strings.Repeat("?,", len(serverIDs)), ",")
	networkPlaceholders := strings.TrimSuffix(strings.Repeat("?,", len(conflictNetworks)), ",")
	args := make([]any, 0, len(serverIDs)+len(conflictNetworks)+2)
	for _, serverID := range serverIDs {
		args = append(args, serverID)
	}
	for _, value := range conflictNetworks {
		args = append(args, value)
	}
	args = append(args, start, end)
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT port FROM server_port_allocations WHERE server_id IN (`+serverPlaceholders+`) AND network IN (`+networkPlaceholders+`) AND port BETWEEN ? AND ?`, args...)
	if err != nil {
		return 0, err
	}
	used := make(map[int]bool)
	for rows.Next() {
		var port int
		if err := rows.Scan(&port); err != nil {
			rows.Close()
			return 0, err
		}
		used[port] = true
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if requested != 0 {
		if requested < start || requested > end {
			return 0, ErrForwardingInvalid
		}
		if used[requested] || excluded[requested] {
			return 0, ErrForwardingConflict
		}
		return requested, nil
	}
	seedBytes := make([]byte, 2)
	_, _ = rand.Read(seedBytes)
	seed := 0
	if len(seedBytes) == 2 {
		seed = int(seedBytes[0])<<8 | int(seedBytes[1])
	}
	for i := 0; i < span; i++ {
		port := start + (seed+i)%span
		if excluded[port] || used[port] {
			continue
		}
		return port, nil
	}
	return 0, ErrForwardingLimit
}

func reserveForwardPortTx(ctx context.Context, tx *sql.Tx, serverID int64, network string, port int) ([]int64, error) {
	reservationNetworks, _, err := forwardReservationNetworks(network)
	if err != nil {
		return nil, err
	}
	allocationIDs := make([]int64, 0, len(reservationNetworks))
	for _, value := range reservationNetworks {
		res, err := tx.ExecContext(ctx, `INSERT INTO server_port_allocations(server_id,network,port,owner_type,owner_id) VALUES(?,?,?,'forward_hop',0)`, serverID, value, port)
		if err != nil {
			if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") {
				return nil, ErrForwardingConflict
			}
			return nil, err
		}
		id, _ := res.LastInsertId()
		allocationIDs = append(allocationIDs, id)
	}
	return allocationIDs, nil
}

// FindOccupiedForwardPortAllocation checks whether port is already reserved
// on serverID by any overlapping network in server_port_allocations.
func (r *TrafficRepository) FindOccupiedForwardPortAllocation(ctx context.Context, serverID int64, networks []string, port int) (string, string, bool, error) {
	if r == nil || r.db == nil || serverID <= 0 || port <= 0 {
		return "", "", false, nil
	}
	checkNets := map[string]struct{}{ForwardNetworkTCPUDP: {}}
	for _, n := range networks {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case ForwardNetworkTCP:
			checkNets[ForwardNetworkTCP] = struct{}{}
		case ForwardNetworkUDP:
			checkNets[ForwardNetworkUDP] = struct{}{}
		case ForwardNetworkTCPUDP:
			checkNets[ForwardNetworkTCP] = struct{}{}
			checkNets[ForwardNetworkUDP] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(checkNets))
	for k := range checkNets {
		ordered = append(ordered, k)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ordered)), ",")
	args := make([]any, 0, len(ordered)+2)
	args = append(args, serverID)
	for _, netName := range ordered {
		args = append(args, netName)
	}
	args = append(args, port)

	var ownerType, network string
	err := r.db.QueryRowContext(
		ctx,
		`SELECT owner_type, network FROM server_port_allocations WHERE server_id = ? AND network IN (`+placeholders+`) AND port = ? LIMIT 1`,
		args...,
	).Scan(&ownerType, &network)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return ownerType, network, true, nil
}

// ReallocateUserForwardPorts replaces every per-hop identity and port in one
// transaction. It is only used after Guard reports port_in_use/port_reserved;
// replacing the resource ID avoids mutating an immutable Guard definition.
func (r *TrafficRepository) ReallocateUserForwardPorts(ctx context.Context, publicID, username string) (*UserForwardRule, error) {
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	identityWhere := `public_id=?`
	identityArgs := []any{strings.TrimSpace(publicID)}
	if strings.TrimSpace(username) != "" {
		identityWhere += ` AND username=?`
		identityArgs = append(identityArgs, strings.TrimSpace(username))
	}
	checkArgs := append([]any(nil), identityArgs...)
	res, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET updated_at=updated_at WHERE `+identityWhere+` AND desired_state='active' AND requested_entry_port=0`, checkArgs...)
	if err != nil {
		return nil, err
	}
	matched, _ := res.RowsAffected()
	if matched != 1 {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE `+identityWhere, identityArgs...).Scan(&exists); err != nil {
			return nil, err
		}
		if exists == 0 {
			return nil, ErrUserForwardNotFound
		}
		return nil, ErrForwardingConflict
	}
	forward, err := scanUserForward(tx.QueryRowContext(ctx, selectUserForward+` WHERE `+identityWhere, identityArgs...))
	if err != nil {
		return nil, err
	}
	if err := loadForwardHopsFrom(ctx, tx, &forward); err != nil {
		return nil, err
	}
	if len(forward.Hops) == 0 {
		return nil, ErrForwardingConflict
	}
	var portStart, portEnd int
	if err := tx.QueryRowContext(ctx, `SELECT t.port_range_start,t.port_range_end
FROM user_forward_rules f
JOIN user_tunnel_grants g ON g.id=f.grant_id
JOIN tunnel_templates t ON t.id=g.tunnel_id
	WHERE f.id=?`, forward.ID).Scan(&portStart, &portEnd); err != nil {
		return nil, err
	}
	for _, hop := range forward.Hops {
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id=?`, hop.ID); err != nil {
			return nil, err
		}
	}
	type hopGroup struct {
		pos     int
		members []int
	}
	groups := []hopGroup{}
	for i, hop := range forward.Hops {
		if len(groups) == 0 || groups[len(groups)-1].pos != hop.Position {
			groups = append(groups, hopGroup{pos: hop.Position})
		}
		groups[len(groups)-1].members = append(groups[len(groups)-1].members, i)
	}
	groupIDs := func(g hopGroup) []int64 {
		ids := make([]int64, len(g.members))
		for i, idx := range g.members {
			ids[i] = forward.Hops[idx].ServerID
		}
		return ids
	}
	hop0Excluded := map[int]bool{forward.Hops[0].ListenPort: true}
	entryPort, err := findCommonForwardPortTx(ctx, tx, groupIDs(groups[0]), ForwardNetworkTCPUDP, portStart, portEnd, 0, hop0Excluded)
	if err != nil {
		return nil, err
	}
	hopPorts := make([]int, len(forward.Hops))
	for gi, g := range groups {
		port := entryPort
		if gi > 0 {
			oldPort := forward.Hops[g.members[0]].ListenPort
			excluded := map[int]bool{entryPort: true, oldPort: true}
			port, err = findCommonForwardPortTx(ctx, tx, groupIDs(g), ForwardNetworkTCPUDP, portStart, portEnd, 0, excluded)
			if err != nil && errors.Is(err, ErrForwardingLimit) {
				port, err = findCommonForwardPortTx(ctx, tx, groupIDs(g), ForwardNetworkTCPUDP, portStart, portEnd, 0, map[int]bool{oldPort: true})
			}
			if err != nil && errors.Is(err, ErrForwardingLimit) {
				port, err = findCommonForwardPortTx(ctx, tx, groupIDs(g), ForwardNetworkTCPUDP, portStart, portEnd, 0, nil)
			}
			if err != nil {
				return nil, err
			}
		}
		for _, idx := range g.members {
			hopPorts[idx] = port
		}
	}
	resourceTags := make([]string, len(forward.Hops))
	for i, hop := range forward.Hops {
		port := hopPorts[i]
		allocationIDs, err := reserveForwardPortTx(ctx, tx, hop.ServerID, ForwardNetworkTCPUDP, port)
		if err != nil {
			return nil, err
		}
		resourceID := forwardingID("rhop_")
		resourceTags[i] = tunnelidentity.Tag(resourceID)
		if _, err := tx.ExecContext(ctx, `UPDATE user_forward_hops SET resource_id=?,resource_tag=?,listen_port=?,generation=generation+1,applied_generation=0,observed_state='pending',last_error='',updated_at=CURRENT_TIMESTAMP WHERE id=?`, resourceID, resourceTags[i], port, hop.ID); err != nil {
			return nil, err
		}
		for _, allocationID := range allocationIDs {
			if _, err := tx.ExecContext(ctx, `UPDATE server_port_allocations SET owner_id=? WHERE id=?`, hop.ID, allocationID); err != nil {
				return nil, err
			}
		}
	}
	for i := range forward.Hops {
		for j := i + 1; j < len(forward.Hops); j++ {
			if forward.Hops[j].Position > forward.Hops[i].Position {
				if _, err := tx.ExecContext(ctx, `UPDATE user_forward_hops SET next_port=? WHERE id=?`, hopPorts[j], forward.Hops[i].ID); err != nil {
					return nil, err
				}
				break
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET network=?,allocated_entry_port=?,observed_state='pending',generation=generation+1,applied_generation=0,last_error_code='',last_error_detail='',updated_at=CURRENT_TIMESTAMP WHERE id=?`, ForwardNetworkTCPUDP, entryPort, forward.ID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_usage SET last_raw_uplink=0,last_raw_downlink=0,updated_at=CURRENT_TIMESTAMP WHERE forward_id=?`, forward.ID); err != nil {
		return nil, err
	}
	// Reallocation mints fresh tags for every hop; seed the collector
	// baseline for each entry-group member so no member's first sample is
	// discarded as a baseline (see CreateUserForward).
	for i, hop := range forward.Hops {
		if hop.Position != groups[0].pos {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO node_traffic(server_id,tag,type,uplink,downlink,total_uplink,total_downlink,last_uplink,last_downlink)
VALUES(?,?,'inbound',0,0,0,0,0,0)
ON CONFLICT(server_id,tag,type) DO NOTHING`, hop.ServerID, resourceTags[i]); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetUserForward(ctx, publicID, username)
}

const selectUserForward = `SELECT id,public_id,grant_id,username,name,target_type,target_node_id,target_host,target_port,network,COALESCE(NULLIF(source_port_ecmp_mode,''),'auto'),source_cidrs,requested_entry_port,allocated_entry_port,desired_state,observed_state,suspend_reason,generation,applied_generation,effective_expires_at,billing_mode_snapshot,traffic_multiplier_milli_snapshot,last_error_code,last_error_detail,created_at,updated_at FROM user_forward_rules`

func scanUserForward(s rowScanner) (UserForwardRule, error) {
	var f UserForwardRule
	var expiry sql.NullString
	var sourceCIDRs string
	err := s.Scan(&f.ID, &f.PublicID, &f.GrantID, &f.Username, &f.Name, &f.TargetType, &f.TargetNodeID, &f.TargetHost, &f.TargetPort, &f.Network, &f.SourcePortECMPMode, &sourceCIDRs, &f.RequestedEntryPort, &f.AllocatedEntryPort, &f.DesiredState, &f.ObservedState, &f.SuspendReason, &f.Generation, &f.AppliedGeneration, &expiry, &f.BillingModeSnapshot, &f.TrafficMultiplierMilliSnapshot, &f.LastErrorCode, &f.LastErrorDetail, &f.CreatedAt, &f.UpdatedAt)
	f.EffectiveExpiresAt = managedParseNullTime(expiry)
	_ = json.Unmarshal([]byte(sourceCIDRs), &f.SourceCIDRs)
	return f, err
}

type forwardingRowsQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func loadForwardHopsFrom(ctx context.Context, queryer forwardingRowsQueryer, f *UserForwardRule) error {
	rows, err := queryer.QueryContext(ctx, `SELECT h.id,h.forward_id,h.template_hop_id,h.position,h.server_id,COALESCE(rs.name,''),h.resource_id,h.resource_tag,h.listen_port,h.next_host,h.next_port,h.desired_state,h.observed_state,h.generation,h.applied_generation,h.retry_count,h.last_error,h.updated_at,h.member_index,h.priority,h.weight,h.strategy,h.connect_host FROM user_forward_hops h LEFT JOIN remote_servers rs ON rs.id=h.server_id WHERE h.forward_id=? ORDER BY h.position,h.member_index`, f.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var h UserForwardHop
		if err := rows.Scan(&h.ID, &h.ForwardID, &h.TemplateHopID, &h.Position, &h.ServerID, &h.ServerName, &h.ResourceID, &h.ResourceTag, &h.ListenPort, &h.NextHost, &h.NextPort, &h.DesiredState, &h.ObservedState, &h.Generation, &h.AppliedGeneration, &h.RetryCount, &h.LastError, &h.UpdatedAt, &h.MemberIndex, &h.Priority, &h.Weight, &h.Strategy, &h.ConnectHost); err != nil {
			return err
		}
		f.Hops = append(f.Hops, h)
	}
	return rows.Err()
}

func (r *TrafficRepository) loadForwardHops(ctx context.Context, f *UserForwardRule) error {
	return loadForwardHopsFrom(ctx, r.db, f)
}

func (r *TrafficRepository) LoadForwardHops(ctx context.Context, f *UserForwardRule) error {
	return loadForwardHopsFrom(ctx, r.db, f)
}
func (r *TrafficRepository) GetUserForward(ctx context.Context, publicID, username string) (*UserForwardRule, error) {
	q := selectUserForward + ` WHERE public_id=?`
	args := []any{strings.TrimSpace(publicID)}
	if username != "" {
		q += ` AND username=?`
		args = append(args, strings.TrimSpace(username))
	}
	f, err := scanUserForward(r.db.QueryRowContext(ctx, q, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserForwardNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := r.loadForwardHops(ctx, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

func (r *TrafficRepository) GetUserForwardByID(ctx context.Context, id int64) (*UserForwardRule, error) {
	q := selectUserForward + ` WHERE id=?`
	f, err := scanUserForward(r.db.QueryRowContext(ctx, q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserForwardNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := r.loadForwardHops(ctx, &f); err != nil {
		return nil, err
	}
	return &f, nil
}
func (r *TrafficRepository) listUserForwardsWhere(ctx context.Context, where string, args ...any) ([]UserForwardRule, error) {
	q := selectUserForward + ` WHERE ` + where + ` ORDER BY id DESC`
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserForwardRule{}
	for rows.Next() {
		f, err := scanUserForward(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	for i := range out {
		if err := r.loadForwardHops(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

func (r *TrafficRepository) ListUserForwards(ctx context.Context, username string) ([]UserForwardRule, error) {
	where := `desired_state!='deleted'`
	args := []any{}
	if strings.TrimSpace(username) != "" {
		where += ` AND username=?`
		args = append(args, strings.TrimSpace(username))
	}
	return r.listUserForwardsWhere(ctx, where, args...)
}

// ListAdminForwards returns all non-deleted forwards plus any forwards stuck in
// cleanup_pending so administrators can inspect and force-cleanup rules whose
// hop server went offline permanently.
func (r *TrafficRepository) ListAdminForwards(ctx context.Context, username string) ([]UserForwardRule, error) {
	where := `(desired_state!='deleted' OR observed_state='cleanup_pending')`
	args := []any{}
	if strings.TrimSpace(username) != "" {
		where += ` AND username=?`
		args = append(args, strings.TrimSpace(username))
	}
	return r.listUserForwardsWhere(ctx, where, args...)
}

func (r *TrafficRepository) ListForwardReconcileCandidates(ctx context.Context) ([]UserForwardRule, error) {
	rows, err := r.db.QueryContext(ctx, selectUserForward+` WHERE desired_state!='deleted' OR observed_state='cleanup_pending' ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserForwardRule{}
	for rows.Next() {
		forward, err := scanUserForward(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, forward)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := r.loadForwardHops(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SyncUserForwardUsage snapshots the entry-hop node_traffic counters into the
// forwarding ledger. Only position 0 is billed, so a multi-hop route is never
// charged once per server. When the entry hop is a group, every member's
// counter is summed exactly once: traffic through any entry is billed, and
// no byte is counted twice (downstream hops are never billed).
func (r *TrafficRepository) SyncUserForwardUsage(ctx context.Context) error {
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	rows, err := r.db.QueryContext(ctx, `SELECT f.id, COALESCE(SUM(nt.uplink),0), COALESCE(SUM(nt.downlink),0)
FROM user_forward_rules f
JOIN user_forward_hops h ON h.forward_id=f.id AND h.position=0
LEFT JOIN node_traffic nt ON nt.server_id=h.server_id AND nt.tag=h.resource_tag AND nt.type='inbound'
GROUP BY f.id
`)
	if err != nil {
		return err
	}
	type sample struct{ id, up, down int64 }
	samples := []sample{}
	for rows.Next() {
		var value sample
		if err := rows.Scan(&value.id, &value.up, &value.down); err != nil {
			rows.Close()
			return err
		}
		samples = append(samples, value)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, value := range samples {
		var lastUp, lastDown int64
		if err := tx.QueryRowContext(ctx, `SELECT last_raw_uplink,last_raw_downlink FROM user_forward_usage WHERE forward_id=?`, value.id).Scan(&lastUp, &lastDown); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				if _, err := tx.ExecContext(ctx, `INSERT INTO user_forward_usage(forward_id,cycle_started_at,last_raw_uplink,last_raw_downlink) VALUES(?,?,?,?)`, value.id, time.Now().UTC(), value.up, value.down); err != nil {
					return err
				}
				continue
			}
			return err
		}
		deltaUp, deltaDown := value.up-lastUp, value.down-lastDown
		if deltaUp < 0 {
			deltaUp = value.up
		}
		if deltaDown < 0 {
			deltaDown = value.down
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_forward_usage SET uplink_bytes=uplink_bytes+?,downlink_bytes=downlink_bytes+?,last_raw_uplink=?,last_raw_downlink=?,updated_at=CURRENT_TIMESTAMP WHERE forward_id=?`, deltaUp, deltaDown, value.up, value.down, value.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *TrafficRepository) GetUserForwardUsage(ctx context.Context, forwardID int64) (*ForwardUsage, error) {
	var usage ForwardUsage
	err := r.db.QueryRowContext(ctx, `SELECT forward_id,cycle_started_at,uplink_bytes,downlink_bytes,updated_at FROM user_forward_usage WHERE forward_id=?`, forwardID).Scan(&usage.ForwardID, &usage.CycleStartedAt, &usage.UplinkBytes, &usage.DownlinkBytes, &usage.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserForwardNotFound
	}
	if err != nil {
		return nil, err
	}
	return &usage, nil
}
func (r *TrafficRepository) MarkUserForwardDeployment(ctx context.Context, id int64, observed string, applied bool, code, detail string) error {
	appliedSQL := "applied_generation"
	if applied {
		appliedSQL = "generation"
	}
	_, err := r.db.ExecContext(ctx, `UPDATE user_forward_rules SET observed_state=?,applied_generation=`+appliedSQL+`,last_error_code=?,last_error_detail=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, observed, code, detail, id)
	return err
}

func (r *TrafficRepository) MarkUserForwardSystemState(ctx context.Context, id int64, observed, reason, code, detail string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE user_forward_rules
SET observed_state=?, suspend_reason=?, last_error_code=?, last_error_detail=?, updated_at=CURRENT_TIMESTAMP
WHERE id=? AND desired_state='active'`, observed, reason, code, detail, id)
	return err
}

func (r *TrafficRepository) PrepareUserForwardSystemSuspend(ctx context.Context, publicID, username, reason string) (*UserForwardRule, error) {
	username = strings.TrimSpace(username)
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return nil, err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	forward, err := r.GetUserForward(ctx, publicID, username)
	if err != nil {
		return nil, err
	}
	if forward.DesiredState != ForwardDesiredActive {
		return nil, ErrForwardingConflict
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET observed_state='provisioning',suspend_reason=?,generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND desired_state='active'`, reason, forward.ID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_hops SET generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE forward_id=?`, forward.ID); err != nil {
		return nil, err
	}
	if err := insertForwardAudit(ctx, tx, "system", "system_suspend", "user_forward", forward.ID, forward.Username, reason); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetUserForward(ctx, publicID, username)
}

func (r *TrafficRepository) PrepareUserForwardSystemApply(ctx context.Context, publicID, username string) (*UserForwardRule, error) {
	username = strings.TrimSpace(username)
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return nil, err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	forward, err := r.GetUserForward(ctx, publicID, username)
	if err != nil {
		return nil, err
	}
	if forward.DesiredState != ForwardDesiredActive {
		return nil, ErrForwardingConflict
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET observed_state='provisioning',suspend_reason='none',generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND desired_state='active'`, forward.ID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_hops SET desired_state='active',generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE forward_id=?`, forward.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetUserForward(ctx, publicID, username)
}
func (r *TrafficRepository) MarkUserForwardHop(ctx context.Context, id int64, observed string, applied bool, lastError string) error {
	appliedSQL := "applied_generation"
	if applied {
		appliedSQL = "generation"
	}
	_, err := r.db.ExecContext(ctx, `UPDATE user_forward_hops SET observed_state=?,applied_generation=`+appliedSQL+`,last_error=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, observed, lastError, id)
	return err
}
func (r *TrafficRepository) SetUserForwardDesired(ctx context.Context, publicID, username, desired, observed, reason, actor string) (*UserForwardRule, error) {
	if desired != ForwardDesiredActive && desired != ForwardDesiredInactive && desired != ForwardDesiredDeleted {
		return nil, ErrForwardingInvalid
	}
	username = strings.TrimSpace(username)
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return nil, err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	f, err := r.GetUserForward(ctx, publicID, username)
	if err != nil {
		return nil, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE user_forward_rules SET desired_state=?,observed_state=?,suspend_reason=?,generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE id=?`, desired, observed, reason, f.ID); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE user_forward_hops SET desired_state=?,generation=generation+1,updated_at=CURRENT_TIMESTAMP WHERE forward_id=?`, desired, f.ID); err != nil {
		return nil, err
	}
	_ = insertForwardAudit(ctx, tx, actor, desired, "user_forward", f.ID, f.Username, "")
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetUserForward(ctx, publicID, username)
}
func (r *TrafficRepository) FinalizeUserForwardDelete(ctx context.Context, id int64) error {
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO user_tunnel_grant_usage_archive(grant_id,billed_bytes,updated_at)
SELECT f.grant_id,
       `+forwardBilledUsageExpression+`,
       CURRENT_TIMESTAMP
FROM user_forward_rules f JOIN user_forward_usage u ON u.forward_id=f.id
WHERE f.id=?
ON CONFLICT(grant_id) DO UPDATE SET
 billed_bytes=user_tunnel_grant_usage_archive.billed_bytes+excluded.billed_bytes,
 updated_at=CURRENT_TIMESTAMP`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id IN(SELECT id FROM user_forward_hops WHERE forward_id=?)`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM user_forward_hops WHERE forward_id=?`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM user_forward_usage WHERE forward_id=?`, id); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE user_forward_rules SET observed_state='suspended',updated_at=CURRENT_TIMESTAMP WHERE id=?`, id)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func insertForwardAudit(ctx context.Context, tx *sql.Tx, actor, action, entityType string, entityID int64, username, details string) error {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "system"
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO tunnel_audit_events(actor,action,entity_type,entity_id,username,details) VALUES(?,?,?,?,?,?)`, actor, action, entityType, entityID, username, details)
	return err
}

func (r *TrafficRepository) ListForwardAudit(ctx context.Context, username, entityType string, entityID int64, limit int) ([]ForwardAuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT id,actor,action,entity_type,entity_id,username,details,created_at FROM tunnel_audit_events WHERE 1=1`
	args := []any{}
	if strings.TrimSpace(username) != "" {
		query += ` AND username=?`
		args = append(args, strings.TrimSpace(username))
	}
	if strings.TrimSpace(entityType) != "" {
		query += ` AND entity_type=?`
		args = append(args, strings.TrimSpace(entityType))
	}
	if entityID > 0 {
		query += ` AND entity_id=?`
		args = append(args, entityID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ForwardAuditEvent{}
	for rows.Next() {
		var item ForwardAuditEvent
		if err := rows.Scan(&item.ID, &item.Actor, &item.Action, &item.EntityType, &item.EntityID, &item.Username, &item.Details, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

type UpdateUserForwardInput struct {
	Name               string
	TargetType         string
	TargetNodeID       int64
	TargetHost         string
	TargetPort         int
	RequestedEntryPort int
	SourcePortECMPMode string
	SourceCIDRs        []string
	Actor              string
}

func (r *TrafficRepository) UpdateUserForward(ctx context.Context, publicID, username string, in UpdateUserForwardInput) (*UserForwardRule, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, ErrForwardingInvalid
	}
	username = strings.TrimSpace(username)
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return nil, err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	f, err := r.GetUserForward(ctx, publicID, username)
	if err != nil {
		return nil, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if in.SourceCIDRs == nil {
		in.SourceCIDRs = []string{}
	}
	sourceCIDRsJSON, err := json.Marshal(in.SourceCIDRs)
	if err != nil {
		return nil, ErrForwardingInvalid
	}

	targetChanged := false
	targetType := f.TargetType
	targetHost := f.TargetHost
	targetPort := f.TargetPort
	targetNodeID := f.TargetNodeID
	if in.TargetType != "" {
		targetType = in.TargetType
	}
	if targetType == "custom" {
		if in.TargetHost != "" && in.TargetHost != f.TargetHost {
			targetChanged = true
			targetHost = in.TargetHost
		}
		if in.TargetPort > 0 && in.TargetPort != f.TargetPort {
			targetChanged = true
			targetPort = in.TargetPort
		}
		targetNodeID = 0
	} else if in.TargetNodeID > 0 && (in.TargetNodeID != f.TargetNodeID || (in.TargetHost != "" && in.TargetHost != f.TargetHost) || (in.TargetPort > 0 && in.TargetPort != f.TargetPort)) {
		targetChanged = true
		targetNodeID = in.TargetNodeID
		if in.TargetHost != "" {
			targetHost = in.TargetHost
		}
		if in.TargetPort > 0 {
			targetPort = in.TargetPort
		}
	}

	allocatedEntryPort := f.AllocatedEntryPort
	requestedEntryPort := f.RequestedEntryPort
	if in.RequestedEntryPort > 0 && in.RequestedEntryPort != f.AllocatedEntryPort {
		var portStart, portEnd int
		if err := tx.QueryRowContext(ctx, `SELECT t.port_range_start, t.port_range_end FROM user_forward_rules f JOIN user_tunnel_grants g ON g.id=f.grant_id JOIN tunnel_templates t ON t.id=g.tunnel_id WHERE f.id=?`, f.ID).Scan(&portStart, &portEnd); err != nil {
			return nil, err
		}
		if in.RequestedEntryPort < portStart || in.RequestedEntryPort > portEnd {
			return nil, ErrForwardingInvalid
		}
		if len(f.Hops) == 0 {
			return nil, ErrForwardingConflict
		}
		// Every entry-group member listens on the same entry port, so a port
		// change moves all of them; the reservation must be free on each
		// entry server or the whole update rolls back.
		entryHops := make([]UserForwardHop, 0, len(f.Hops))
		for _, hop := range f.Hops {
			if hop.Position == f.Hops[0].Position {
				entryHops = append(entryHops, hop)
			}
		}
		for _, hop := range entryHops {
			if _, err := tx.ExecContext(ctx, `DELETE FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id=?`, hop.ID); err != nil {
				return nil, err
			}
		}
		for _, hop := range entryHops {
			allocIDs, err := reserveForwardPortTx(ctx, tx, hop.ServerID, f.Network, in.RequestedEntryPort)
			if err != nil {
				return nil, err
			}
			for _, aid := range allocIDs {
				if _, err = tx.ExecContext(ctx, `UPDATE server_port_allocations SET owner_id=? WHERE id=?`, hop.ID, aid); err != nil {
					return nil, err
				}
			}
			if _, err = tx.ExecContext(ctx, `UPDATE user_forward_hops SET listen_port=?, generation=generation+1, updated_at=CURRENT_TIMESTAMP WHERE id=?`, in.RequestedEntryPort, hop.ID); err != nil {
				return nil, err
			}
		}
		allocatedEntryPort = in.RequestedEntryPort
		requestedEntryPort = in.RequestedEntryPort
	}

	nextSPMode := f.SourcePortECMPMode
	if nextSPMode == "" {
		nextSPMode = ForwardSourcePortECMPAuto
	}
	if strings.TrimSpace(in.SourcePortECMPMode) != "" {
		normalized, ok := NormalizeForwardSourcePortECMPMode(in.SourcePortECMPMode)
		if !ok {
			return nil, ErrForwardingInvalid
		}
		nextSPMode = normalized
	}
	if _, err = tx.ExecContext(ctx, `UPDATE user_forward_rules SET name=?, target_type=?, target_node_id=?, target_host=?, target_port=?, source_port_ecmp_mode=?, source_cidrs=?, requested_entry_port=?, allocated_entry_port=?, generation=generation+1, updated_at=CURRENT_TIMESTAMP WHERE id=?`, in.Name, targetType, targetNodeID, targetHost, targetPort, nextSPMode, string(sourceCIDRsJSON), requestedEntryPort, allocatedEntryPort, f.ID); err != nil {
		return nil, err
	}

	if targetChanged {
		if _, err = tx.ExecContext(ctx, `UPDATE user_forward_hops SET next_host=?, next_port=?, generation=generation+1, updated_at=CURRENT_TIMESTAMP WHERE forward_id=? AND position=(SELECT MAX(position) FROM user_forward_hops WHERE forward_id=?)`, targetHost, targetPort, f.ID, f.ID); err != nil {
			return nil, err
		}
	}

	_ = insertForwardAudit(ctx, tx, in.Actor, "update", "user_forward", f.ID, f.Username, fmt.Sprintf("target_node_id=%d port=%d", targetNodeID, allocatedEntryPort))
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetUserForward(ctx, publicID, username)
}

func (r *TrafficRepository) TouchUserForwardGeneration(ctx context.Context, forwardID int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_hops SET generation=generation+1, applied_generation=0, observed_state='pending', updated_at=CURRENT_TIMESTAMP WHERE forward_id=?`, forwardID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_forward_rules SET generation=generation+1, applied_generation=0, observed_state='pending', updated_at=CURRENT_TIMESTAMP WHERE id=?`, forwardID); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *TrafficRepository) SyncServerIPDriftForwards(ctx context.Context, serverID int64, newIP string) ([]int64, error) {
	if err := forwardingInitialized(r); err != nil {
		return nil, err
	}
	newIP = strings.TrimSpace(newIP)
	if newIP == "" || net.ParseIP(newIP) == nil {
		return nil, ErrForwardingInvalid
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	affectedForwardMap := make(map[int64]bool)

	// 1. Find intermediate hops pointing to this server as their next hop
	rows1, err := tx.QueryContext(ctx, `
		SELECT h.id, h.forward_id
		FROM user_forward_hops h
		JOIN user_forward_hops next_h ON next_h.forward_id = h.forward_id AND next_h.position = h.position + 1
		LEFT JOIN tunnel_template_hops tth ON tth.id = next_h.template_hop_id
		WHERE next_h.server_id = ?
		  AND h.next_host != ?
		  AND (tth.connect_host IS NULL OR tth.connect_host = '')
	`, serverID, newIP)
	if err != nil {
		return nil, err
	}
	var hopIDsToUpdate []int64
	for rows1.Next() {
		var hid, fid int64
		if err := rows1.Scan(&hid, &fid); err == nil {
			hopIDsToUpdate = append(hopIDsToUpdate, hid)
			affectedForwardMap[fid] = true
		}
	}
	rows1.Close()

	for _, hid := range hopIDsToUpdate {
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_forward_hops
			SET next_host = ?, generation = generation + 1, applied_generation = 0, observed_state = 'pending', updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, newIP, hid); err != nil {
			return nil, err
		}
	}

	// 2. Find exit hops pointing to a managed_node located on this server
	rows2, err := tx.QueryContext(ctx, `
		SELECT h.id, f.id
		FROM user_forward_hops h
		JOIN user_forward_rules f ON f.id = h.forward_id
		JOIN nodes n ON n.id = f.target_node_id
		JOIN remote_servers rs ON rs.name = n.original_server
		WHERE rs.id = ?
		  AND f.target_type = 'managed_node'
		  AND (h.next_host != ? OR f.target_host != ?)
		  AND h.position = (SELECT MAX(position) FROM user_forward_hops WHERE forward_id = f.id)
	`, serverID, newIP, newIP)
	if err != nil {
		return nil, err
	}
	var exitHopIDs []int64
	var exitFwdIDs []int64
	for rows2.Next() {
		var hid, fid int64
		if err := rows2.Scan(&hid, &fid); err == nil {
			exitHopIDs = append(exitHopIDs, hid)
			exitFwdIDs = append(exitFwdIDs, fid)
			affectedForwardMap[fid] = true
		}
	}
	rows2.Close()

	for i, hid := range exitHopIDs {
		fid := exitFwdIDs[i]
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_forward_hops
			SET next_host = ?, generation = generation + 1, applied_generation = 0, observed_state = 'pending', updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, newIP, hid); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_forward_rules
			SET target_host = ?, generation = generation + 1, applied_generation = 0, observed_state = 'pending', updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, newIP, fid); err != nil {
			return nil, err
		}
	}

	// 3. For any active forward where serverID is hop k, hop k+1 needs its SourceCIDRs updated with serverID's new IP
	rows3, err := tx.QueryContext(ctx, `
		SELECT next_h.id, h.forward_id
		FROM user_forward_hops h
		JOIN user_forward_hops next_h ON next_h.forward_id = h.forward_id AND next_h.position = h.position + 1
		JOIN user_forward_rules f ON f.id = h.forward_id
		WHERE h.server_id = ? AND f.desired_state = 'active'
	`, serverID)
	if err != nil {
		return nil, err
	}
	var nextHopIDsToBump []int64
	for rows3.Next() {
		var nextHID, fid int64
		if err := rows3.Scan(&nextHID, &fid); err == nil {
			nextHopIDsToBump = append(nextHopIDsToBump, nextHID)
			affectedForwardMap[fid] = true
		}
	}
	rows3.Close()

	for _, nextHID := range nextHopIDsToBump {
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_forward_hops
			SET generation = generation + 1, applied_generation = 0, observed_state = 'pending', updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, nextHID); err != nil {
			return nil, err
		}
	}

	// Bump generation for all affected forward rules
	var affectedIDs []int64
	for fid := range affectedForwardMap {
		affectedIDs = append(affectedIDs, fid)
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_forward_rules
			SET generation = generation + 1, applied_generation = 0, observed_state = 'pending', updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, fid); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return affectedIDs, nil
}


