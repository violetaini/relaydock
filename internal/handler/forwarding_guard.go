package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/expiryguard"
	"github.com/violetaini/relaydock/internal/tunnelidentity"
)

const (
	forwardingGuardReadyTTL      = 2 * time.Minute
	forwardingGuardTunnelNetwork = "tcp_udp"
)

type forwardingGuardReadiness struct {
	checkedAt                 time.Time
	tokenHash                 [sha256.Size]byte
	full                      bool
	lb                        bool
	lbLatency                 bool
	globalRoute               bool
	sourcePortECMP            bool
	sourcePortECMPSensitivity bool
	selfUpgrade               bool
	minListenPort             int
	guardVersion              string
}

// ForwardingGuardDeployer sends tunnel mutations only through the signed,
// durable expiry-guard API installed beside each relaydock-agent.
type ForwardingGuardDeployer struct {
	managed *ManagedNodesHandler

	mu    sync.Mutex
	ready map[int64]forwardingGuardReadiness
	now   func() time.Time
}

func NewForwardingGuardDeployer(managed *ManagedNodesHandler) *ForwardingGuardDeployer {
	return &ForwardingGuardDeployer{
		managed: managed,
		ready:   make(map[int64]forwardingGuardReadiness),
		now:     time.Now,
	}
}

type forwardingGuardCapabilities struct {
	GuardVersion              string   `json:"guard_version"`
	MinListenPort             int      `json:"min_listen_port"`
	TunnelLBV1                bool     `json:"tunnel_lb_v1"`
	TunnelLBLatencyV1         bool     `json:"tunnel_lb_latency_v1"`
	TunnelGlobalRouteV1       bool     `json:"tunnel_global_route_v1"`
	SourcePortECMP            bool     `json:"source_port_ecmp_v1"`
	SourcePortECMPSensitivity bool     `json:"source_port_ecmp_sensitivity_v1"`
	SelfUpgradeV1             bool     `json:"self_upgrade_v1"`
	ManagedTunnelV1 bool     `json:"managed_tunnel_v1"`
	InboundExpiryV1 bool     `json:"inbound_expiry_v1"`
	InboundACLV1    bool     `json:"inbound_acl_v1"`
	TunnelNetworks  []string `json:"tunnel_networks"`
	MaxLeaseSeconds int      `json:"max_lease_seconds"`
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func forwardingGuardHasRequiredCapabilities(capabilities forwardingGuardCapabilities) bool {
	return forwardingGuardHasBasicCapabilities(capabilities) && capabilities.InboundACLV1 &&
		containsString(capabilities.TunnelNetworks, forwardingGuardTunnelNetwork) && capabilities.MaxLeaseSeconds >= 300
}

func forwardingGuardHasBasicCapabilities(capabilities forwardingGuardCapabilities) bool {
	return capabilities.ManagedTunnelV1 && capabilities.InboundExpiryV1
}

func (d *ForwardingGuardDeployer) ensureReady(ctx context.Context, serverID int64, requireFullCapabilities bool) error {
	if d == nil || d.managed == nil || d.managed.repo == nil {
		return errors.New("managed tunnel guard is unavailable")
	}
	server, err := d.managed.repo.GetRemoteServer(ctx, serverID)
	if err != nil || server == nil {
		return errors.New("managed tunnel server is unavailable")
	}
	now := d.now().UTC()
	tokenHash := sha256.Sum256([]byte(server.Token))
	d.mu.Lock()
	cached, ok := d.ready[serverID]
	d.mu.Unlock()
	if ok && cached.tokenHash == tokenHash && now.Sub(cached.checkedAt) < forwardingGuardReadyTTL &&
		(!requireFullCapabilities || cached.full) {
		return nil
	}

	body, err := d.managed.callManagedExpiryGuard(ctx, serverID, http.MethodGet, "/v1/capabilities", nil)
	if err != nil {
		return fmt.Errorf("managed tunnel capability handshake: %w", err)
	}
	var capabilities forwardingGuardCapabilities
	if err := json.Unmarshal(body, &capabilities); err != nil {
		return errors.New("managed tunnel guard returned invalid capabilities")
	}
	if !forwardingGuardHasBasicCapabilities(capabilities) {
		return errors.New("managed tunnel guard lacks required tunnel or expiry capability")
	}
	if err := d.managed.syncManagedExpiryGuardAgentToken(ctx, serverID, server.Token); err != nil {
		return errors.New("managed tunnel guard Agent token synchronization failed")
	}
	full := forwardingGuardHasRequiredCapabilities(capabilities)
	d.mu.Lock()
	d.ready[serverID] = forwardingGuardReadiness{
		checkedAt:                 now,
		tokenHash:                 tokenHash,
		full:                      full,
		lb:                        capabilities.TunnelLBV1,
		lbLatency:                 capabilities.TunnelLBLatencyV1,
		globalRoute:               capabilities.TunnelGlobalRouteV1,
		sourcePortECMP:            capabilities.SourcePortECMP,
		sourcePortECMPSensitivity: capabilities.SourcePortECMPSensitivity,
		selfUpgrade:               capabilities.SelfUpgradeV1,
		minListenPort:             capabilities.MinListenPort,
		guardVersion:              strings.TrimSpace(capabilities.GuardVersion),
	}
	d.mu.Unlock()
	if requireFullCapabilities && !full {
		return errors.New("managed tunnel guard lacks required TCP+UDP, expiry, or ACL capability")
	}
	return nil
}

func (d *ForwardingGuardDeployer) Probe(ctx context.Context, serverID int64) error {
	return d.ensureReady(ctx, serverID, true)
}

// ProbeLB verifies the Guard advertises tunnel_lb_v1, required on any node
// that sends multi-target hop-group specs. Fails closed with an explicit
// capability error instead of silently degrading to a single target.
func (d *ForwardingGuardDeployer) ProbeLB(ctx context.Context, serverID int64) error {
	if err := d.ensureReady(ctx, serverID, true); err != nil {
		return err
	}
	d.mu.Lock()
	ready := d.ready[serverID]
	d.mu.Unlock()
	if !ready.lb {
		return fmt.Errorf("%w: server %d guard lacks tunnel_lb_v1 for hop group", ErrForwardTunnelCapability, serverID)
	}
	return nil
}

func forwardingGuardErrorCode(body []byte) string {
	var envelope struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body, &envelope) != nil {
		return ""
	}
	return envelope.Code
}

func classifyForwardingGuardError(err error) error {
	if err == nil {
		return nil
	}
	var responseErr *managedExpiryGuardHTTPError
	if errors.As(err, &responseErr) {
		code := forwardingGuardErrorCode(responseErr.Body)
		if code == "port_in_use" || code == "port_reserved" {
			return fmt.Errorf("%w: %v", ErrForwardTunnelPortInUse, err)
		}
	}
	message := err.Error()
	if strings.Contains(message, `"code":"port_in_use"`) || strings.Contains(message, `"code": "port_in_use"`) ||
		strings.Contains(message, `"code":"port_reserved"`) || strings.Contains(message, `"code": "port_reserved"`) {
		return fmt.Errorf("%w: %v", ErrForwardTunnelPortInUse, err)
	}
	return err
}

func validateForwardingGuardACK(body []byte, resourceID, tag string, generation int64, state string) error {
	var ack struct {
		Success  bool `json:"success"`
		Resource struct {
			ResourceID string `json:"resource_id"`
			Tag        string `json:"tag"`
			Generation int64  `json:"generation"`
			State      string `json:"state"`
		} `json:"resource"`
	}
	if err := json.Unmarshal(body, &ack); err != nil || !ack.Success || ack.Resource.ResourceID != resourceID ||
		ack.Resource.Tag != tag || ack.Resource.Generation != generation || ack.Resource.State != state {
		return errors.New("managed tunnel guard did not acknowledge the operation")
	}
	return nil
}

func forwardingGuardApplyPayload(spec ForwardTunnelSpec) map[string]any {
	payload := map[string]any{
		"resource_id":    spec.ResourceID,
		"generation":     spec.Generation,
		"listen_ip":      "0.0.0.0",
		"listen_port":    spec.ListenPort,
		"target_ip":      spec.TargetHost,
		"target_port":    spec.TargetPort,
		"network":        forwardingGuardTunnelNetwork,
		"source_cidrs":   spec.SourceCIDRs,
		"hard_not_after": spec.HardNotAfter.UTC(),
		"lease_until":    spec.LeaseUntil.UTC(),
	}
	if len(spec.Targets) > 1 || (spec.Strategy != "" && spec.Strategy != "single") {
		payload["targets"] = spec.Targets
		payload["strategy"] = spec.Strategy
	}
	if spec.SourcePortECMP != nil {
		payload["source_port_ecmp"] = spec.SourcePortECMP
	}
	return payload
}

func (d *ForwardingGuardDeployer) cachedSourcePortECMP(serverID int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	cached, ok := d.ready[serverID]
	return ok && cached.sourcePortECMP
}

func (d *ForwardingGuardDeployer) cachedSourcePortECMPSensitivity(serverID int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	cached, ok := d.ready[serverID]
	return ok && cached.sourcePortECMPSensitivity
}

// ensureLBReady fails closed when a multi-target spec would be sent to a
// Guard without tunnel_lb_v1 (old Guards would silently use one target).
func (d *ForwardingGuardDeployer) ensureLBReady(ctx context.Context, spec ForwardTunnelSpec) error {
	if len(spec.Targets) <= 1 && (spec.Strategy == "" || spec.Strategy == "single") {
		return nil
	}
	if err := d.ensureReady(ctx, spec.ServerID, true); err != nil {
		return err
	}
	d.mu.Lock()
	ready := d.ready[spec.ServerID]
	d.mu.Unlock()
	if !ready.lb {
		return fmt.Errorf("%w: server %d guard lacks tunnel_lb_v1 for hop group", ErrForwardTunnelCapability, spec.ServerID)
	}
	if strings.EqualFold(strings.TrimSpace(spec.Strategy), expiryguard.TunnelStrategyLowestLatency) && !ready.lbLatency {
		return fmt.Errorf("%w: server %d guard lacks tunnel_lb_latency_v1 for lowest_latency strategy", ErrForwardTunnelCapability, spec.ServerID)
	}
	return nil
}

func (d *ForwardingGuardDeployer) Apply(ctx context.Context, spec ForwardTunnelSpec) error {
	if err := d.ensureLBReady(ctx, spec); err != nil {
		return err
	}
	if err := d.ensureReady(ctx, spec.ServerID, true); err != nil {
		return err
	}
	if spec.HardNotAfter == nil {
		return errors.New("managed tunnel hard expiry is required")
	}
	effectiveSpec := spec
	// Source-port ECMP defaults to "auto". If an entry server runs an older
	// expiry-guard without source_port_ecmp_v1, gracefully omit it instead of
	// blocking tunnel creation or lease renewal.
	if effectiveSpec.SourcePortECMP != nil && !d.cachedSourcePortECMP(spec.ServerID) {
		log.Printf("[Forwarding] entry server %d expiry-guard lacks source_port_ecmp_v1; deploying %s with ordinary ephemeral source ports", spec.ServerID, spec.ResourceID)
		effectiveSpec.SourcePortECMP = nil
	} else if effectiveSpec.SourcePortECMP != nil && !d.cachedSourcePortECMPSensitivity(spec.ServerID) {
		cloned := *effectiveSpec.SourcePortECMP
		cloned.Sensitivity = ""
		effectiveSpec.SourcePortECMP = &cloned
	}
	payload := forwardingGuardApplyPayload(effectiveSpec)
	body, err := d.managed.callManagedExpiryGuard(ctx, effectiveSpec.ServerID, http.MethodPut, "/v1/tunnels/apply", payload)
	if err != nil {
		classified := classifyForwardingGuardError(err)
		if effectiveSpec.ListenPort > 0 && effectiveSpec.ListenPort < 1024 &&
			(strings.Contains(classified.Error(), "invalid_port") || strings.Contains(classified.Error(), "invalid port")) {
			return fmt.Errorf("server %d arcway-expiry-guard does not support listen_port %d (<1024); upgrade arcway-expiry-guard: %w", effectiveSpec.ServerID, effectiveSpec.ListenPort, classified)
		}
		return classified
	}
	return validateForwardingGuardACK(body, effectiveSpec.ResourceID, effectiveSpec.Tag, effectiveSpec.Generation, "active")
}

func (d *ForwardingGuardDeployer) mutate(ctx context.Context, serverID int64, resourceID string, generation int64, method, path string) error {
	if err := d.ensureReady(ctx, serverID, false); err != nil {
		return err
	}
	body, err := d.managed.callManagedExpiryGuard(ctx, serverID, method, path, map[string]any{
		"resource_id": resourceID,
		"generation":  generation,
	})
	if err != nil {
		// Only the current Guard's structured not_found response is an idempotent
		// removal. A proxy or old endpoint returning a generic 404 fails closed.
		var responseErr *managedExpiryGuardHTTPError
		if method == http.MethodDelete && errors.As(err, &responseErr) && responseErr.StatusCode == http.StatusNotFound &&
			forwardingGuardErrorCode(responseErr.Body) == "not_found" {
			return nil
		}
		return err
	}
	expectedState := "suspended"
	if method == http.MethodDelete {
		expectedState = "deleted"
	}
	return validateForwardingGuardACK(body, resourceID, tunnelidentity.Tag(resourceID), generation, expectedState)
}

func (d *ForwardingGuardDeployer) Suspend(ctx context.Context, serverID int64, resourceID string, generation int64) error {
	return d.mutate(ctx, serverID, resourceID, generation, http.MethodPost, "/v1/tunnels/suspend")
}

func (d *ForwardingGuardDeployer) Remove(ctx context.Context, serverID int64, resourceID string, generation int64) error {
	return d.mutate(ctx, serverID, resourceID, generation, http.MethodDelete, "/v1/tunnels/remove")
}

// TargetHealth reads Guard tunnel status and returns target_health.
func (d *ForwardingGuardDeployer) TargetHealth(ctx context.Context, serverID int64, resourceID string) ([]ForwardTargetHealth, error) {
	body, err := d.managed.callManagedExpiryGuard(ctx, serverID, http.MethodPost, "/v1/tunnels/status", map[string]any{"resource_id": resourceID})
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Success bool `json:"success"`
		Status  struct {
			TargetHealth []ForwardTargetHealth `json:"target_health"`
		} `json:"resource"`
		TargetHealth []ForwardTargetHealth `json:"target_health"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, err
	}
	if len(envelope.Status.TargetHealth) > 0 {
		return envelope.Status.TargetHealth, nil
	}
	return envelope.TargetHealth, nil
}

// PreferTarget pushes a fail-safe TTL-bounded preferred target override to a
// Guard that advertises tunnel_global_route_v1 (for global DAG optimal paths).
func (d *ForwardingGuardDeployer) PreferTarget(ctx context.Context, serverID int64, resourceID, targetHost string, targetPort, ttlSeconds int) error {
	if err := d.ensureReady(ctx, serverID, false); err != nil {
		return err
	}
	d.mu.Lock()
	ready := d.ready[serverID]
	d.mu.Unlock()
	if !ready.globalRoute {
		return fmt.Errorf("%w: server %d guard lacks tunnel_global_route_v1", ErrForwardTunnelCapability, serverID)
	}
	_, err := d.managed.callManagedExpiryGuard(ctx, serverID, http.MethodPost, "/v1/tunnels/prefer", map[string]any{
		"resource_id": resourceID,
		"target_host": targetHost,
		"target_port": targetPort,
		"ttl_seconds": ttlSeconds,
	})
	return err
}

// SourcePortStatus queries live source-port ECMP telemetry from the Guard.
func (d *ForwardingGuardDeployer) SourcePortStatus(ctx context.Context, serverID int64, resourceID string) (*expiryguard.SourcePortECMPStatus, error) {
	detail, err := d.SourcePortStatusDetail(ctx, serverID, resourceID)
	if err != nil || detail == nil {
		return nil, err
	}
	return detail.Status, nil
}

// SourcePortGuardDetail reports Guard capability/version alongside live ECMP telemetry.
type SourcePortGuardDetail struct {
	GuardVersion string
	GuardCapable bool
	SelfUpgrade  bool
	Status       *expiryguard.SourcePortECMPStatus
	RelayHealth  *expiryguard.TunnelRelayHealth
}

// SourcePortStatusDetail queries Guard capabilities and live source-port ECMP
// telemetry so the panel can distinguish an older Guard from a legacy tunnel.
func (d *ForwardingGuardDeployer) SourcePortStatusDetail(ctx context.Context, serverID int64, resourceID string) (*SourcePortGuardDetail, error) {
	if err := d.ensureReady(ctx, serverID, false); err != nil {
		return nil, err
	}
	d.mu.Lock()
	ready := d.ready[serverID]
	d.mu.Unlock()
	detail := &SourcePortGuardDetail{
		GuardVersion: ready.guardVersion,
		GuardCapable: ready.sourcePortECMP,
		SelfUpgrade:  ready.selfUpgrade,
	}
	if !ready.sourcePortECMP {
		return detail, nil
	}
	body, err := d.managed.callManagedExpiryGuard(ctx, serverID, http.MethodPost, "/v1/tunnels/status", map[string]any{"resource_id": resourceID})
	if err != nil {
		return detail, err
	}
	var envelope struct {
		Success  bool `json:"success"`
		Resource struct {
			SourcePortECMP *expiryguard.SourcePortECMPStatus `json:"source_port_ecmp"`
			RelayHealth    *expiryguard.TunnelRelayHealth    `json:"relay_health"`
		} `json:"resource"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return detail, err
	}
	detail.Status = envelope.Resource.SourcePortECMP
	detail.RelayHealth = envelope.Resource.RelayHealth
	return detail, nil
}
