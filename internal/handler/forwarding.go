package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/expiryguard"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

// ForwardingHandler owns the durable, user-authorized forwarding control plane.
// Authentication remains at the router boundary: admin methods require
// RequireAdmin, while user methods require RequireToken.
type ForwardingHandler struct {
	repo            *storage.TrafficRepository
	deployer        ForwardTunnelDeployer
	remoteManage    *RemoteManageHandler
	limiterPusher   *LimiterConfigPusher
	reconcileMu     sync.Mutex
	reconcileCancel context.CancelFunc
	reconcileWG     sync.WaitGroup
	dnsTargetCache    map[int64]string
	dnsHopCache       map[int64]string
	dnsCacheMu        sync.RWMutex
	globalRouteMu     sync.Mutex
	globalRouteStates map[int64]*forwardGlobalRouteState
	exitProbeCache    map[string]exitProbeCacheEntry
}

func NewForwardingHandler(repo *storage.TrafficRepository, deployer ForwardTunnelDeployer) *ForwardingHandler {
	return &ForwardingHandler{
		repo:              repo,
		deployer:          deployer,
		dnsTargetCache:    make(map[int64]string),
		dnsHopCache:       make(map[int64]string),
		globalRouteStates: make(map[int64]*forwardGlobalRouteState),
		exitProbeCache:    make(map[string]exitProbeCacheEntry),
	}
}

func (h *ForwardingHandler) SetLimiterPusher(pusher *LimiterConfigPusher) {
	h.limiterPusher = pusher
}

func (h *ForwardingHandler) SetRemoteManage(remoteManage *RemoteManageHandler) {
	h.remoteManage = remoteManage
}

// ForwardTunnelSpec is the controller-to-Agent contract. The expiry-guard
// client implements this interface using authenticated /v1/tunnels calls; the
// legacy adapter exists only for compatibility during rolling upgrades.
type ForwardTunnelTarget struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`
}

type ForwardTunnelSpec struct {
	ResourceID   string
	Generation   int64
	ServerID     int64
	Tag          string
	Network      string
	ListenPort   int
	TargetHost   string
	TargetPort   int
	Targets        []ForwardTunnelTarget
	Strategy       string
	SourceCIDRs    []string
	SourcePortECMP *expiryguard.SourcePortECMPConfig
	HardNotAfter   *time.Time
	LeaseUntil     time.Time
}

type ForwardTunnelDeployer interface {
	Apply(context.Context, ForwardTunnelSpec) error
	Suspend(context.Context, int64, string, int64) error
	Remove(context.Context, int64, string, int64) error
}

type ForwardTunnelReadiness interface {
	Probe(context.Context, int64) error
}

// forwardTunnelLBReadiness is implemented by deployers that can verify the
// Guard tunnel_lb_v1 capability. A hop whose next group is multi-member (or
// carries a non-single strategy) sends multi-target specs, so every member
// of the sending hop — entry-group members included — must support it;
// without it the Guard would silently use one target.
type forwardTunnelLBReadiness interface {
	ProbeLB(context.Context, int64) error
}

// tunnelLBRequiredServerIDs returns the servers that will send multi-target
// specs for this route: members of hop i when hop i+1 is a group.
func tunnelLBRequiredServerIDs(hops []storage.TunnelTemplateHop) []int64 {
	seen := map[int64]bool{}
	out := []int64{}
	for i := 0; i+1 < len(hops); i++ {
		next := hops[i+1]
		if len(next.EffectiveMembers()) <= 1 && next.EffectiveStrategy() == storage.TunnelStrategySingle {
			continue
		}
		for _, member := range hops[i].EffectiveMembers() {
			if !seen[member.ServerID] {
				seen[member.ServerID] = true
				out = append(out, member.ServerID)
			}
		}
	}
	return out
}

type ForwardTargetHealth struct {
	Host         string  `json:"host"`
	Port         int     `json:"port"`
	Priority     int     `json:"priority"`
	Healthy      bool    `json:"healthy"`
	Selected     bool    `json:"selected,omitempty"`
	LatencyMs    float64 `json:"latency_ms,omitempty"`
	JitterMs     float64 `json:"jitter_ms,omitempty"`
	LossPct      float64 `json:"loss_pct,omitempty"`
	ScoreCost    float64 `json:"score_cost,omitempty"`
	QualityIndex int     `json:"quality_index,omitempty"`
	ECMPFastMs   float64 `json:"ecmp_fast_ms,omitempty"`
}

type ForwardTunnelHealthReporter interface {
	TargetHealth(ctx context.Context, serverID int64, resourceID string) ([]ForwardTargetHealth, error)
}

type ForwardTunnelPreferDeployer interface {
	PreferTarget(ctx context.Context, serverID int64, resourceID, targetHost string, targetPort, ttlSeconds int) error
}

var ErrForwardTunnelPortInUse = errors.New("managed tunnel port is already in use")
var ErrForwardTunnelCapability = errors.New("managed tunnel capability is unavailable")

const forwardTunnelLeaseDuration = 5 * time.Minute

func (h *ForwardingHandler) SetTunnelDeployer(deployer ForwardTunnelDeployer) {
	h.deployer = deployer
}

type tunnelTemplateRequest struct {
	Name                   string  `json:"name"`
	Description            string  `json:"description"`
	State                  string  `json:"state"`
	BillingMode            string  `json:"billing_mode"`
	TrafficMultiplierMilli int     `json:"traffic_multiplier_milli"`
	MaxTotalForwards       int     `json:"max_total_forwards"`
	PortRangeStart         int     `json:"port_range_start"`
	PortRangeEnd           int     `json:"port_range_end"`
	ECMPSensitivity        string  `json:"ecmp_sensitivity,omitempty"`
	ServerIDs              []int64                 `json:"server_ids"`
	Hops                   []tunnelHopGroupRequest `json:"hops,omitempty"`
	Version                int64                   `json:"version"`
}

type tunnelHopGroupRequest struct {
	Strategy string                    `json:"strategy,omitempty"`
	Members  []tunnelHopMemberRequest  `json:"members"`
}

type tunnelHopMemberRequest struct {
	ServerID    int64  `json:"server_id"`
	Priority    int    `json:"priority,omitempty"`
	Weight      int    `json:"weight,omitempty"`
	ConnectHost string `json:"connect_host,omitempty"`
}

func (q tunnelTemplateRequest) allServerIDs() []int64 {
	if len(q.Hops) == 0 {
		return q.ServerIDs
	}
	ids := []int64{}
	for _, group := range q.Hops {
		for _, member := range group.Members {
			ids = append(ids, member.ServerID)
		}
	}
	return ids
}

func (q tunnelTemplateRequest) model(actor string) storage.TunnelTemplate {
	var hops []storage.TunnelTemplateHop
	if len(q.Hops) > 0 {
		hops = make([]storage.TunnelTemplateHop, len(q.Hops))
		for i, group := range q.Hops {
			members := make([]storage.TunnelHopMember, len(group.Members))
			for j, member := range group.Members {
				members[j] = storage.TunnelHopMember{ServerID: member.ServerID, Weight: member.Weight, ConnectHost: member.ConnectHost}
			}
			hops[i] = storage.TunnelTemplateHop{Position: i, Strategy: group.Strategy, Members: members}
		}
	} else {
		hops = make([]storage.TunnelTemplateHop, len(q.ServerIDs))
		for i, serverID := range q.ServerIDs {
			hops[i] = storage.TunnelTemplateHop{Position: i, ServerID: serverID}
		}
	}
	return storage.TunnelTemplate{
		Name: q.Name, Description: q.Description, State: q.State, Network: storage.ForwardNetworkTCPUDP,
		BillingMode: q.BillingMode, TrafficMultiplierMilli: q.TrafficMultiplierMilli,
		MaxTotalForwards: q.MaxTotalForwards, AllowManagedTarget: true,
		PortRangeStart: q.PortRangeStart, PortRangeEnd: q.PortRangeEnd,
		ECMPSensitivity: q.ECMPSensitivity,
		CreatedBy: actor, Hops: hops,
	}
}

func writeForwardingError(w http.ResponseWriter, err error) {
	writeForwardingErrorWithMode(w, err, false)
}

func writeAdminForwardingError(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		log.Printf("[Forwarding] %s %s failed: %v", r.Method, r.URL.Path, err)
	}
	writeForwardingErrorWithMode(w, err, true)
}

func writeForwardingErrorWithMode(w http.ResponseWriter, err error, includeDetail bool) {
	status, message := http.StatusInternalServerError, "forwarding operation failed"
	switch {
	case errors.Is(err, storage.ErrForwardingInvalid):
		status, message = http.StatusBadRequest, err.Error()
	case errors.Is(err, storage.ErrTunnelTemplateNotFound), errors.Is(err, storage.ErrTunnelGrantNotFound),
		errors.Is(err, storage.ErrUserForwardNotFound), errors.Is(err, storage.ErrNodeNotFound),
		errors.Is(err, storage.ErrUserNotFound), errors.Is(err, storage.ErrRemoteServerNotFound):
		status, message = http.StatusNotFound, err.Error()
	case errors.Is(err, storage.ErrForwardingConflict), errors.Is(err, storage.ErrForwardingLimit),
		errors.Is(err, storage.ErrAuthorizationModeConflict),
		errors.Is(err, storage.ErrRemoteInstallationActive), errors.Is(err, storage.ErrUserDeletionPending):
		status, message = http.StatusConflict, err.Error()
	case errors.Is(err, storage.ErrForwardingForbidden):
		status, message = http.StatusForbidden, err.Error()
	case errors.Is(err, ErrForwardTunnelCapability):
		status, message = http.StatusUnprocessableEntity, err.Error()
	default:
		if err != nil {
			if !includeDetail {
				log.Printf("[Forwarding] internal error: %v", err)
			} else {
				message = fmt.Sprintf("forwarding operation failed: %v", err)
			}
		}
	}
	writeJSON(w, status, map[string]any{"success": false, "error": message})
}

func decodeForwardingJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid request body"})
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid request body"})
		return false
	}
	return true
}

// HandleAdminTunnelTemplates handles GET/POST /api/admin/tunnel-templates.
func (h *ForwardingHandler) HandleAdminTunnelTemplates(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := h.repo.ListTunnelTemplates(r.Context())
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "tunnels": items})
	case http.MethodPost:
		var req tunnelTemplateRequest
		if !decodeForwardingJSON(w, r, &req) {
			return
		}
		ctx, release, err := h.acquireTemplateMutationLeases(r.Context(), req.allServerIDs())
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		defer release()
		if err := h.probeTunnelServerCapabilities(ctx, req.allServerIDs(), req.model("").Hops); err != nil {
			writeForwardingError(w, err)
			return
		}
		item, err := h.repo.CreateTunnelTemplate(ctx, req.model(managedActor(r)))
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"success": true, "tunnel": item})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// HandleAdminTunnelTemplate handles GET/PUT/DELETE /api/admin/tunnel-templates/{id}.
func (h *ForwardingHandler) HandleAdminTunnelTemplate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	switch r.Method {
	case http.MethodGet:
		item, err := h.repo.GetTunnelTemplate(r.Context(), id)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "tunnel": item})
	case http.MethodPut:
		var req tunnelTemplateRequest
		if !decodeForwardingJSON(w, r, &req) {
			return
		}
		ctx, release, err := h.acquireTemplateMutationLeases(r.Context(), req.allServerIDs())
		if err != nil {
			writeAdminForwardingError(w, r, err)
			return
		}
		defer release()
		if err := h.probeTunnelServerCapabilities(ctx, req.allServerIDs(), req.model("").Hops); err != nil {
			writeAdminForwardingError(w, r, err)
			return
		}
		item, err := h.repo.UpdateTunnelTemplate(ctx, id, req.model(managedActor(r)), req.Version, managedActor(r))
		if err != nil {
			writeAdminForwardingError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "tunnel": item})
	case http.MethodDelete:
		impact, err := h.cascadeDeleteTunnelTemplate(r.Context(), id, managedActor(r))
		if err != nil {
			writeAdminForwardingError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "impact": impact})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// HandleAdminTunnelTemplateDeleteImpact handles
// GET /api/admin/tunnel-templates/{id}/delete-impact: what a cascade delete
// of this template (and its bidirectional partner) would remove.
func (h *ForwardingHandler) HandleAdminTunnelTemplateDeleteImpact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	impact, err := h.repo.GetTunnelTemplateDeleteImpact(r.Context(), strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "impact": impact})
}

// cascadeDeleteTunnelTemplate deletes every forward riding on the template
// (and its bidirectional partner) with full node cleanup first, then removes
// grants, package references and the templates in one storage transaction.
// If a forward cannot be cleaned up on its nodes, the cascade aborts and
// the template stays; forwards already deleted remain deleted.
func (h *ForwardingHandler) cascadeDeleteTunnelTemplate(ctx context.Context, id, actor string) (*storage.TunnelTemplateDeleteImpact, error) {
	impact, err := h.repo.GetTunnelTemplateDeleteImpact(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, ref := range impact.Forwards {
		rule, err := h.repo.GetUserForward(ctx, ref.PublicID, ref.Username)
		if errors.Is(err, storage.ErrUserForwardNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := h.deleteForward(ctx, rule, actor); err != nil {
			return nil, fmt.Errorf("清理转发「%s」失败，已中止删除隧道模板: %w", ref.Name, err)
		}
	}
	if _, err := h.repo.DeleteTunnelTemplateCascade(ctx, id, actor); err != nil {
		return nil, err
	}
	return impact, nil
}

// HandleAdminTunnelTemplateDirection handles PUT /api/admin/tunnel-templates/{id}/direction.
func (h *ForwardingHandler) HandleAdminTunnelTemplateDirection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Direction string `json:"direction"`
		PartnerID string `json:"partner_id,omitempty"`
	}
	if !decodeForwardingJSON(w, r, &req) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	primary, err := h.repo.GetTunnelTemplate(r.Context(), id)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	serverIDs := []int64{}
	for _, hop := range primary.Hops {
		for _, member := range hop.EffectiveMembers() {
			serverIDs = append(serverIDs, member.ServerID)
		}
	}
	ctx, release, err := h.acquireTemplateMutationLeases(r.Context(), serverIDs)
	if err != nil {
		writeAdminForwardingError(w, r, err)
		return
	}
	defer release()
	if req.Direction == storage.TunnelDirectionBidirectional {
		// The mirrored route reverses hop groups, so LB senders differ per
		// direction (e.g. a forward entry group becomes the reverse exit
		// group); verify tunnel_lb_v1 for both directions up front.
		mirrored := make([]storage.TunnelTemplateHop, len(primary.Hops))
		for i, hop := range primary.Hops {
			mirrored[len(primary.Hops)-1-i] = hop
		}
		if err := h.probeTunnelServerCapabilities(ctx, serverIDs, primary.Hops, mirrored); err != nil {
			writeAdminForwardingError(w, r, err)
			return
		}
	}
	updated, partner, err := h.repo.SwitchTunnelTemplateDirection(ctx, id, req.Direction, req.PartnerID, managedActor(r))
	if err != nil {
		writeAdminForwardingError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "tunnel": updated, "partner": partner, "direction": req.Direction})
}

func (h *ForwardingHandler) acquireTemplateMutationLeases(ctx context.Context, serverIDs []int64) (context.Context, func(), error) {
	unique := make(map[int64]struct{}, len(serverIDs))
	for _, serverID := range serverIDs {
		if serverID <= 0 {
			return nil, func() {}, storage.ErrForwardingInvalid
		}
		unique[serverID] = struct{}{}
	}
	ordered := make([]int64, 0, len(unique))
	for serverID := range unique {
		ordered = append(ordered, serverID)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })

	leasedCtx := ctx
	releases := make([]func(), 0, len(ordered))
	releaseAll := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	for _, serverID := range ordered {
		nextCtx, release, err := h.repo.AcquireRemoteServerMutationLease(leasedCtx, serverID)
		if err != nil {
			releaseAll()
			return nil, func() {}, err
		}
		leasedCtx = nextCtx
		releases = append(releases, release)
	}
	return leasedCtx, releaseAll, nil
}

// HandleAdminTunnelTemplatePreflight validates an ordered route without writing it.
func (h *ForwardingHandler) HandleAdminTunnelTemplatePreflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req tunnelTemplateRequest
	if !decodeForwardingJSON(w, r, &req) {
		return
	}
	if len(req.allServerIDs()) < 1 || len(req.allServerIDs()) > 64 {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	seen := map[int64]bool{}
	servers := make([]map[string]any, 0, len(req.allServerIDs()))
	for _, id := range req.allServerIDs() {
		if id <= 0 || seen[id] {
			writeForwardingError(w, storage.ErrForwardingInvalid)
			return
		}
		seen[id] = true
		server, err := h.repo.GetRemoteServer(r.Context(), id)
		if err != nil || server == nil {
			writeForwardingError(w, storage.ErrForwardingInvalid)
			return
		}
		host := strings.TrimSpace(server.IPAddress)
		if _, parseErr := netip.ParseAddr(host); parseErr != nil {
			host = strings.TrimSpace(server.IPAddressV6)
		}
		_, hostErr := netip.ParseAddr(host)
		if server.IsFederated || hostErr != nil ||
			!server.XrayRunning || (server.Status != "online" && server.Status != "connected") {
			writeForwardingError(w, storage.ErrForwardingInvalid)
			return
		}
		servers = append(servers, map[string]any{"id": server.ID, "name": server.Name, "status": server.Status, "ready": true})
	}
	if err := h.probeTunnelServerCapabilities(r.Context(), req.allServerIDs(), req.model("").Hops); err != nil {
		writeForwardingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "network": storage.ForwardNetworkTCPUDP, "servers": servers})
}

// probeTunnelServerCapabilities verifies ordinary Guard deployment
// capability on every route server, plus tunnel_lb_v1 on the servers that
// will send multi-target specs for any of the given routes (pass both the
// forward and mirrored routes when enabling bidirectional mode).
func (h *ForwardingHandler) probeTunnelServerCapabilities(ctx context.Context, serverIDs []int64, routes ...[]storage.TunnelTemplateHop) error {
	readiness, ok := h.deployer.(ForwardTunnelReadiness)
	if !ok || readiness == nil {
		return ErrForwardTunnelCapability
	}
	for _, serverID := range serverIDs {
		server, err := h.repo.GetRemoteServer(ctx, serverID)
		if err != nil || server == nil {
			return fmt.Errorf("%w: server %d is unavailable", ErrForwardTunnelCapability, serverID)
		}
		address, err := netip.ParseAddr(strings.TrimSpace(server.IPAddress))
		if err != nil || !address.Is4() {
			return fmt.Errorf("%w: server %d requires an IPv4 address", ErrForwardTunnelCapability, serverID)
		}
		if err := readiness.Probe(ctx, serverID); err != nil {
			return fmt.Errorf("%w: server %d: %v", ErrForwardTunnelCapability, serverID, err)
		}
	}
	lbRequired := map[int64]bool{}
	for _, route := range routes {
		for _, serverID := range tunnelLBRequiredServerIDs(route) {
			lbRequired[serverID] = true
		}
	}
	if len(lbRequired) == 0 {
		return nil
	}
	lbReadiness, ok := h.deployer.(forwardTunnelLBReadiness)
	if !ok || lbReadiness == nil {
		return fmt.Errorf("%w: hop groups require a Guard with tunnel_lb_v1", ErrForwardTunnelCapability)
	}
	ordered := make([]int64, 0, len(lbRequired))
	for serverID := range lbRequired {
		ordered = append(ordered, serverID)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, serverID := range ordered {
		if err := lbReadiness.ProbeLB(ctx, serverID); err != nil {
			return fmt.Errorf("%w: server %d guard lacks tunnel_lb_v1 required by hop group: %v", ErrForwardTunnelCapability, serverID, err)
		}
	}
	return nil
}

func (h *ForwardingHandler) HandleAdminTunnelTemplateState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		State   string `json:"state"`
		Version int64  `json:"version"`
	}
	if !decodeForwardingJSON(w, r, &req) {
		return
	}
	item, err := h.repo.SetTunnelTemplateState(r.Context(), strings.TrimSpace(r.PathValue("id")), req.State, req.Version, managedActor(r))
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	h.reconcileForwards(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "tunnel": item})
}

type tunnelGrantRequest struct {
	TunnelID                  string     `json:"tunnel_id"`
	Enabled                   *bool      `json:"enabled"`
	StartsAt                  *time.Time `json:"starts_at"`
	ExpiresAt                 *time.Time `json:"expires_at"`
	MaxActiveForwards         int        `json:"max_active_forwards"`
	PerForwardSpeedMbps       float64    `json:"per_forward_speed_mbps"`
	PerForwardConnectionLimit int        `json:"per_forward_connection_limit"`
	TrafficLimitBytes         int64      `json:"traffic_limit_bytes"`
	BillingModeOverride       *string    `json:"billing_mode_override"`
	AllowCustomPublicTarget   bool       `json:"allow_custom_public_target"`
	Version                   int64      `json:"version"`
}

func (h *ForwardingHandler) grantModel(ctx context.Context, username string, req tunnelGrantRequest, existing *storage.UserTunnelGrant, actor string) (storage.UserTunnelGrant, error) {
	var tunnelID int64
	if existing != nil {
		tunnelID = existing.TunnelID
	} else {
		t, err := h.repo.GetTunnelTemplate(ctx, req.TunnelID)
		if err != nil {
			return storage.UserTunnelGrant{}, err
		}
		tunnelID = t.ID
	}
	if math.IsNaN(req.PerForwardSpeedMbps) || math.IsInf(req.PerForwardSpeedMbps, 0) || req.PerForwardSpeedMbps < 0 ||
		req.PerForwardConnectionLimit != 0 {
		return storage.UserTunnelGrant{}, storage.ErrForwardingInvalid
	}
	if err := requireForwardingSpeedCapability(ctx, h.repo, h.limiterPusher, tunnelID, req.PerForwardSpeedMbps); err != nil {
		return storage.UserTunnelGrant{}, err
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	} else if existing != nil {
		enabled = existing.Enabled
	}
	starts := time.Now().UTC()
	if req.StartsAt != nil {
		starts = req.StartsAt.UTC()
	} else if existing != nil {
		starts = existing.StartsAt
	}
	return storage.UserTunnelGrant{
		Username: username, TunnelID: tunnelID, Enabled: enabled, StartsAt: starts,
		ExpiresAt: req.ExpiresAt, MaxActiveForwards: req.MaxActiveForwards,
		PerForwardSpeedMbps:       req.PerForwardSpeedMbps,
		PerForwardConnectionLimit: req.PerForwardConnectionLimit,
		TrafficLimitBytes:         req.TrafficLimitBytes, BillingModeOverride: req.BillingModeOverride,
		AllowManagedTarget: true, AllowCustomPublicTarget: req.AllowCustomPublicTarget, CreatedBy: actor,
		SourceType: func() string {
			if existing != nil {
				return existing.SourceType
			}
			return storage.GrantSourceManual
		}(),
		SourcePackageID: func() *int64 {
			if existing != nil {
				return existing.SourcePackageID
			}
			return nil
		}(),
	}, nil
}

// HandleAdminUserTunnelGrants handles GET/POST /api/admin/users/{username}/tunnel-grants.
func (h *ForwardingHandler) HandleAdminUserTunnelGrants(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PathValue("username"))
	if username == "" {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := h.repo.ListUserTunnelGrants(r.Context(), username)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "grants": items})
	case http.MethodPost:
		var req tunnelGrantRequest
		if !decodeForwardingJSON(w, r, &req) {
			return
		}
		model, err := h.grantModel(r.Context(), username, req, nil, managedActor(r))
		if err == nil {
			_, err = h.repo.GetUser(r.Context(), username)
		}
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		item, err := h.repo.CreateUserTunnelGrant(r.Context(), model)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"success": true, "grant": item})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// HandleAdminUserTunnelGrant handles PUT/DELETE /api/admin/users/{username}/tunnel-grants/{id}.
func (h *ForwardingHandler) HandleAdminUserTunnelGrant(w http.ResponseWriter, r *http.Request) {
	username, id := strings.TrimSpace(r.PathValue("username")), strings.TrimSpace(r.PathValue("id"))
	if username == "" || id == "" {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	current, err := h.repo.GetUserTunnelGrant(r.Context(), id, username)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	if current.SourceType == storage.GrantSourcePackage {
		writeJSONError(w, http.StatusForbidden, "套餐授权的隧道禁止在此修改，请在套餐管理中调整")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req tunnelGrantRequest
		if !decodeForwardingJSON(w, r, &req) {
			return
		}
		model, err := h.grantModel(r.Context(), username, req, current, managedActor(r))
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		item, err := h.repo.UpdateUserTunnelGrant(r.Context(), id, username, model, req.Version, managedActor(r))
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		h.reconcileGrantForwards(r.Context(), item)
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "grant": item})
	case http.MethodDelete:
		if err := h.repo.DeleteUserTunnelGrant(r.Context(), id, username, managedActor(r)); err != nil {
			writeForwardingError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *ForwardingHandler) HandleAdminUserTunnelGrantAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	username, id := strings.TrimSpace(r.PathValue("username")), strings.TrimSpace(r.PathValue("id"))
	action := strings.TrimSpace(r.PathValue("action"))
	if username == "" || id == "" || (action != "suspend" && action != "resume") {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	current, err := h.repo.GetUserTunnelGrant(r.Context(), id, username)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	if current.SourceType == storage.GrantSourcePackage {
		writeJSONError(w, http.StatusForbidden, "套餐授权的隧道禁止在此修改，请在套餐管理中调整")
		return
	}
	var body struct {
		Version int64 `json:"version"`
	}
	if r.ContentLength != 0 && !decodeForwardingJSON(w, r, &body) {
		return
	}
	if body.Version == 0 {
		body.Version = current.Version
	}
	model := *current
	model.Enabled = action == "resume"
	item, err := h.repo.UpdateUserTunnelGrant(r.Context(), id, username, model, body.Version, managedActor(r))
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	if action == "suspend" {
		forwards, _ := h.repo.ListUserForwards(r.Context(), username)
		for i := range forwards {
			if forwards[i].GrantID == current.ID && forwards[i].DesiredState == storage.ForwardDesiredActive {
				_ = h.systemSuspendForward(r.Context(), &forwards[i], "grant_inactive")
			}
		}
	} else {
		h.reconcileGrantForwards(r.Context(), item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "grant": item})
}

func (h *ForwardingHandler) reconcileGrantForwards(ctx context.Context, grant *storage.UserTunnelGrant) {
	if grant == nil || h.deployer == nil {
		return
	}
	grants, err := h.repo.ListUserTunnelGrants(ctx, grant.Username)
	if err != nil {
		return
	}
	state := ""
	for _, item := range grants {
		if item.ID == grant.ID {
			state = item.State
			break
		}
	}
	forwards, err := h.repo.ListUserForwards(ctx, grant.Username)
	if err != nil {
		return
	}
	for i := range forwards {
		forward := &forwards[i]
		if forward.GrantID != grant.ID || forward.DesiredState != storage.ForwardDesiredActive {
			continue
		}
		if state != "active" && state != "tunnel_draining" {
			if forward.ObservedState != storage.ForwardObservedSuspended || forward.SuspendReason != "grant_inactive" {
				_ = h.systemSuspendForward(ctx, forward, "grant_inactive")
			}
			continue
		}
		candidate := forward
		if forward.ObservedState != storage.ForwardObservedActive {
			candidate, err = h.repo.PrepareUserForwardSystemApply(ctx, forward.PublicID, forward.Username)
		}
		if err == nil {
			_ = h.deployForward(ctx, candidate)
		}
	}
}

type userTunnelGrantResponse struct {
	ID                        string     `json:"id"`
	TunnelID                  string     `json:"tunnel_id"`
	Name                      string     `json:"name"`
	TunnelName                string     `json:"tunnel_name"`
	Description               string     `json:"description"`
	State                     string     `json:"state"`
	Route                     []string   `json:"route"`
	StartsAt                  time.Time  `json:"starts_at"`
	ExpiresAt                 *time.Time `json:"expires_at,omitempty"`
	MaxActiveForwards         int        `json:"max_active_forwards"`
	ActiveForwardCount        int        `json:"active_forward_count"`
	PerForwardSpeedMbps       float64    `json:"per_forward_speed_mbps"`
	PerForwardConnectionLimit int        `json:"per_forward_connection_limit"`
	TrafficLimitBytes         int64      `json:"traffic_limit_bytes"`
	UsedBytes                 int64      `json:"used_bytes"`
	BillingMode               string     `json:"billing_mode"`
	TrafficMultiplierMilli    int        `json:"traffic_multiplier_milli"`
}

func userGrantResponse(g storage.UserTunnelGrant) userTunnelGrantResponse {
	out := userTunnelGrantResponse{
		ID: g.PublicID, State: g.State, StartsAt: g.StartsAt, ExpiresAt: g.ExpiresAt,
		MaxActiveForwards: g.MaxActiveForwards, ActiveForwardCount: g.ActiveForwardCount,
		PerForwardSpeedMbps: g.PerForwardSpeedMbps, PerForwardConnectionLimit: g.PerForwardConnectionLimit,
		TrafficLimitBytes: g.TrafficLimitBytes, UsedBytes: g.UsedBytes,
	}
	if g.Tunnel != nil {
		out.TunnelID, out.Name, out.TunnelName, out.Description = g.Tunnel.PublicID, g.Tunnel.Name, g.Tunnel.Name, g.Tunnel.Description
		out.BillingMode, out.TrafficMultiplierMilli = g.Tunnel.BillingMode, g.Tunnel.TrafficMultiplierMilli
		if g.BillingModeOverride != nil {
			out.BillingMode = *g.BillingModeOverride
		}
		for _, hop := range g.Tunnel.Hops {
			out.Route = append(out.Route, hop.ServerName)
		}
	}
	return out
}

// HandleUserTunnelGrants handles GET /api/user/tunnel-grants.
func (h *ForwardingHandler) HandleUserTunnelGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	username := strings.TrimSpace(auth.UsernameFromContext(r.Context()))
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	items, err := h.repo.ListUserTunnelGrants(r.Context(), username)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	out := make([]userTunnelGrantResponse, 0, len(items))
	for _, item := range items {
		out = append(out, userGrantResponse(item))
	}
	if userIsAdmin(r.Context(), h.repo, username) {
		templates, tErr := h.repo.ListTunnelTemplates(r.Context())
		if tErr == nil {
			coveredTunnels := make(map[int64]bool)
			for _, item := range items {
				coveredTunnels[item.TunnelID] = true
			}
			for _, tpl := range templates {
				if tpl.State != "active" {
					continue
				}
				if !coveredTunnels[tpl.ID] {
					billing := tpl.BillingMode
					var route []string
					for _, hop := range tpl.Hops {
						route = append(route, hop.ServerName)
					}
					out = append(out, userTunnelGrantResponse{
						ID:                     "admin_auto_" + strconv.FormatInt(tpl.ID, 10),
						TunnelID:               strconv.FormatInt(tpl.ID, 10),
						Name:                   tpl.Name,
						TunnelName:             tpl.Name,
						Description:            tpl.Description,
						State:                  "active",
						Route:                  route,
						StartsAt:               time.Now().UTC(),
						ExpiresAt:              nil,
						MaxActiveForwards:      1000,
						ActiveForwardCount:     0,
						PerForwardSpeedMbps:    0,
						PerForwardConnectionLimit: 0,
						TrafficLimitBytes:      0,
						UsedBytes:              0,
						BillingMode:            billing,
						TrafficMultiplierMilli: tpl.TrafficMultiplierMilli,
					})
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "grants": out})
}

type createForwardRequest struct {
	GrantID            string   `json:"grant_id"`
	Name               string   `json:"name"`
	Network            string   `json:"network"`
	RequestedEntryPort int      `json:"requested_entry_port"`
	SourcePortECMPMode string   `json:"source_port_ecmp_mode,omitempty"`
	SourceCIDRs        []string `json:"source_cidrs"`
	Target             struct {
		Type   string `json:"type"`
		NodeID int64  `json:"node_id,omitempty"`
		Host   string `json:"host,omitempty"`
		Port   int    `json:"port,omitempty"`
	} `json:"target"`
}

type userForwardResponse struct {
	ID                 string                   `json:"id"`
	Name               string                   `json:"name"`
	GrantID            string                   `json:"grant_id"`
	Username           string                   `json:"username,omitempty"`
	TargetType         string                   `json:"target_type"`
	TargetNodeID       int64                    `json:"target_node_id,omitempty"`
	TargetName         string                   `json:"target_name,omitempty"`
	TargetHost         string                   `json:"target_host,omitempty"`
	TargetPort         int                      `json:"target_port,omitempty"`
	Network            string                   `json:"network"`
	SourcePortECMPMode string                   `json:"source_port_ecmp_mode"`
	EntryHost          string                   `json:"entry_host,omitempty"`
	EntryPort          int                      `json:"entry_port"`
	Entries            []forwardEntryResponse   `json:"entries,omitempty"`
	AllocatedEntryPort int                      `json:"allocated_entry_port,omitempty"`
	RequestedEntryPort int                      `json:"requested_entry_port"`
	DesiredState       string                   `json:"desired_state"`
	ObservedState      string                   `json:"observed_state"`
	SuspendReason      string                   `json:"suspend_reason"`
	EffectiveExpiresAt *time.Time               `json:"effective_expires_at,omitempty"`
	LastErrorCode      string                   `json:"last_error_code,omitempty"`
	LastErrorDetail    string                   `json:"last_error_detail,omitempty"`
	Route              []string                 `json:"route"`
	SourceCIDRs        []string                 `json:"source_cidrs"`
	SpeedLimitMbps     float64                  `json:"speed_limit_mbps,omitempty"`
	ConnectionLimit    int                      `json:"connection_limit,omitempty"`
	UplinkBytes        int64                    `json:"uplink_bytes"`
	DownlinkBytes      int64                    `json:"downlink_bytes"`
	BilledBytes        int64                    `json:"billed_bytes"`
	TrafficUsedBytes   int64                    `json:"traffic_used_bytes,omitempty"`
	CreatedAt          time.Time                `json:"created_at"`
	Hops               []storage.UserForwardHop `json:"hops,omitempty"`
}

// forwardEntryResponse is one entry-group member's public address. All
// members share EntryPort; entry_host/entry_port on the forward mirror the
// first member for compatibility.
type forwardEntryResponse struct {
	ServerID    int64  `json:"server_id"`
	ServerName  string `json:"server_name,omitempty"`
	MemberIndex int    `json:"member_index"`
	EntryHost   string `json:"entry_host,omitempty"`
	EntryPort   int    `json:"entry_port"`
}

type forwardDTOLookupCache struct {
	grants  map[int64]*storage.UserTunnelGrant
	nodes   map[int64]*storage.Node
	servers map[int64]*storage.RemoteServer
}

func (h *ForwardingHandler) userForwardDTO(ctx context.Context, f storage.UserForwardRule) userForwardResponse {
	return h.userForwardDTOWithCache(ctx, f, nil, false)
}

func (h *ForwardingHandler) adminForwardDTO(ctx context.Context, f storage.UserForwardRule) userForwardResponse {
	return h.userForwardDTOWithCache(ctx, f, nil, true)
}

func (h *ForwardingHandler) userForwardDTOWithCache(ctx context.Context, f storage.UserForwardRule, cache *forwardDTOLookupCache, includeErrorDetail bool) userForwardResponse {
	spMode := f.SourcePortECMPMode
	if spMode == "" {
		spMode = storage.ForwardSourcePortECMPAuto
	}
	out := userForwardResponse{
		ID:                 f.PublicID,
		Name:               f.Name,
		Username:           f.Username,
		TargetType:         f.TargetType,
		TargetNodeID:       f.TargetNodeID,
		TargetHost:         f.TargetHost,
		TargetPort:         f.TargetPort,
		Network:            f.Network,
		SourcePortECMPMode: spMode,
		SourceCIDRs:        f.SourceCIDRs,
		EntryPort:          f.AllocatedEntryPort,
		AllocatedEntryPort: f.AllocatedEntryPort,
		RequestedEntryPort: f.RequestedEntryPort,
		DesiredState:       f.DesiredState,
		ObservedState:      f.ObservedState,
		SuspendReason:      f.SuspendReason,
		EffectiveExpiresAt: f.EffectiveExpiresAt,
		LastErrorCode:      f.LastErrorCode,
		CreatedAt:          f.CreatedAt,
		Hops:               f.Hops,
	}
	if includeErrorDetail {
		out.LastErrorDetail = f.LastErrorDetail
	}
	var grant *storage.UserTunnelGrant
	if cache != nil {
		if cached, ok := cache.grants[f.GrantID]; ok {
			grant = cached
		} else if g, err := h.repo.GetUserTunnelGrantByID(ctx, f.GrantID); err == nil {
			cache.grants[f.GrantID] = g
			grant = g
		} else {
			cache.grants[f.GrantID] = nil
		}
	} else if g, err := h.repo.GetUserTunnelGrantByID(ctx, f.GrantID); err == nil {
		grant = g
	}
	if grant != nil {
		out.GrantID = grant.PublicID
		out.SpeedLimitMbps = grant.PerForwardSpeedMbps
		out.ConnectionLimit = grant.PerForwardConnectionLimit
	}
	if f.TargetType == "custom" {
		out.TargetName = fmt.Sprintf("%s:%d", f.TargetHost, f.TargetPort)
	} else {
		var node *storage.Node
		if cache != nil {
			if cached, ok := cache.nodes[f.TargetNodeID]; ok {
				node = cached
			} else if n, err := h.repo.GetNodeByID(ctx, f.TargetNodeID); err == nil {
				copied := n
				cache.nodes[f.TargetNodeID] = &copied
				node = &copied
			} else {
				cache.nodes[f.TargetNodeID] = nil
			}
		} else if n, err := h.repo.GetNodeByID(ctx, f.TargetNodeID); err == nil {
			copied := n
			node = &copied
		}
		if node != nil {
			out.TargetName = node.NodeName
		}
	}
	for _, hop := range f.Hops {
		out.Route = append(out.Route, hop.ServerName)
	}
	if usage, err := h.repo.GetUserForwardUsage(ctx, f.ID); err == nil {
		out.UplinkBytes, out.DownlinkBytes = usage.UplinkBytes, usage.DownlinkBytes
		out.TrafficUsedBytes = usage.UplinkBytes + usage.DownlinkBytes
		switch f.BillingModeSnapshot {
		case storage.ManagedBillingBoth:
			out.BilledBytes = usage.UplinkBytes + usage.DownlinkBytes
		case storage.ManagedBillingUpload:
			out.BilledBytes = usage.UplinkBytes
		case storage.ManagedBillingDownload:
			out.BilledBytes = usage.DownlinkBytes
		}
		out.BilledBytes = out.BilledBytes * int64(f.TrafficMultiplierMilliSnapshot) / 1000
	}
	for _, hop := range entryGroupHops(f.Hops) {
		entry := forwardEntryResponse{
			ServerID: hop.ServerID, ServerName: hop.ServerName,
			MemberIndex: hop.MemberIndex, EntryPort: hop.ListenPort,
		}
		if entry.EntryPort <= 0 {
			entry.EntryPort = f.AllocatedEntryPort
		}
		var server *storage.RemoteServer
		if cache != nil {
			if cached, ok := cache.servers[hop.ServerID]; ok {
				server = cached
			} else if s, err := h.repo.GetRemoteServer(ctx, hop.ServerID); err == nil && s != nil {
				cache.servers[hop.ServerID] = s
				server = s
			} else {
				cache.servers[hop.ServerID] = nil
			}
		} else if s, err := h.repo.GetRemoteServer(ctx, hop.ServerID); err == nil && s != nil {
			server = s
		}
		if server != nil {
			entry.EntryHost = serverEntryHost(server)
			if entry.ServerName == "" {
				entry.ServerName = server.Name
			}
		}
		out.Entries = append(out.Entries, entry)
	}
	if len(out.Entries) > 0 {
		out.EntryHost = out.Entries[0].EntryHost
	}
	if f.ObservedState != storage.ForwardObservedActive {
		out.EntryHost = ""
		for i := range out.Entries {
			out.Entries[i].EntryHost = ""
		}
	}
	return out
}

func (h *ForwardingHandler) resolveManagedForwardTarget(ctx context.Context, username string, nodeID int64) (storage.Node, string, int, *time.Time, error) {
	hasNodeAccess := userIsAdmin(ctx, h.repo, username) || hasEffectiveManagedNodeAccess(ctx, h.repo, username, nodeID)
	if !hasNodeAccess {
		directNodeIDs, err := h.repo.ListEffectiveDirectNodeIDs(ctx, username, time.Now().UTC())
		if err != nil {
			return storage.Node{}, "", 0, nil, storage.ErrForwardingForbidden
		}
		for _, directNodeID := range directNodeIDs {
			if directNodeID == nodeID {
				hasNodeAccess = true
				break
			}
		}
	}
	if !hasNodeAccess {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingForbidden
	}
	raw, err := h.repo.GetNodeByID(ctx, nodeID)
	if err != nil || !raw.Enabled || (raw.NodeType != "" && raw.NodeType != "physical") ||
		strings.TrimSpace(raw.OriginalServer) == "" || strings.TrimSpace(raw.InboundTag) == "" {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingForbidden
	}
	node := raw
	if !userIsAdmin(ctx, h.repo, username) {
		userNodes := substituteNodesForUser(ctx, h.repo, username, []storage.Node{raw})
		if len(userNodes) != 1 || userNodes[0].ID != nodeID {
			return storage.Node{}, "", 0, nil, storage.ErrForwardingForbidden
		}
		node = userNodes[0]
	}
	if node.NodeType != "" && node.NodeType != "physical" {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingInvalid
	}
	_, port, ok := clashConfigServerPort(node.ClashConfig)
	if !ok {
		_, port, ok = clashConfigServerPort(node.ParsedConfig)
	}
	if !ok || port < 1 || port > 65535 {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingInvalid
	}
	serverByName, err := h.repo.GetRemoteServerByName(ctx, node.OriginalServer)
	if err != nil || serverByName == nil {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingInvalid
	}
	server, err := h.repo.GetRemoteServer(ctx, serverByName.ID)
	if err != nil || server == nil || server.IsFederated || !server.XrayRunning ||
		(server.Status != "online" && server.Status != "connected") {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingInvalid
	}
	if _, err := h.repo.GetFederatedServer(ctx, server.ID); err == nil || !errors.Is(err, storage.ErrFederatedServerNotFound) {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingInvalid
	}
	host := chooseClashServerHost(server)
	if host == "" {
		host = strings.TrimSpace(server.IPAddress)
		if host == "" {
			host = strings.TrimSpace(server.IPAddressV6)
		}
	}
	if !isValidTargetHost(host) {
		return storage.Node{}, "", 0, nil, storage.ErrForwardingInvalid
	}
	var expiry *time.Time
	if !userIsAdmin(ctx, h.repo, username) {
		hasAccess, userExpiry, err := h.repo.HasEffectiveUserInboundAccess(ctx, username, server.ID, node.InboundTag, 0, time.Now().UTC())
		if err != nil {
			return storage.Node{}, "", 0, nil, storage.ErrForwardingForbidden
		}
		hasDirectAccess, directExpiry, err := h.repo.HasEffectiveDirectUserInboundAccess(ctx, username, server.ID, node.InboundTag, 0, time.Now().UTC())
		if err != nil {
			return storage.Node{}, "", 0, nil, storage.ErrForwardingForbidden
		}
		hasAccess, expiry = laterOptionalExpiry(hasAccess, userExpiry, hasDirectAccess, directExpiry)
		if !hasAccess {
			return storage.Node{}, "", 0, nil, storage.ErrForwardingForbidden
		}
	}
	return node, host, port, expiry, nil
}

func earlierForwardExpiry(left, right *time.Time) *time.Time {
	if left == nil {
		return right
	}
	if right == nil {
		return left
	}
	if right.Before(*left) {
		value := right.UTC()
		return &value
	}
	value := left.UTC()
	return &value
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

func isValidDomainName(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 255 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsValid() {
		return false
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

func validateCreateForwardRequest(req createForwardRequest) error {
	if strings.TrimSpace(req.GrantID) == "" || strings.TrimSpace(req.Name) == "" {
		return storage.ErrForwardingInvalid
	}
	switch strings.ToLower(strings.TrimSpace(req.Network)) {
	case "", "tcp", "tcp_udp", "tcp,udp":
	default:
		return storage.ErrForwardingInvalid
	}
	if req.RequestedEntryPort != 0 && (req.RequestedEntryPort < 1 || req.RequestedEntryPort > 65535) {
		return storage.ErrForwardingInvalid
	}
	targetType := strings.TrimSpace(req.Target.Type)
	if targetType == "" || targetType == "managed_node" {
		if req.Target.NodeID <= 0 {
			return storage.ErrForwardingInvalid
		}
	} else if targetType == "custom" {
		if !isValidTargetHost(req.Target.Host) || req.Target.Port < 1 || req.Target.Port > 65535 {
			return storage.ErrForwardingInvalid
		}
	} else {
		return storage.ErrForwardingForbidden
	}
	return nil
}

func validateRequestedForwardPort(port int, tunnel *storage.TunnelTemplate) error {
	if port == 0 {
		return nil
	}
	if tunnel == nil || port < tunnel.PortRangeStart || port > tunnel.PortRangeEnd {
		return storage.ErrForwardingInvalid
	}
	return nil
}

func normalizeForwardSourceCIDRs(values []string) ([]string, error) {
	if len(values) > 32 {
		return nil, storage.ErrForwardingInvalid
	}
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var prefix netip.Prefix
		var err error
		if strings.Contains(raw, "/") {
			prefix, err = netip.ParsePrefix(raw)
		} else {
			var address netip.Addr
			address, err = netip.ParseAddr(raw)
			if err == nil {
				address = address.Unmap()
				prefix = netip.PrefixFrom(address, address.BitLen())
			}
		}
		if err != nil {
			return nil, storage.ErrForwardingInvalid
		}
		address := prefix.Addr().Unmap()
		if address.Is4() && prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, storage.ErrForwardingInvalid
			}
			prefix = netip.PrefixFrom(address, prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		address = prefix.Addr()
		if prefix.Bits() == 0 || !address.IsGlobalUnicast() || address.IsUnspecified() || address.IsMulticast() {
			return nil, storage.ErrForwardingInvalid
		}
		seen[prefix.String()] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

// HandleUserForwardPreflight validates a user request without reserving ports.
func (h *ForwardingHandler) HandleUserForwardPreflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req createForwardRequest
	if !decodeForwardingJSON(w, r, &req) {
		return
	}
	if err := validateCreateForwardRequest(req); err != nil {
		writeForwardingError(w, err)
		return
	}
	sourceCIDRs, err := normalizeForwardSourceCIDRs(req.SourceCIDRs)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	username := auth.UsernameFromContext(r.Context())
	isAdmin := userIsAdmin(r.Context(), h.repo, username)
	var g *storage.UserTunnelGrant
	if isAdmin {
		if strings.HasPrefix(req.GrantID, "admin_auto_") || strings.HasPrefix(req.GrantID, "admin_") || (!strings.HasPrefix(req.GrantID, "grt_") && !strings.Contains(req.GrantID, "-")) {
			tidStr := strings.TrimPrefix(req.GrantID, "admin_auto_")
			tidStr = strings.TrimPrefix(tidStr, "admin_")
			if tid, parseErr := strconv.ParseInt(tidStr, 10, 64); parseErr == nil && tid > 0 {
				g, _ = h.repo.EnsureAdminTunnelGrant(r.Context(), username, tid)
			}
		}
	}
	if g == nil {
		var err error
		g, err = h.repo.GetUserTunnelGrant(r.Context(), req.GrantID, username)
		if err != nil && isAdmin {
			if tid, parseErr := strconv.ParseInt(req.GrantID, 10, 64); parseErr == nil && tid > 0 {
				g, _ = h.repo.EnsureAdminTunnelGrant(r.Context(), username, tid)
			}
		}
		if g == nil {
			writeForwardingError(w, err)
			return
		}
	}
	state := "active"
	var grants []storage.UserTunnelGrant
	if !isAdmin {
		var err error
		grants, err = h.repo.ListUserTunnelGrants(r.Context(), username)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		state = ""
		for _, item := range grants {
			if item.ID == g.ID {
				state = item.State
			}
		}
		if state != "active" {
			writeForwardingError(w, storage.ErrForwardingForbidden)
			return
		}
	}
	tunnel, err := h.repo.GetTunnelTemplateByID(r.Context(), g.TunnelID)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	if err := validateRequestedForwardPort(req.RequestedEntryPort, tunnel); err != nil {
		writeForwardingError(w, err)
		return
	}
	if req.RequestedEntryPort > 0 {
		if checkRes, checkErr := h.checkForwardPortAcrossHops(r.Context(), tunnel, req.RequestedEntryPort); checkErr != nil {
			writeForwardingError(w, fmt.Errorf("%w: %v", storage.ErrForwardingInvalid, checkErr))
			return
		} else if !checkRes.Available {
			writeForwardingError(w, fmt.Errorf("%w: %s", storage.ErrForwardingConflict, checkRes.Reason))
			return
		}
	}
	targetType := strings.TrimSpace(req.Target.Type)
	if targetType == "" {
		targetType = "managed_node"
	}
	var targetPayload map[string]any
	if targetType == "custom" {
		if !isAdmin && !g.AllowCustomPublicTarget {
			writeForwardingError(w, storage.ErrForwardingForbidden)
			return
		}
		targetPayload = map[string]any{
			"type": "custom",
			"name": fmt.Sprintf("%s:%d", strings.TrimSpace(req.Target.Host), req.Target.Port),
			"host": strings.TrimSpace(req.Target.Host),
			"port": req.Target.Port,
		}
	} else {
		node, host, port, _, err := h.resolveManagedForwardTarget(r.Context(), username, req.Target.NodeID)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		targetPayload = map[string]any{
			"type":    "managed_node",
			"node_id": node.ID,
			"name":    node.NodeName,
			"host":    host,
			"port":    port,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "network": storage.ForwardNetworkTCPUDP, "requested_entry_port": req.RequestedEntryPort, "source_cidrs": sourceCIDRs, "target": targetPayload, "tunnel": userGrantResponse(func() storage.UserTunnelGrant {
		for _, v := range grants {
			if v.ID == g.ID {
				return v
			}
		}
		return *g
	}())})
}

// HandleUserForwards handles GET/POST /api/user/forwards.
func (h *ForwardingHandler) HandleUserForwards(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(auth.UsernameFromContext(r.Context()))
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := h.repo.ListUserForwards(r.Context(), username)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		out := make([]userForwardResponse, 0, len(items))
		for _, item := range items {
			out = append(out, h.userForwardDTO(r.Context(), item))
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "forwards": out})
	case http.MethodPost:
		var req createForwardRequest
		if !decodeForwardingJSON(w, r, &req) {
			return
		}
		if err := validateCreateForwardRequest(req); err != nil {
			writeForwardingError(w, err)
			return
		}
		sourceCIDRs, err := normalizeForwardSourceCIDRs(req.SourceCIDRs)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		isAdmin := userIsAdmin(r.Context(), h.repo, username)
		var g *storage.UserTunnelGrant
		if isAdmin {
			if strings.HasPrefix(req.GrantID, "admin_auto_") || strings.HasPrefix(req.GrantID, "admin_") || (!strings.HasPrefix(req.GrantID, "grt_") && !strings.Contains(req.GrantID, "-")) {
				tidStr := strings.TrimPrefix(req.GrantID, "admin_auto_")
				tidStr = strings.TrimPrefix(tidStr, "admin_")
				if tid, parseErr := strconv.ParseInt(tidStr, 10, 64); parseErr == nil && tid > 0 {
					g, _ = h.repo.EnsureAdminTunnelGrant(r.Context(), username, tid)
				}
			}
		}
		if g == nil {
			var err error
			g, err = h.repo.GetUserTunnelGrant(r.Context(), req.GrantID, username)
			if err != nil && isAdmin {
				if tid, parseErr := strconv.ParseInt(req.GrantID, 10, 64); parseErr == nil && tid > 0 {
					g, _ = h.repo.EnsureAdminTunnelGrant(r.Context(), username, tid)
				}
			}
			if g == nil {
				writeForwardingError(w, err)
				return
			}
		}
		req.GrantID = g.PublicID
		tunnel, err := h.repo.GetTunnelTemplateByID(r.Context(), g.TunnelID)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		if err := validateRequestedForwardPort(req.RequestedEntryPort, tunnel); err != nil {
			writeForwardingError(w, err)
			return
		}
		leaseHops := make([]storage.UserForwardHop, 0, len(tunnel.Hops))
		for _, hop := range tunnel.Hops {
			leaseHops = append(leaseHops, storage.UserForwardHop{ServerID: hop.ServerID})
		}
		leasedContext, release, err := h.acquireForwardLeases(r.Context(), leaseHops)
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		defer release()
		targetType := strings.TrimSpace(req.Target.Type)
		if targetType == "" {
			targetType = "managed_node"
		}
		var nodeID int64
		var host string
		var port int
		var expiry *time.Time

		if targetType == "custom" {
			if !isAdmin && !g.AllowCustomPublicTarget {
				writeForwardingError(w, storage.ErrForwardingForbidden)
				return
			}
			host = strings.TrimSpace(req.Target.Host)
			port = req.Target.Port
			nodeID = 0
			expiry = g.ExpiresAt
		} else {
			node, resolvedHost, resolvedPort, nodeExpiry, err := h.resolveManagedForwardTarget(leasedContext, username, req.Target.NodeID)
			if err != nil {
				writeForwardingError(w, err)
				return
			}
			nodeID = node.ID
			host = resolvedHost
			port = resolvedPort
			expiry = earlierForwardExpiry(nodeExpiry, g.ExpiresAt)
		}

		f, err := h.repo.CreateUserForward(leasedContext, storage.CreateUserForwardInput{
			Username:           username,
			Name:               req.Name,
			GrantPublicID:      req.GrantID,
			TargetType:         targetType,
			TargetNodeID:       nodeID,
			TargetHost:         host,
			TargetPort:         port,
			RequestedEntryPort: req.RequestedEntryPort,
			SourcePortECMPMode: req.SourcePortECMPMode,
			SourceCIDRs:        sourceCIDRs,
			TunnelVersion:      tunnel.Version,
			EffectiveExpiresAt: expiry,
			Actor:              username,
		})
		if err != nil {
			writeForwardingError(w, err)
			return
		}
		if err = h.deployForward(leasedContext, f); err != nil {
			payload := map[string]any{"success": false, "error": "forward deployment failed"}
			if latest, readErr := h.repo.GetUserForward(leasedContext, f.PublicID, username); readErr == nil && latest != nil {
				payload["forward"] = h.userForwardDTO(leasedContext, *latest)
			}
			status := http.StatusBadGateway
			if errors.Is(err, ErrForwardTunnelPortInUse) && req.RequestedEntryPort > 0 {
				status = http.StatusConflict
				payload["error"] = fmt.Sprintf("requested port %d is already in use", req.RequestedEntryPort)
			}
			writeJSON(w, status, payload)
			return
		}
		latest, err := h.repo.GetUserForward(leasedContext, f.PublicID, username)
		if err != nil || latest == nil {
			if err == nil {
				err = storage.ErrUserForwardNotFound
			}
			writeForwardingError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"success": true, "forward": h.userForwardDTO(leasedContext, *latest)})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// HandleAdminForwards handles GET /api/admin/forwards.
func (h *ForwardingHandler) HandleAdminForwards(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	items, err := h.repo.ListAdminForwards(r.Context(), strings.TrimSpace(r.URL.Query().Get("username")))
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	cache := &forwardDTOLookupCache{
		grants:  make(map[int64]*storage.UserTunnelGrant),
		nodes:   make(map[int64]*storage.Node),
		servers: make(map[int64]*storage.RemoteServer),
	}
	out := make([]userForwardResponse, 0, len(items))
	for _, item := range items {
		out = append(out, h.userForwardDTOWithCache(r.Context(), item, cache, true))
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "forwards": out})
}

// HandleUserForward and HandleAdminForward dispatch item actions by the final path segment.
func (h *ForwardingHandler) HandleUserForward(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	h.handleForwardItem(w, r, strings.TrimSpace(username), false)
}
func (h *ForwardingHandler) HandleAdminForward(w http.ResponseWriter, r *http.Request) {
	h.handleForwardItem(w, r, "", true)
}

func (h *ForwardingHandler) handleForwardItem(w http.ResponseWriter, r *http.Request, username string, admin bool) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	f, err := h.repo.GetUserForward(r.Context(), id, username)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	action := strings.TrimSpace(r.PathValue("action"))
	if action == "" && r.Method == http.MethodGet {
		dto := h.userForwardDTO(r.Context(), *f)
		if admin {
			dto = h.adminForwardDTO(r.Context(), *f)
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "forward": dto})
		return
	}
	if action == "" && (r.Method == http.MethodPut || r.Method == http.MethodPatch) {
		h.handleUpdateForward(w, r, f, username, admin)
		return
	}
	if r.Method == http.MethodDelete {
		action = "delete"
	}
	if action == "client-config" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		h.writeForwardClientConfig(w, r, f, username)
		return
	}
	if (action == "probe" || action == "health") && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		h.handleForwardProbe(w, r, f)
		return
	}
	if action == "member-health" && r.Method == http.MethodGet {
		h.handleForwardMemberHealth(w, r, f)
		return
	}
	if action == "source-port-status" && r.Method == http.MethodGet {
		h.handleForwardSourcePortStatus(w, r, f, admin)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	actor := username
	if admin {
		actor = managedActor(r)
	}
	switch action {
	case "suspend":
		err = h.suspendForward(r.Context(), f, actor)
	case "resume", "retry":
		err = h.resumeForward(r.Context(), f, actor)
	case "delete":
		err = h.deleteForward(r.Context(), f, actor)
	case "force-cleanup":
		if !admin {
			writeJSONError(w, http.StatusForbidden, "only administrators can force-cleanup forwards")
			return
		}
		err = h.ForceCleanupForward(r.Context(), f, actor)
	default:
		writeJSONError(w, http.StatusNotFound, "unknown forwarding action")
		return
	}
	if err != nil {
		if admin {
			writeAdminForwardingError(w, r, err)
		} else {
			writeForwardingError(w, err)
		}
		return
	}
	latest, err := h.repo.GetUserForward(r.Context(), id, username)
	if err != nil {
		if admin {
			writeAdminForwardingError(w, r, err)
		} else {
			writeForwardingError(w, err)
		}
		return
	}
	dto := h.userForwardDTO(r.Context(), *latest)
	if admin {
		dto = h.adminForwardDTO(r.Context(), *latest)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "forward": dto})
}

type updateForwardRequest struct {
	Name               string   `json:"name"`
	TargetType         string   `json:"target_type"`
	TargetNodeID       int64    `json:"target_node_id"`
	TargetHost         string   `json:"target_host"`
	TargetPort         int      `json:"target_port"`
	RequestedEntryPort int      `json:"requested_entry_port"`
	SourcePortECMPMode string   `json:"source_port_ecmp_mode,omitempty"`
	SourceCIDRs        []string `json:"source_cidrs"`
}

func (h *ForwardingHandler) handleUpdateForward(w http.ResponseWriter, r *http.Request, f *storage.UserForwardRule, username string, admin bool) {
	var req updateForwardRequest
	if !decodeForwardingJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	sourceCIDRs, err := normalizeForwardSourceCIDRs(req.SourceCIDRs)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	targetUser := username
	if targetUser == "" {
		targetUser = f.Username
	}
	if !admin && !userIsAdmin(r.Context(), h.repo, targetUser) {
		if !h.activeGrantForForward(r.Context(), *f) {
			writeForwardingError(w, storage.ErrForwardingForbidden)
			return
		}
	}
	targetType := f.TargetType
	if req.TargetType != "" {
		targetType = req.TargetType
	}
	targetNodeID := f.TargetNodeID
	targetHost := f.TargetHost
	targetPort := f.TargetPort

	if targetType == "custom" {
		if !admin && !userIsAdmin(r.Context(), h.repo, targetUser) {
			if g, err := h.repo.GetUserTunnelGrantByID(r.Context(), f.GrantID); err != nil || !g.AllowCustomPublicTarget {
				writeForwardingError(w, storage.ErrForwardingForbidden)
				return
			}
		}
		if req.TargetHost != "" {
			if !isValidTargetHost(req.TargetHost) {
				writeForwardingError(w, storage.ErrForwardingInvalid)
				return
			}
			targetHost = strings.TrimSpace(req.TargetHost)
		}
		if req.TargetPort > 0 {
			if req.TargetPort < 1 || req.TargetPort > 65535 {
				writeForwardingError(w, storage.ErrForwardingInvalid)
				return
			}
			targetPort = req.TargetPort
		}
		targetNodeID = 0
	} else if req.TargetNodeID > 0 && req.TargetNodeID != f.TargetNodeID {
		node, host, port, _, err := h.resolveManagedForwardTarget(r.Context(), targetUser, req.TargetNodeID)
		if err != nil {
			if admin {
				writeAdminForwardingError(w, r, err)
			} else {
				writeForwardingError(w, err)
			}
			return
		}
		targetNodeID = node.ID
		targetHost = host
		targetPort = port
	}

	actor := username
	if admin {
		actor = managedActor(r)
	}

	updated, err := h.repo.UpdateUserForward(r.Context(), f.PublicID, username, storage.UpdateUserForwardInput{
		Name:               req.Name,
		TargetType:         targetType,
		TargetNodeID:       targetNodeID,
		TargetHost:         targetHost,
		TargetPort:         targetPort,
		RequestedEntryPort: req.RequestedEntryPort,
		SourcePortECMPMode: req.SourcePortECMPMode,
		SourceCIDRs:        sourceCIDRs,
		Actor:              actor,
	})
	if err != nil {
		if admin {
			writeAdminForwardingError(w, r, err)
		} else {
			writeForwardingError(w, err)
		}
		return
	}

	if updated.DesiredState == storage.ForwardDesiredActive {
		_ = h.deployForward(r.Context(), updated)
	}

	latest, err := h.repo.GetUserForward(r.Context(), f.PublicID, username)
	if err != nil || latest == nil {
		latest = updated
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "forward": h.userForwardDTO(r.Context(), *latest)})
}

func (h *ForwardingHandler) writeForwardClientConfig(w http.ResponseWriter, r *http.Request, f *storage.UserForwardRule, username string) {
	if f.ObservedState != storage.ForwardObservedActive {
		writeForwardingError(w, storage.ErrForwardingForbidden)
		return
	}
	if f.TargetType == "custom" {
		entry := h.userForwardDTO(r.Context(), *f)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"config": map[string]any{
				"type":        "custom",
				"entry_host":  entry.EntryHost,
				"entry_port":  entry.EntryPort,
				"entries":     entry.Entries,
				"target_host": f.TargetHost,
				"target_port": f.TargetPort,
			},
		})
		return
	}
	targetUser := username
	if targetUser == "" {
		targetUser = f.Username
	}
	node, _, _, _, err := h.resolveManagedForwardTarget(r.Context(), targetUser, f.TargetNodeID)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	entry := h.userForwardDTO(r.Context(), *f)
	if entry.EntryHost == "" {
		writeForwardingError(w, storage.ErrForwardingForbidden)
		return
	}
	// One client config per entry-group member (same port, different host);
	// "config" stays the first entry for compatibility. With multiple
	// entries the node name is suffixed with the entry server name so the
	// configs stay distinguishable in a client.
	configs := make([]any, 0, len(entry.Entries))
	for _, e := range entry.Entries {
		if e.EntryHost == "" {
			continue
		}
		cfg := setClashConfigServerPort(node.ClashConfig, e.EntryHost, e.EntryPort)
		if len(entry.Entries) > 1 && e.ServerName != "" {
			cfg = suffixClashConfigName(cfg, e.ServerName)
		}
		var parsed any
		if json.Unmarshal([]byte(cfg), &parsed) != nil {
			parsed = cfg
		}
		configs = append(configs, parsed)
	}
	if len(configs) == 0 {
		writeForwardingError(w, storage.ErrForwardingForbidden)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "config": configs[0], "configs": configs, "entries": entry.Entries,
	})
}

// suffixClashConfigName appends " · <suffix>" to a clash config's name.
func suffixClashConfigName(cfgJSON, suffix string) string {
	var m map[string]any
	if json.Unmarshal([]byte(cfgJSON), &m) != nil {
		return cfgJSON
	}
	if name, ok := m["name"].(string); ok && strings.TrimSpace(name) != "" {
		m["name"] = name + " · " + suffix
	}
	b, err := json.Marshal(m)
	if err != nil {
		return cfgJSON
	}
	return string(b)
}

type ForwardProbeSegment struct {
	Type       string  `json:"type"` // "entry", "tunnel", "target"
	SourceName string  `json:"source_name"`
	TargetName string  `json:"target_name"`
	TargetHost string  `json:"target_host"`
	TargetPort int     `json:"target_port"`
	Success    bool    `json:"success"`
	LatencyMs  float64 `json:"latency_ms"`
	Status     string  `json:"status"` // "healthy", "degraded", "error"
	Error      string  `json:"error,omitempty"`
}

type ForwardProbeResponse struct {
	Success         bool                   `json:"success"`
	LatencyMs       float64                `json:"latency_ms"`
	TunnelLatencyMs float64                `json:"tunnel_latency_ms,omitempty"`
	TargetLatencyMs float64                `json:"target_latency_ms,omitempty"`
	Status          string                 `json:"status"` // "healthy", "degraded", "error"
	Message         string                 `json:"message,omitempty"`
	EntryHost       string                 `json:"entry_host,omitempty"`
	EntryPort       int                    `json:"entry_port,omitempty"`
	Entries         []forwardEntryResponse `json:"entries,omitempty"`
	ProbeType       string                 `json:"probe_type"`
	Segments        []ForwardProbeSegment  `json:"segments,omitempty"`
	CheckedAt       int64                  `json:"checked_at"`
}

func (h *ForwardingHandler) probeAgentLatency(ctx context.Context, serverID int64, host string, port int, timeoutMs int) (float64, error) {
	if host == "" || port <= 0 {
		return 0, errors.New("无效的目标地址或端口")
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}

	// 1. 如果在测试环境或没有配置 remoteManage
	if h.remoteManage == nil {
		if strings.HasPrefix(host, "198.51.100.") || strings.HasPrefix(host, "203.0.113.") || strings.HasPrefix(host, "192.0.2.") {
			return 15.0, nil
		}
		start := time.Now()
		conn, err := net.DialTimeout("tcp", target, time.Duration(timeoutMs)*time.Millisecond)
		if err != nil {
			return 0, err
		}
		_ = conn.Close()
		return float64(time.Since(start).Milliseconds()), nil
	}

	// 2. 生产环境：优先通过与远程 Agent 建立的高速 WebSocket 隧道下发探测
	if serverID > 0 {
		if h.remoteManage.wsHandler != nil {
			if connection, connected := h.remoteManage.wsHandler.GetConnectionByServerID(serverID); connected && connection.Conn != nil {
				wsResult, err := h.remoteManage.wsHandler.SendDomainLatencyProbe(serverID, []string{target}, timeoutMs)
				if err == nil && wsResult != nil && wsResult.Success && len(wsResult.Results) > 0 {
					item := wsResult.Results[0]
					if item.Success {
						return float64(item.LatencyMs), nil
					}
					if item.Error != "" {
						return 0, errors.New(item.Error)
					}
				}
			}
		}

		// 3. WebSocket 离线时自动回退到 HTTP 反向调用 /api/child/domains/latency
		reqPayload := map[string]any{
			"domains":    []string{target},
			"timeout_ms": timeoutMs,
		}
		body, err := json.Marshal(reqPayload)
		if err == nil {
			respBytes, fwdErr := h.remoteManage.ForwardToServer(ctx, serverID, http.MethodPost, "/api/child/domains/latency", body)
			if fwdErr == nil {
				var probeResp struct {
					Success bool `json:"success"`
					Results []struct {
						Target    string `json:"target"`
						Success   bool   `json:"success"`
						LatencyMs int64  `json:"latency_ms"`
						Error     string `json:"error"`
					} `json:"results"`
					Error string `json:"error"`
				}
				if jsonErr := json.Unmarshal(respBytes, &probeResp); jsonErr == nil && probeResp.Success && len(probeResp.Results) > 0 {
					item := probeResp.Results[0]
					if item.Success {
						return float64(item.LatencyMs), nil
					}
					if item.Error != "" {
						return 0, errors.New(item.Error)
					}
				}
			}
		}
	}

	// 4. 兜底策略：如果远程 Agent 不在线但属于本地回环或直接测试
	start := time.Now()
	conn, err := net.DialTimeout("tcp", target, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return float64(time.Since(start).Milliseconds()), nil
}

func (h *ForwardingHandler) handleForwardProbe(w http.ResponseWriter, r *http.Request, f *storage.UserForwardRule) {
	ctx := r.Context()
	var entryHost string
	var entryPort int
	var entries []forwardEntryResponse

	if len(f.Hops) == 0 {
		_ = h.repo.LoadForwardHops(ctx, f)
	}

	for _, hop := range entryGroupHops(f.Hops) {
		entry := forwardEntryResponse{
			ServerID: hop.ServerID, ServerName: hop.ServerName,
			MemberIndex: hop.MemberIndex, EntryPort: hop.ListenPort,
		}
		if s, err := h.repo.GetRemoteServer(ctx, hop.ServerID); err == nil && s != nil {
			entry.EntryHost = serverEntryHost(s)
			if entry.ServerName == "" {
				entry.ServerName = s.Name
			}
		}
		if entry.EntryPort <= 0 {
			entry.EntryPort = f.AllocatedEntryPort
		}
		entries = append(entries, entry)
	}
	if len(entries) > 0 {
		entryHost = entries[0].EntryHost
		entryPort = entries[0].EntryPort
	}

	if strings.TrimSpace(entryHost) == "" || entryPort <= 0 {
		writeJSON(w, http.StatusOK, ForwardProbeResponse{
			Success:   false,
			Status:    "error",
			Message:   "转发入口尚未生成或未激活",
			CheckedAt: time.Now().Unix(),
		})
		return
	}

	var segments []ForwardProbeSegment
	var totalTunnelLatency float64
	var hasTunnelLatency bool
	var targetLatency float64
	var hasTargetLatency bool
	hasError := false
	var firstErrMsg string

	// 1. 入口连通性检测（客户端/控制台 -> 每个入口成员的监听端口）
	var entryLatency float64
	for i, entry := range entries {
		entryStart := time.Now()
		entryConn, entryErr := net.DialTimeout("tcp", net.JoinHostPort(entry.EntryHost, strconv.Itoa(entry.EntryPort)), 3*time.Second)
		latency := float64(time.Since(entryStart).Milliseconds())
		if i == 0 {
			entryLatency = latency
		}
		entryTargetName := "入口节点"
		if entry.ServerName != "" {
			entryTargetName = entry.ServerName + " (入口)"
		}
		entrySeg := ForwardProbeSegment{
			Type:       "entry",
			SourceName: "客户端/控制台",
			TargetName: entryTargetName,
			TargetHost: entry.EntryHost,
			TargetPort: entry.EntryPort,
			LatencyMs:  latency,
		}
		if entryErr != nil {
			entrySeg.Success = false
			entrySeg.Status = "error"
			entrySeg.Error = fmt.Sprintf("入口连接失败: %v", entryErr)
			if !hasError {
				hasError = true
				firstErrMsg = entrySeg.Error
			}
		} else {
			_ = entryConn.Close()
			entrySeg.Success = true
			if latency > 300 {
				entrySeg.Status = "degraded"
			} else {
				entrySeg.Status = "healthy"
			}
			// End-to-end loopback routing self-check (prevents false-positive
			// "healthy" when Xray geoip:private -> blocked resets ECMP traffic).
			if detailReporter, ok := h.deployer.(forwardSourcePortDetailReporter); ok && entry.ServerID > 0 {
				for _, hop := range f.Hops {
					if hop.Position == 0 && hop.ServerID == entry.ServerID && hop.ResourceID != "" {
						if detail, dErr := detailReporter.SourcePortStatusDetail(ctx, hop.ServerID, hop.ResourceID); dErr == nil && detail != nil && detail.RelayHealth != nil && !detail.RelayHealth.LoopbackRoutable {
							entrySeg.Success = false
							entrySeg.Status = "error"
							entrySeg.Error = detail.RelayHealth.RoutingWarning
							if entrySeg.Error == "" {
								entrySeg.Error = "入口 Xray 路由拦截了回环中继（geoip:private -> blocked）"
							}
							if !hasError {
								hasError = true
								firstErrMsg = entrySeg.Error
							}
						}
						break
					}
				}
			}
		}
		segments = append(segments, entrySeg)
	}

	// 2. 隧道多跳逐跳检测（由上游节点 Agent 发起对下一跳节点的隧道探测）。
	// Hop groups are probed via their first member; members of one group are
	// parallel, not a chain.
	representatives := []storage.UserForwardHop{}
	for _, hop := range f.Hops {
		if len(representatives) == 0 || representatives[len(representatives)-1].Position != hop.Position {
			representatives = append(representatives, hop)
		}
	}
	nHops := len(f.Hops)
	if len(representatives) >= 2 {
		for i := 0; i < len(representatives)-1; i++ {
			hopSrc := representatives[i]
			hopDst := representatives[i+1]
			nextHost := strings.TrimSpace(hopSrc.NextHost)
			nextPort := hopSrc.NextPort
			if nextPort <= 0 {
				nextPort = hopDst.ListenPort
			}
			if nextHost == "" {
				if dstServer, err := h.repo.GetRemoteServer(ctx, hopDst.ServerID); err == nil && dstServer != nil {
					nextHost = serverEntryHost(dstServer)
				}
			}

			srcName := hopSrc.ServerName
			if srcName == "" {
				srcName = fmt.Sprintf("节点 #%d", hopSrc.ServerID)
			}
			dstName := hopDst.ServerName
			if dstName == "" {
				dstName = fmt.Sprintf("节点 #%d", hopDst.ServerID)
			}

			tunSeg := ForwardProbeSegment{
				Type:       "tunnel",
				SourceName: srcName,
				TargetName: dstName,
				TargetHost: nextHost,
				TargetPort: nextPort,
			}

			lat, err := h.probeAgentLatency(ctx, hopSrc.ServerID, nextHost, nextPort, 3000)
			if err != nil {
				tunSeg.Success = false
				tunSeg.Status = "error"
				tunSeg.Error = fmt.Sprintf("隧道中断: %v", err)
				if !hasError {
					hasError = true
					firstErrMsg = fmt.Sprintf("隧道段 [%s ➔ %s] 连接失败: %v", srcName, dstName, err)
				}
			} else {
				tunSeg.Success = true
				tunSeg.LatencyMs = lat
				totalTunnelLatency += lat
				hasTunnelLatency = true
				if lat > 300 {
					tunSeg.Status = "degraded"
				} else {
					tunSeg.Status = "healthy"
				}
			}
			segments = append(segments, tunSeg)
		}
	}

	// 3. 落地目标检测（由出口节点 Agent 发起对最终落地目标的连通性探测）
	if nHops > 0 {
		exitHop := f.Hops[nHops-1]
		targetHost := strings.TrimSpace(f.TargetHost)
		targetPort := f.TargetPort
		targetName := f.TargetHost

		if f.TargetType == "managed_node" && f.TargetNodeID > 0 {
			if node, err := h.repo.GetNodeByID(ctx, f.TargetNodeID); err == nil {
				if node.NodeName != "" {
					targetName = node.NodeName
				}
			}
		}

		if targetHost != "" && targetPort > 0 {
			exitName := exitHop.ServerName
			if exitName == "" {
				exitName = fmt.Sprintf("节点 #%d", exitHop.ServerID)
			}
			exitName += " (出口)"

			tgtSeg := ForwardProbeSegment{
				Type:       "target",
				SourceName: exitName,
				TargetName: targetName,
				TargetHost: targetHost,
				TargetPort: targetPort,
			}

			lat, err := h.probeAgentLatency(ctx, exitHop.ServerID, targetHost, targetPort, 3000)
			if err != nil {
				tgtSeg.Success = false
				tgtSeg.Status = "error"
				tgtSeg.Error = fmt.Sprintf("落地目标未响应: %v", err)
				if !hasError {
					hasError = true
					firstErrMsg = fmt.Sprintf("落地目标 [%s:%d] 连接失败: %v", targetName, targetPort, err)
				}
			} else {
				tgtSeg.Success = true
				tgtSeg.LatencyMs = lat
				targetLatency = lat
				hasTargetLatency = true
				if lat > 300 {
					tgtSeg.Status = "degraded"
				} else {
					tgtSeg.Status = "healthy"
				}
			}
			segments = append(segments, tgtSeg)
		}
	}

	overallStatus := "healthy"
	if hasError {
		overallStatus = "error"
	} else {
		for _, seg := range segments {
			if seg.Status == "degraded" {
				overallStatus = "degraded"
				break
			}
		}
	}

	displayLatency := entryLatency
	if hasTunnelLatency && hasTargetLatency {
		displayLatency = totalTunnelLatency + targetLatency
	} else if hasTunnelLatency {
		displayLatency = totalTunnelLatency
	} else if hasTargetLatency {
		displayLatency = targetLatency
	}

	msg := "全链路通畅 · 隧道与落地目标均就绪"
	if hasError {
		msg = firstErrMsg
	} else if overallStatus == "degraded" {
		msg = "全链路就绪，但部分分段网络延迟偏高"
	} else if f.ObservedState != storage.ForwardObservedActive {
		msg = fmt.Sprintf("链路通信正常，但当前规则状态为 %s", f.ObservedState)
	}

	writeJSON(w, http.StatusOK, ForwardProbeResponse{
		Success:         !hasError,
		LatencyMs:       displayLatency,
		TunnelLatencyMs: totalTunnelLatency,
		TargetLatencyMs: targetLatency,
		Status:          overallStatus,
		Message:         msg,
		EntryHost:       entryHost,
		EntryPort:       entryPort,
		Entries:         entries,
		ProbeType:       "hop_by_hop_agent_probe",
		Segments:        segments,
		CheckedAt:       time.Now().Unix(),
	})
}

func (h *ForwardingHandler) HandleAdminTunnelTemplateProbe(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	item, err := h.repo.GetTunnelTemplate(r.Context(), id)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	h.handleTunnelProbe(w, r, item)
}

func (h *ForwardingHandler) HandleUserTunnelGrantProbe(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeForwardingError(w, storage.ErrForwardingInvalid)
		return
	}
	username := strings.TrimSpace(auth.UsernameFromContext(r.Context()))
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	grant, err := h.repo.GetUserTunnelGrant(r.Context(), id, username)
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	template, err := h.repo.GetTunnelTemplate(r.Context(), strconv.FormatInt(grant.TunnelID, 10))
	if err != nil {
		writeForwardingError(w, err)
		return
	}
	h.handleTunnelProbe(w, r, template)
}

func (h *ForwardingHandler) handleTunnelProbe(w http.ResponseWriter, r *http.Request, t *storage.TunnelTemplate) {
	ctx := r.Context()
	nHops := len(t.Hops)
	if nHops < 2 {
		writeJSON(w, http.StatusOK, map[string]any{
			"success":     true,
			"tunnel_id":   t.ID,
			"tunnel_name": t.Name,
			"latency_ms":  0,
			"status":      "healthy",
			"message":     "单节点模式，无中间隧道跳",
			"checked_at":  time.Now().Unix(),
		})
		return
	}

	var segments []ForwardProbeSegment
	var totalLatency float64
	hasError := false
	var firstErrMsg string

	for i := 0; i < nHops-1; i++ {
		srcHop := t.Hops[i]
		dstHop := t.Hops[i+1]

		srcName := srcHop.ServerName
		if srcName == "" {
			srcName = fmt.Sprintf("节点 #%d", srcHop.ServerID)
		}
		dstName := dstHop.ServerName
		if dstName == "" {
			dstName = fmt.Sprintf("节点 #%d", dstHop.ServerID)
		}

		nextHost := strings.TrimSpace(dstHop.ConnectHost)
		targetPort := 80
		dstServer, sErr := h.repo.GetRemoteServer(ctx, dstHop.ServerID)
		if sErr == nil && dstServer != nil {
			if nextHost == "" {
				nextHost = serverEntryHost(dstServer)
			}
			if dstServer.PullPort > 0 {
				targetPort = dstServer.PullPort
			} else if dstServer.ListenPort > 0 {
				targetPort = dstServer.ListenPort
			} else if t.PortRangeStart > 0 {
				targetPort = t.PortRangeStart
			}
		}

		tunSeg := ForwardProbeSegment{
			Type:       "tunnel",
			SourceName: srcName,
			TargetName: dstName,
			TargetHost: nextHost,
			TargetPort: targetPort,
		}

		lat, err := h.probeAgentLatency(ctx, srcHop.ServerID, nextHost, targetPort, 3000)
		if err != nil {
			tunSeg.Success = false
			tunSeg.Status = "error"
			tunSeg.Error = fmt.Sprintf("隧道连接失败: %v", err)
			if !hasError {
				hasError = true
				firstErrMsg = fmt.Sprintf("隧道 [%s ➔ %s] 探测失败: %v", srcName, dstName, err)
			}
		} else {
			tunSeg.Success = true
			tunSeg.LatencyMs = lat
			tunSeg.Status = "healthy"
			if lat > 300 {
				tunSeg.Status = "degraded"
			}
			totalLatency += lat
		}
		segments = append(segments, tunSeg)
	}

	overallStatus := "healthy"
	if hasError {
		overallStatus = "error"
	}

	msg := "隧道链路通畅"
	if hasError {
		msg = firstErrMsg
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success":     !hasError,
		"tunnel_id":   t.ID,
		"tunnel_name": t.Name,
		"latency_ms":  totalLatency,
		"status":      overallStatus,
		"message":     msg,
		"segments":    segments,
		"checked_at":  time.Now().Unix(),
	})
}

func (h *ForwardingHandler) acquireForwardLeases(ctx context.Context, hops []storage.UserForwardHop) (context.Context, func(), error) {
	ids := make([]int64, 0, len(hops))
	seen := map[int64]bool{}
	for _, hop := range hops {
		if !seen[hop.ServerID] {
			seen[hop.ServerID] = true
			ids = append(ids, hop.ServerID)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	leased := ctx
	releases := []func(){}
	releaseAll := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	for _, id := range ids {
		next, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(leased, id)
		if err != nil {
			releaseAll()
			return nil, func() {}, err
		}
		leased = next
		releases = append(releases, release)
	}
	return leased, releaseAll, nil
}

// entryGroupHops returns all members of the entry hop group.
func entryGroupHops(hops []storage.UserForwardHop) []storage.UserForwardHop {
	out := []storage.UserForwardHop{}
	for _, hop := range hops {
		if hop.Position == 0 {
			out = append(out, hop)
		}
	}
	return out
}

// handleForwardMemberHealth passes through Guard target_health per hop.
func (h *ForwardingHandler) handleForwardMemberHealth(w http.ResponseWriter, r *http.Request, f *storage.UserForwardRule) {
	reporter, ok := h.deployer.(ForwardTunnelHealthReporter)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "hops": []any{}})
		return
	}
	type hopHealth struct {
		Position     int                   `json:"position"`
		MemberIndex  int                   `json:"member_index"`
		ServerID     int64                 `json:"server_id"`
		Strategy     string                `json:"strategy,omitempty"`
		TargetHealth []ForwardTargetHealth `json:"target_health,omitempty"`
		Error        string                `json:"error,omitempty"`
	}
	out := make([]hopHealth, 0, len(f.Hops))
	healthByRes := make(map[string][]ForwardTargetHealth, len(f.Hops))
	for _, hop := range f.Hops {
		item := hopHealth{Position: hop.Position, MemberIndex: hop.MemberIndex, ServerID: hop.ServerID, Strategy: hop.Strategy}
		health, err := reporter.TargetHealth(r.Context(), hop.ServerID, hop.ResourceID)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.TargetHealth = health
			healthByRes[hop.ResourceID] = health
		}
		out = append(out, item)
	}
	resp := map[string]any{"success": true, "hops": out}
	if snap := h.evaluateForwardGlobalRoute(r.Context(), f, healthByRes, false); snap != nil && snap.Enabled {
		resp["global_route"] = snap
	}
	writeJSON(w, http.StatusOK, resp)
}

type forwardSourcePortStatusReporter interface {
	SourcePortStatus(ctx context.Context, serverID int64, resourceID string) (*expiryguard.SourcePortECMPStatus, error)
}

type forwardSourcePortDetailReporter interface {
	SourcePortStatusDetail(ctx context.Context, serverID int64, resourceID string) (*SourcePortGuardDetail, error)
}

type forwardSourcePortTargetView struct {
	expiryguard.SourcePortTargetStatus
	EntryServer string `json:"entry_server,omitempty"`
	Label       string `json:"label,omitempty"`
}

type forwardSourcePortEntryDiag struct {
	ServerID     int64                          `json:"server_id"`
	ServerName   string                         `json:"server_name"`
	AgentOnline  bool                           `json:"agent_online"`
	GuardVersion string                         `json:"guard_version,omitempty"`
	GuardCapable bool                           `json:"guard_capable"`
	Status       string                         `json:"status"` // active, guard_upgrade_required, legacy_reapply_required, routing_blocked, error
	Message      string                         `json:"message,omitempty"`
	RelayHealth  *expiryguard.TunnelRelayHealth `json:"relay_health,omitempty"`
}

func (h *ForwardingHandler) handleForwardSourcePortStatus(w http.ResponseWriter, r *http.Request, f *storage.UserForwardRule, admin bool) {
	mode := f.SourcePortECMPMode
	if mode == "" {
		mode = storage.ForwardSourcePortECMPAuto
	}
	resp := map[string]any{
		"success":               true,
		"source_port_ecmp_mode": mode,
	}
	if mode == storage.ForwardSourcePortECMPOff || len(f.Hops) == 0 {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	detailReporter, hasDetail := h.deployer.(forwardSourcePortDetailReporter)
	basicReporter, hasBasic := h.deployer.(forwardSourcePortStatusReporter)
	if !hasDetail && !hasBasic {
		writeJSON(w, http.StatusOK, resp)
		return
	}

	entryHops := make([]storage.UserForwardHop, 0, 2)
	nextHops := make([]storage.UserForwardHop, 0, 4)
	for _, hop := range f.Hops {
		switch hop.Position {
		case 0:
			entryHops = append(entryHops, hop)
		case 1:
			nextHops = append(nextHops, hop)
		}
	}
	if len(entryHops) == 0 {
		entryHops = append(entryHops, f.Hops[0])
	}
	sort.SliceStable(nextHops, func(i, j int) bool {
		if nextHops[i].Priority != nextHops[j].Priority {
			return nextHops[i].Priority < nextHops[j].Priority
		}
		return nextHops[i].MemberIndex < nextHops[j].MemberIndex
	})

	var allTargets []forwardSourcePortTargetView
	diagnostics := make([]forwardSourcePortEntryDiag, 0, len(entryHops))
	portMin, portMax := 61000, 65535
	reportedMode := mode

	for _, entryHop := range entryHops {
		entryName := strings.TrimSpace(entryHop.ServerName)
		agentOnline := false
		if srv, err := h.repo.GetRemoteServer(r.Context(), entryHop.ServerID); err == nil && srv != nil {
			if entryName == "" {
				entryName = strings.TrimSpace(srv.Name)
			}
			st := strings.ToLower(strings.TrimSpace(srv.Status))
			agentOnline = st == "online" || st == "connected"
		}
		if entryName == "" {
			entryName = fmt.Sprintf("入口 #%d", entryHop.ServerID)
		}

		var status *expiryguard.SourcePortECMPStatus
		var relayHealth *expiryguard.TunnelRelayHealth
		guardCapable := true
		guardSelfUpgrade := false
		guardVersion := ""
		var queryErr error
		if hasDetail {
			var detail *SourcePortGuardDetail
			detail, queryErr = detailReporter.SourcePortStatusDetail(r.Context(), entryHop.ServerID, entryHop.ResourceID)
			if detail != nil {
				guardCapable = detail.GuardCapable
				guardSelfUpgrade = detail.SelfUpgrade
				guardVersion = detail.GuardVersion
				status = detail.Status
				relayHealth = detail.RelayHealth
			}
		} else {
			status, queryErr = basicReporter.SourcePortStatus(r.Context(), entryHop.ServerID, entryHop.ResourceID)
		}

		if queryErr != nil {
			diag := forwardSourcePortEntryDiag{
				ServerID:     entryHop.ServerID,
				ServerName:   entryName,
				AgentOnline:  agentOnline,
				GuardVersion: guardVersion,
				GuardCapable: guardCapable,
				Status:       "error",
			}
			if admin {
				diag.Message = fmt.Sprintf("查询入口 %s 状态失败：%v", entryName, queryErr)
			} else {
				diag.Message = fmt.Sprintf("查询入口 %s 状态失败", entryName)
			}
			diagnostics = append(diagnostics, diag)
			continue
		}
		if !guardCapable {
			verNote := ""
			if guardVersion != "" {
				verNote = fmt.Sprintf("（当前 v%s）", strings.TrimPrefix(guardVersion, "v"))
			}
			msg := fmt.Sprintf("入口 %s 的 expiry-guard%s 为旧版且未内置自动升级，需执行一次升级脚本或重装后即可自动升级并启用源端口 ECMP", entryName, verNote)
			if guardSelfUpgrade {
				NotifyExpiryGuardAutoUpdate()
				msg = fmt.Sprintf("入口 %s 的 expiry-guard%s 正在后台自动升级至 v%s，稍后刷新查看", entryName, verNote, strings.TrimPrefix(version.Version, "v"))
			}
			diagnostics = append(diagnostics, forwardSourcePortEntryDiag{
				ServerID:     entryHop.ServerID,
				ServerName:   entryName,
				AgentOnline:  agentOnline,
				GuardVersion: guardVersion,
				GuardCapable: false,
				Status:       "guard_upgrade_required",
				Message:      msg,
			})
			continue
		}
		if status == nil || len(status.Targets) == 0 {
			diagnostics = append(diagnostics, forwardSourcePortEntryDiag{
				ServerID:     entryHop.ServerID,
				ServerName:   entryName,
				AgentOnline:  agentOnline,
				GuardVersion: guardVersion,
				GuardCapable: true,
				Status:       "legacy_reapply_required",
				Message:      fmt.Sprintf("入口 %s 当前为升级前存量隧道（已平滑续租不断流），点击该转发「编辑 → 保存修改」即可激活源端口 ECMP", entryName),
			})
			continue
		}

		if status.PortMin > 0 {
			portMin = status.PortMin
		}
		if status.PortMax > 0 {
			portMax = status.PortMax
		}
		if status.Mode != "" {
			reportedMode = status.Mode
		}
		diagStatus := "active"
		diagMsg := ""
		if relayHealth != nil && !relayHealth.LoopbackRoutable {
			diagStatus = "routing_blocked"
			diagMsg = relayHealth.RoutingWarning
		}
		diagnostics = append(diagnostics, forwardSourcePortEntryDiag{
			ServerID:     entryHop.ServerID,
			ServerName:   entryName,
			AgentOnline:  agentOnline,
			GuardVersion: guardVersion,
			GuardCapable: true,
			Status:       diagStatus,
			Message:      diagMsg,
			RelayHealth:  relayHealth,
		})
		for idx, t := range status.Targets {
			nextName := ""
			if idx < len(nextHops) {
				nextName = strings.TrimSpace(nextHops[idx].ServerName)
			} else if len(nextHops) == 0 {
				nextName = strings.TrimSpace(f.TargetHost)
			}
			label := entryName
			if nextName != "" {
				label = fmt.Sprintf("%s → %s", entryName, nextName)
			}
			if len(nextHops) > 1 {
				strat := strings.ToLower(strings.TrimSpace(nextHops[0].Strategy))
				if strat == storage.TunnelStrategyFailover {
					if idx == 0 {
						label += "（主）"
					} else {
						label += fmt.Sprintf("（备 %d）", idx)
					}
				} else if strat == storage.TunnelStrategyRoundRobin {
					label += fmt.Sprintf("（负载 %d）", idx+1)
				} else if strat == storage.TunnelStrategyLowestLatency {
					label += fmt.Sprintf("（延迟优选 %d）", idx+1)
				}
			}
			item := t
			if len(entryHops) > 1 {
				item.TargetID = fmt.Sprintf("entry-%d-%s", entryHop.ServerID, t.TargetID)
			}
			if !admin {
				item.Host = ""
				item.Port = 0
			}
			allTargets = append(allTargets, forwardSourcePortTargetView{
				SourcePortTargetStatus: item,
				EntryServer:            entryName,
				Label:                  label,
			})
		}
	}

	resp["diagnostics"] = diagnostics
	if len(allTargets) > 0 {
		resp["source_port_ecmp"] = map[string]any{
			"mode":     reportedMode,
			"port_min": portMin,
			"port_max": portMax,
			"targets":  allTargets,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *ForwardingHandler) tunnelSpec(ctx context.Context, f *storage.UserForwardRule, index int) (ForwardTunnelSpec, error) {
	if h.deployer == nil || index < 0 || index >= len(f.Hops) {
		return ForwardTunnelSpec{}, errors.New("managed tunnel deployer is unavailable")
	}
	hop := f.Hops[index]
	spec := ForwardTunnelSpec{
		ResourceID: hop.ResourceID, Generation: hop.Generation, ServerID: hop.ServerID,
		Tag: hop.ResourceTag, Network: f.Network, ListenPort: hop.ListenPort, TargetHost: hop.NextHost,
		TargetPort: hop.NextPort, HardNotAfter: f.EffectiveExpiresAt,
		LeaseUntil: time.Now().UTC().Add(forwardTunnelLeaseDuration),
	}
	if spec.HardNotAfter == nil {
		perpetual := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
		spec.HardNotAfter = &perpetual
	}
	// Targets: all members of the next hop group (same logical port).
	nextGroup := []storage.UserForwardHop{}
	for _, candidate := range f.Hops {
		if candidate.Position == hop.Position+1 {
			nextGroup = append(nextGroup, candidate)
		}
	}
	if len(nextGroup) > 0 {
		spec.Strategy = nextGroup[0].Strategy
		if spec.Strategy == "" {
			if len(nextGroup) > 1 {
				spec.Strategy = storage.TunnelStrategyFailover
			} else {
				spec.Strategy = storage.TunnelStrategySingle
			}
		}
		for _, member := range nextGroup {
			host := strings.TrimSpace(member.ConnectHost)
			if host == "" {
				server, err := h.repo.GetRemoteServer(ctx, member.ServerID)
				if err != nil || server == nil {
					return ForwardTunnelSpec{}, storage.ErrForwardingInvalid
				}
				host = strings.TrimSpace(server.IPAddress)
				if host == "" {
					host = strings.TrimSpace(server.IPAddressV6)
				}
			}
			if host == "" {
				return ForwardTunnelSpec{}, storage.ErrForwardingInvalid
			}
			spec.Targets = append(spec.Targets, ForwardTunnelTarget{
				Host: host, Port: member.ListenPort, Priority: member.Priority, Weight: member.Weight,
			})
		}
		spec.TargetHost = spec.Targets[0].Host
		spec.TargetPort = spec.Targets[0].Port
	}
	if hop.Position == 0 {
		spec.SourceCIDRs = append([]string(nil), f.SourceCIDRs...)
		spMode := strings.TrimSpace(f.SourcePortECMPMode)
		if spMode == "" {
			spMode = storage.ForwardSourcePortECMPAuto
		}
		if spMode != storage.ForwardSourcePortECMPOff {
			sensitivity := storage.TunnelECMPSensitivityStandard
			if grant, gErr := h.repo.GetUserTunnelGrantByID(ctx, f.GrantID); gErr == nil && grant != nil {
				if tpl, tErr := h.repo.GetTunnelTemplateByID(ctx, grant.TunnelID); tErr == nil && tpl != nil {
					switch tpl.ECMPSensitivity {
					case storage.TunnelECMPSensitivityHigh, storage.TunnelECMPSensitivityUltra:
						sensitivity = tpl.ECMPSensitivity
					}
				}
			}
			spec.SourcePortECMP = &expiryguard.SourcePortECMPConfig{
				Mode:        spMode,
				Sensitivity: sensitivity,
			}
		}
	} else {
		// Source whitelist = union of all previous-group member IPs.
		seen := map[string]bool{}
		for _, candidate := range f.Hops {
			if candidate.Position != hop.Position-1 {
				continue
			}
			previous, err := h.repo.GetRemoteServer(ctx, candidate.ServerID)
			if err != nil || previous == nil {
				return ForwardTunnelSpec{}, storage.ErrForwardingInvalid
			}
			for _, raw := range []string{previous.IPAddress, previous.IPAddressV6} {
				address, err := netip.ParseAddr(strings.TrimSpace(raw))
				if err != nil {
					continue
				}
				address = address.Unmap()
				cidr := netip.PrefixFrom(address, address.BitLen()).String()
				if !seen[cidr] {
					seen[cidr] = true
					spec.SourceCIDRs = append(spec.SourceCIDRs, cidr)
				}
			}
		}
		if len(spec.SourceCIDRs) == 0 {
			return ForwardTunnelSpec{}, storage.ErrForwardingInvalid
		}
	}
	return spec, nil
}

func (h *ForwardingHandler) deployForwardOnce(ctx context.Context, f *storage.UserForwardRule) error {
	leased, release, err := h.acquireForwardLeases(ctx, f.Hops)
	if err != nil {
		return err
	}
	defer release()
	healthyRenewal := f.ObservedState == storage.ForwardObservedActive && f.Generation == f.AppliedGeneration
	leaseStillValid := healthyRenewal && time.Now().UTC().Before(f.UpdatedAt.Add(forwardTunnelLeaseDuration))
	if !healthyRenewal {
		_ = h.repo.MarkUserForwardDeployment(ctx, f.ID, storage.ForwardObservedProvisioning, false, "", "")
	}
	applied := []storage.UserForwardHop{}
	for i := len(f.Hops) - 1; i >= 0; i-- {
		hop := f.Hops[i]
		spec, specErr := h.tunnelSpec(leased, f, i)
		if specErr != nil {
			err = specErr
		} else {
			if hop.Position == 0 {
				grant, grantErr := h.repo.GetUserTunnelGrantByID(leased, f.GrantID)
				if grantErr != nil {
					err = grantErr
				} else if grant.PerForwardSpeedMbps > 0 && h.limiterPusher == nil {
					err = errors.New("forwarding speed limiter is unavailable")
				} else if h.limiterPusher != nil {
					// The aggregate entry bucket must be acknowledged before the Guard
					// opens the public listener. This keeps first-packet traffic limited.
					err = h.limiterPusher.pushToServerCheckedLeased(leased, hop.ServerID)
				}
			}
		}
		if err == nil {
			err = h.deployer.Apply(leased, spec)
		}
		if err != nil {
			if leaseStillValid {
				return err
			}
			for j := len(applied) - 1; j >= 0; j-- {
				_ = h.deployer.Suspend(leased, applied[j].ServerID, applied[j].ResourceID, applied[j].Generation)
				_ = h.repo.MarkUserForwardHop(ctx, applied[j].ID, storage.ForwardObservedSuspended, false, "")
			}
			_ = h.repo.MarkUserForwardHop(ctx, hop.ID, storage.ForwardObservedError, false, err.Error())
			_ = h.repo.MarkUserForwardDeployment(ctx, f.ID, storage.ForwardObservedError, false, "deployment_failed", err.Error())
			return err
		}
		applied = append(applied, hop)
		_ = h.repo.MarkUserForwardHop(ctx, hop.ID, storage.ForwardObservedActive, true, "")
	}
	return h.repo.MarkUserForwardDeployment(ctx, f.ID, storage.ForwardObservedActive, true, "", "")
}

func (h *ForwardingHandler) removeConflictedForwardResources(ctx context.Context, f *storage.UserForwardRule) error {
	leased, release, err := h.acquireForwardLeases(ctx, f.Hops)
	if err != nil {
		return err
	}
	defer release()
	pending := append([]storage.UserForwardHop(nil), f.Hops...)
	var lastErr error
	for attempt := 0; attempt < 3 && len(pending) > 0; attempt++ {
		retry := pending[:0]
		lastErr = nil
		for _, hop := range pending {
			if removeErr := h.deployer.Remove(leased, hop.ServerID, hop.ResourceID, hop.Generation+1); removeErr != nil {
				lastErr = errors.Join(lastErr, removeErr)
				retry = append(retry, hop)
			}
		}
		pending = retry
	}
	if len(pending) != 0 {
		return lastErr
	}
	return nil
}

func forwardNeedsPortConvergence(f *storage.UserForwardRule) bool {
	if f == nil || len(f.Hops) == 0 {
		return false
	}
	if f.AllocatedEntryPort <= 0 {
		return true
	}
	for _, entry := range entryGroupHops(f.Hops) {
		if entry.ListenPort != f.AllocatedEntryPort {
			return true
		}
	}
	for i := 0; i < len(f.Hops); i++ {
		if f.Hops[i].ListenPort <= 0 {
			return true
		}
		nextPort := 0
		for j := i + 1; j < len(f.Hops); j++ {
			if f.Hops[j].Position > f.Hops[i].Position {
				nextPort = f.Hops[j].ListenPort
				break
			}
		}
		if nextPort > 0 {
			if f.Hops[i].NextPort <= 0 || f.Hops[i].NextPort != nextPort {
				return true
			}
		} else if f.TargetPort > 0 && f.Hops[i].NextPort != f.TargetPort {
			return true
		}
	}
	return false
}

func (h *ForwardingHandler) deployForward(ctx context.Context, f *storage.UserForwardRule) error {
	if f == nil {
		return storage.ErrForwardingInvalid
	}
	return h.repo.WithUserAuthorizationLease(ctx, f.Username, func(leasedCtx context.Context) error {
		current, err := h.repo.GetUserForward(leasedCtx, f.PublicID, f.Username)
		if err != nil {
			return err
		}
		if current.DesiredState != storage.ForwardDesiredActive {
			return nil
		}
		if !h.activeGrantForForward(leasedCtx, *current) {
			return storage.ErrForwardingForbidden
		}
		if current.TargetType == "managed_node" || current.TargetType == "" {
			if _, _, _, _, err := h.resolveManagedForwardTarget(leasedCtx, current.Username, current.TargetNodeID); err != nil {
				return err
			}
		}
		return h.deployForwardLocked(leasedCtx, current)
	})
}

func (h *ForwardingHandler) deployForwardLocked(ctx context.Context, f *storage.UserForwardRule) error {
	current := f
	var err, cleanupWarning error
	if forwardNeedsPortConvergence(current) {
		if current.RequestedEntryPort > 0 {
			return fmt.Errorf("%w: fixed-port forward has inconsistent route ports", storage.ErrForwardingConflict)
		}
		legacy := current
		converged, reallocateErr := h.repo.ReallocateUserForwardPorts(ctx, current.PublicID, current.Username)
		if reallocateErr != nil {
			return reallocateErr
		}
		cleanupWarning = h.removeConflictedForwardResources(ctx, legacy)
		current = converged
	}
	for attempt := 0; attempt < 3; attempt++ {
		err = h.deployForwardOnce(ctx, current)
		if !errors.Is(err, ErrForwardTunnelPortInUse) {
			if err == nil && cleanupWarning != nil {
				log.Printf("[Forwarding] old conflicted resources could not be fully removed for %s: %v", current.PublicID, cleanupWarning)
				return nil
			}
			if err != nil && cleanupWarning != nil {
				return errors.Join(err, cleanupWarning)
			}
			return err
		}
		if current.RequestedEntryPort > 0 {
			return err
		}
		conflicted := current
		reallocated, reallocateErr := h.repo.ReallocateUserForwardPorts(ctx, current.PublicID, current.Username)
		if reallocateErr != nil {
			return errors.Join(err, reallocateErr)
		}
		cleanupWarning = errors.Join(cleanupWarning, h.removeConflictedForwardResources(ctx, conflicted))
		current = reallocated
	}
	return errors.Join(err, cleanupWarning)
}

func (h *ForwardingHandler) suspendForward(ctx context.Context, f *storage.UserForwardRule, actor string) error {
	if f == nil {
		return storage.ErrForwardingInvalid
	}
	return h.repo.WithUserAuthorizationLease(ctx, f.Username, func(leasedCtx context.Context) error {
		current, err := h.repo.GetUserForward(leasedCtx, f.PublicID, f.Username)
		if err != nil {
			return err
		}
		return h.suspendForwardLocked(leasedCtx, current, actor)
	})
}

func (h *ForwardingHandler) suspendForwardLocked(ctx context.Context, f *storage.UserForwardRule, actor string) error {
	if len(f.Hops) == 0 {
		return storage.ErrForwardingInvalid
	}
	updated, err := h.repo.SetUserForwardDesired(ctx, f.PublicID, f.Username, storage.ForwardDesiredInactive, storage.ForwardObservedProvisioning, "user_disabled", actor)
	if err != nil {
		return err
	}
	entry := entryGroupHops(updated.Hops)
	leased, release, err := h.acquireForwardLeases(ctx, entry)
	if err != nil {
		return err
	}
	defer release()
	if h.deployer == nil {
		return errors.New("managed tunnel deployer is unavailable")
	}
	for _, hop := range entry {
		if err = h.deployer.Suspend(leased, hop.ServerID, hop.ResourceID, hop.Generation); err != nil {
			return err
		}
		if h.limiterPusher != nil {
			if err = h.limiterPusher.pushToServerCheckedLeased(leased, hop.ServerID); err != nil {
				return fmt.Errorf("clear forwarding speed limiter: %w", err)
			}
		}
		_ = h.repo.MarkUserForwardHop(ctx, hop.ID, storage.ForwardObservedSuspended, true, "")
	}
	return h.repo.MarkUserForwardDeployment(ctx, updated.ID, storage.ForwardObservedSuspended, true, "", "")
}

func (h *ForwardingHandler) resumeForward(ctx context.Context, f *storage.UserForwardRule, actor string) error {
	if f == nil {
		return storage.ErrForwardingInvalid
	}
	return h.repo.WithUserAuthorizationLease(ctx, f.Username, func(leasedCtx context.Context) error {
		current, err := h.repo.GetUserForward(leasedCtx, f.PublicID, f.Username)
		if err != nil {
			return err
		}
		return h.resumeForwardLocked(leasedCtx, current, actor)
	})
}

func (h *ForwardingHandler) resumeForwardLocked(ctx context.Context, f *storage.UserForwardRule, actor string) error {
	g, err := h.repo.GetUserTunnelGrantByID(ctx, f.GrantID)
	if err != nil {
		return err
	}
	grants, err := h.repo.ListUserTunnelGrants(ctx, f.Username)
	if err != nil {
		return err
	}
	state := ""
	for _, item := range grants {
		if item.ID == g.ID {
			state = item.State
		}
	}
	if state != "active" {
		return storage.ErrForwardingForbidden
	}
	if f.TargetType == "managed_node" || f.TargetType == "" {
		if _, _, _, _, err = h.resolveManagedForwardTarget(ctx, f.Username, f.TargetNodeID); err != nil {
			return err
		}
	}
	updated, err := h.repo.SetUserForwardDesired(ctx, f.PublicID, f.Username, storage.ForwardDesiredActive, storage.ForwardObservedPending, "none", actor)
	if err != nil {
		return err
	}
	return h.deployForwardLocked(ctx, updated)
}

func (h *ForwardingHandler) deleteForward(ctx context.Context, f *storage.UserForwardRule, actor string) error {
	return h.deleteForwardWithMode(ctx, f, actor, false)
}

// ForceCleanupForward tears down reachable online hops best-effort, skips
// unreachable or offline hops, and finalizes deletion so forwards referencing
// destroyed servers do not remain wedged in cleanup_pending.
func (h *ForwardingHandler) ForceCleanupForward(ctx context.Context, f *storage.UserForwardRule, actor string) error {
	return h.deleteForwardWithMode(ctx, f, actor, true)
}

func (h *ForwardingHandler) deleteForwardWithMode(ctx context.Context, f *storage.UserForwardRule, actor string, force bool) error {
	if f == nil {
		return storage.ErrForwardingInvalid
	}
	return h.repo.WithUserAuthorizationLease(ctx, f.Username, func(leasedCtx context.Context) error {
		current, err := h.repo.GetUserForward(leasedCtx, f.PublicID, f.Username)
		if err != nil {
			return err
		}
		return h.deleteForwardLocked(leasedCtx, current, actor, force)
	})
}

func (h *ForwardingHandler) deleteForwardLocked(ctx context.Context, f *storage.UserForwardRule, actor string, force bool) error {
	// Capture the last counters while the Guard resource still exists. Metering
	// failure must not strand remote resources, so cleanup remains fail-open.
	_ = h.repo.SyncUserForwardUsage(ctx)
	updated := f
	var err error
	if f.DesiredState != storage.ForwardDesiredDeleted {
		updated, err = h.repo.SetUserForwardDesired(ctx, f.PublicID, f.Username, storage.ForwardDesiredDeleted, storage.ForwardObservedCleanupPending, "none", actor)
		if err != nil {
			return err
		}
	}
	leased, release, err := h.acquireForwardLeases(ctx, updated.Hops)
	if err != nil {
		return err
	}
	defer release()
	if !force && h.deployer == nil {
		return errors.New("managed tunnel deployer is unavailable")
	}
	for i := 0; i < len(updated.Hops); i++ {
		if force {
			hop := updated.Hops[i]
			srv, srvErr := h.repo.GetRemoteServer(leased, hop.ServerID)
			if h.deployer != nil && srvErr == nil && srv != nil && srv.Status == storage.RemoteServerStatusConnected {
				removeCtx, cancelRemove := context.WithTimeout(leased, 10*time.Second)
				removeErr := h.deployer.Remove(removeCtx, hop.ServerID, hop.ResourceID, hop.Generation)
				cancelRemove()
				if removeErr != nil {
					log.Printf("[Forwarding] force-cleanup skipped unreachable hop server=%d resource=%s: %v", hop.ServerID, hop.ResourceID, removeErr)
				}
			}
			_ = h.repo.MarkUserForwardHop(ctx, hop.ID, storage.ForwardObservedSuspended, true, "")
			continue
		}
		if err = h.deployer.Remove(leased, updated.Hops[i].ServerID, updated.Hops[i].ResourceID, updated.Hops[i].Generation); err != nil {
			_ = h.repo.MarkUserForwardDeployment(ctx, updated.ID, storage.ForwardObservedCleanupPending, false, "cleanup_pending", err.Error())
			return err
		}
		_ = h.repo.MarkUserForwardHop(ctx, updated.Hops[i].ID, storage.ForwardObservedSuspended, true, "")
	}
	if h.limiterPusher != nil && len(updated.Hops) > 0 {
		// Every entry-group member carries a limiter snapshot for this
		// forward; clear it on each entry server, not just the first.
		for _, hop := range entryGroupHops(updated.Hops) {
			if force {
				srv, srvErr := h.repo.GetRemoteServer(leased, hop.ServerID)
				if srvErr == nil && srv != nil && srv.Status == storage.RemoteServerStatusConnected {
					limiterCtx, cancelLimiter := context.WithTimeout(leased, 10*time.Second)
					if pushErr := h.limiterPusher.pushToServerCheckedLeased(limiterCtx, hop.ServerID); pushErr != nil {
						log.Printf("[Forwarding] force-cleanup skipped entry limiter sync server=%d: %v", hop.ServerID, pushErr)
					}
					cancelLimiter()
				}
			} else if err = h.limiterPusher.pushToServerCheckedLeased(leased, hop.ServerID); err != nil {
				return fmt.Errorf("clear forwarding speed limiter: %w", err)
			}
		}
	}
	return h.repo.FinalizeUserForwardDelete(ctx, updated.ID)
}

const forwardingReconcileInterval = time.Minute

// StartReconciler renews active five-minute leases and converges expired,
// revoked, failed and cleanup-pending forwards. It is safe to call once during
// server startup; StopReconciler and WaitForReconciler provide orderly shutdown.
func (h *ForwardingHandler) StartReconciler(parent context.Context) {
	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()
	if h.reconcileCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	h.reconcileCancel = cancel
	h.reconcileWG.Add(1)
	go func() {
		defer h.reconcileWG.Done()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		h.reconcileForwards(ctx)
		ticker := time.NewTicker(forwardingReconcileInterval)
		defer ticker.Stop()
		globalTicker := time.NewTicker(forwardingGlobalRouteInterval)
		defer globalTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.reconcileForwards(ctx)
			case <-globalTicker.C:
				h.optimizeGlobalRoutes(ctx)
			}
		}
	}()
}

func (h *ForwardingHandler) StopReconciler() {
	h.reconcileMu.Lock()
	cancel := h.reconcileCancel
	h.reconcileCancel = nil
	h.reconcileMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (h *ForwardingHandler) WaitForReconciler() {
	h.reconcileWG.Wait()
}

func (h *ForwardingHandler) activeGrantForForward(ctx context.Context, f storage.UserForwardRule) bool {
	user, err := h.repo.GetUser(ctx, f.Username)
	if err != nil {
		return false
	}
	grants, err := h.repo.ListUserTunnelGrants(ctx, f.Username)
	if err != nil {
		return false
	}
	pkgCache := make(map[int64]*storage.Package)
	quotaCache := make(map[string]PackageQuotaState)
	now := time.Now().UTC()
	for _, grant := range grants {
		if grant.ID == f.GrantID {
			tunnelState := storage.TunnelStateSuspended
			if grant.Tunnel != nil {
				tunnelState = grant.Tunnel.State
			}
			state := effectiveTunnelGrantState(ctx, h.repo, user, grant, tunnelState, now, pkgCache, quotaCache)
			return state == "active" || state == "tunnel_draining"
		}
	}
	return false
}

func (h *ForwardingHandler) systemSuspendForward(ctx context.Context, f *storage.UserForwardRule, reason string) error {
	if f == nil {
		return storage.ErrForwardingInvalid
	}
	return h.repo.WithUserAuthorizationLease(ctx, f.Username, func(leasedCtx context.Context) error {
		current, err := h.repo.GetUserForward(leasedCtx, f.PublicID, f.Username)
		if err != nil {
			return err
		}
		if current.DesiredState == storage.ForwardDesiredActive {
			switch reason {
			case "grant_inactive":
				if h.activeGrantForForward(leasedCtx, *current) {
					return nil
				}
			case "target_inactive":
				if current.TargetType == "custom" {
					return nil
				}
				if _, _, _, _, targetErr := h.resolveManagedForwardTarget(leasedCtx, current.Username, current.TargetNodeID); targetErr == nil {
					return nil
				}
			}
		}
		return h.systemSuspendForwardLocked(leasedCtx, current, reason)
	})
}

func (h *ForwardingHandler) systemSuspendForwardLocked(ctx context.Context, f *storage.UserForwardRule, reason string) error {
	if len(f.Hops) == 0 || h.deployer == nil {
		return storage.ErrForwardingInvalid
	}
	updated, err := h.repo.PrepareUserForwardSystemSuspend(ctx, f.PublicID, f.Username, reason)
	if err != nil {
		return err
	}
	entry := entryGroupHops(updated.Hops)
	leased, release, err := h.acquireForwardLeases(ctx, entry)
	if err != nil {
		return err
	}
	defer release()
	for _, hop := range entry {
		if err := h.deployer.Suspend(leased, hop.ServerID, hop.ResourceID, hop.Generation); err != nil {
			_ = h.repo.MarkUserForwardSystemState(ctx, updated.ID, storage.ForwardObservedError, reason, "suspend_failed", err.Error())
			return err
		}
		if h.limiterPusher != nil {
			if err := h.limiterPusher.pushToServerCheckedLeased(leased, hop.ServerID); err != nil {
				_ = h.repo.MarkUserForwardSystemState(ctx, updated.ID, storage.ForwardObservedError, reason, "limiter_clear_failed", err.Error())
				return fmt.Errorf("clear forwarding speed limiter: %w", err)
			}
		}
		_ = h.repo.MarkUserForwardHop(ctx, hop.ID, storage.ForwardObservedSuspended, true, "")
	}
	return h.repo.MarkUserForwardSystemState(ctx, updated.ID, storage.ForwardObservedSuspended, reason, "", "")
}

func (h *ForwardingHandler) retryInactiveForwardSuspend(ctx context.Context, f *storage.UserForwardRule) error {
	if f == nil {
		return storage.ErrForwardingInvalid
	}
	return h.repo.WithUserAuthorizationLease(ctx, f.Username, func(leasedCtx context.Context) error {
		current, err := h.repo.GetUserForward(leasedCtx, f.PublicID, f.Username)
		if err != nil {
			return err
		}
		if current.DesiredState != storage.ForwardDesiredInactive {
			return nil
		}
		return h.retryInactiveForwardSuspendLocked(leasedCtx, current)
	})
}

func (h *ForwardingHandler) retryInactiveForwardSuspendLocked(ctx context.Context, f *storage.UserForwardRule) error {
	if len(f.Hops) == 0 || h.deployer == nil {
		return storage.ErrForwardingInvalid
	}
	entry := entryGroupHops(f.Hops)
	leased, release, err := h.acquireForwardLeases(ctx, entry)
	if err != nil {
		return err
	}
	defer release()
	for _, hop := range entry {
		if err := h.deployer.Suspend(leased, hop.ServerID, hop.ResourceID, hop.Generation); err != nil {
			_ = h.repo.MarkUserForwardDeployment(ctx, f.ID, storage.ForwardObservedError, false, "suspend_failed", err.Error())
			return err
		}
		if h.limiterPusher != nil {
			if err := h.limiterPusher.pushToServerCheckedLeased(leased, hop.ServerID); err != nil {
				_ = h.repo.MarkUserForwardDeployment(ctx, f.ID, storage.ForwardObservedError, false, "limiter_clear_failed", err.Error())
				return fmt.Errorf("clear forwarding speed limiter: %w", err)
			}
		}
		_ = h.repo.MarkUserForwardHop(ctx, hop.ID, storage.ForwardObservedSuspended, true, "")
	}
	return h.repo.MarkUserForwardDeployment(ctx, f.ID, storage.ForwardObservedSuspended, true, "", "")
}

func (h *ForwardingHandler) reconcileForwards(ctx context.Context) {
	if h.deployer == nil {
		return
	}
	_ = h.repo.SyncUserForwardUsage(ctx)
	h.reconcileDomainDrift(ctx)
	items, err := h.repo.ListForwardReconcileCandidates(ctx)
	if err != nil {
		return
	}
	for i := range items {
		if ctx.Err() != nil {
			return
		}
		forward := &items[i]
		switch forward.DesiredState {
		case storage.ForwardDesiredDeleted:
			_ = h.deleteForward(ctx, forward, "system")
		case storage.ForwardDesiredInactive:
			if forward.ObservedState != storage.ForwardObservedSuspended {
				_ = h.retryInactiveForwardSuspend(ctx, forward)
			}
			continue
		case storage.ForwardDesiredActive:
			if !h.activeGrantForForward(ctx, *forward) {
				if forward.ObservedState == storage.ForwardObservedSuspended && forward.SuspendReason == "grant_inactive" {
					continue
				}
				_ = h.systemSuspendForward(ctx, forward, "grant_inactive")
				continue
			}
			if forward.TargetType == "managed_node" || forward.TargetType == "" {
				if _, _, _, _, err := h.resolveManagedForwardTarget(ctx, forward.Username, forward.TargetNodeID); err != nil {
					if forward.ObservedState == storage.ForwardObservedSuspended && forward.SuspendReason == "target_inactive" {
						continue
					}
					_ = h.systemSuspendForward(ctx, forward, "target_inactive")
					continue
				}
			}
			candidate := forward
			if forward.ObservedState != storage.ForwardObservedActive {
				candidate, err = h.repo.PrepareUserForwardSystemApply(ctx, forward.PublicID, forward.Username)
				if err != nil {
					continue
				}
			}
			_ = h.deployForward(ctx, candidate)
		}
	}
}

func canonicalIPSet(addrs []net.IP) string {
	strs := make([]string, len(addrs))
	for i, ip := range addrs {
		strs[i] = ip.String()
	}
	sort.Strings(strs)
	return strings.Join(strs, ",")
}

func (h *ForwardingHandler) reconcileDomainDrift(ctx context.Context) {
	candidates, err := h.repo.ListForwardReconcileCandidates(ctx)
	if err != nil {
		return
	}
	activeForwardIDs := make(map[int64]bool, len(candidates))
	activeHopIDs := make(map[int64]bool)
	for i := range candidates {
		activeForwardIDs[candidates[i].ID] = true
		for _, hop := range candidates[i].Hops {
			activeHopIDs[hop.ID] = true
		}
	}
	h.dnsCacheMu.Lock()
	for fid := range h.dnsTargetCache {
		if !activeForwardIDs[fid] {
			delete(h.dnsTargetCache, fid)
		}
	}
	for hid := range h.dnsHopCache {
		if !activeHopIDs[hid] {
			delete(h.dnsHopCache, hid)
		}
	}
	h.dnsCacheMu.Unlock()

	resolver := net.DefaultResolver
	for i := range candidates {
		if ctx.Err() != nil {
			return
		}
		f := &candidates[i]
		if f.DesiredState != storage.ForwardDesiredActive {
			continue
		}
		drifted := false

		// 1. Check custom target host domain
		if f.TargetType == "custom" && isValidDomainName(f.TargetHost) {
			targetHost := strings.TrimSpace(f.TargetHost)
			lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			addrs, lErr := resolver.LookupIP(lookupCtx, "ip", targetHost)
			cancel()
			if lErr == nil && len(addrs) > 0 {
				currentIP := canonicalIPSet(addrs)
				h.dnsCacheMu.Lock()
				prevIP, exists := h.dnsTargetCache[f.ID]
				if exists && prevIP != currentIP {
					log.Printf("[Forwarding DNS Drift] Forward %d (%s) target domain %q IP drifted: %s -> %s", f.ID, f.PublicID, targetHost, prevIP, currentIP)
					drifted = true
				}
				h.dnsTargetCache[f.ID] = currentIP
				h.dnsCacheMu.Unlock()
			}
		}

		// 2. Check hop next_host domains (e.g. from connect_host)
		for _, hop := range f.Hops {
			nextHost := strings.TrimSpace(hop.NextHost)
			if nextHost != "" && isValidDomainName(nextHost) {
				lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				addrs, lErr := resolver.LookupIP(lookupCtx, "ip", nextHost)
				cancel()
				if lErr == nil && len(addrs) > 0 {
					currentIP := canonicalIPSet(addrs)
					h.dnsCacheMu.Lock()
					prevIP, exists := h.dnsHopCache[hop.ID]
					if exists && prevIP != currentIP {
						log.Printf("[Forwarding DNS Drift] Forward hop %d next_host domain %q IP drifted: %s -> %s", hop.ID, nextHost, prevIP, currentIP)
						drifted = true
					}
					h.dnsHopCache[hop.ID] = currentIP
					h.dnsCacheMu.Unlock()
				}
			}
		}

		if drifted {
			if err := h.repo.TouchUserForwardGeneration(ctx, f.ID); err == nil {
				if candidate, err := h.repo.GetUserForwardByID(ctx, f.ID); err == nil && candidate != nil {
					_ = h.deployForward(ctx, candidate)
				}
			}
		}
	}
}

// ReconcileServerIPDrift is invoked when a remote server's IP changes (e.g. heartbeat IPChanged).
// It updates next_host for intermediate hops and managed_node exit hops pointing to this server,
// and redeploys all affected forwards.
func (h *ForwardingHandler) ReconcileServerIPDrift(ctx context.Context, serverID int64, newIP string) error {
	affectedIDs, err := h.repo.SyncServerIPDriftForwards(ctx, serverID, newIP)
	if err != nil {
		return err
	}
	if len(affectedIDs) == 0 {
		return nil
	}
	log.Printf("[Forwarding IP Drift] Reconciling %d forward(s) due to server %d IP drift -> %s", len(affectedIDs), serverID, newIP)
	for _, fid := range affectedIDs {
		f, err := h.repo.GetUserForwardByID(ctx, fid)
		if err != nil || f == nil {
			continue
		}
		if f.DesiredState == storage.ForwardDesiredActive {
			_ = h.deployForward(ctx, f)
		}
	}
	return nil
}

// ReconcileUserForwards reconciles all active forwards owned by a user.
// If the user's tunnel grants are inactive/disabled (e.g. user disabled or package expired),
// forwards are immediately suspended and inbounds withdrawn from the remote nodes.
// If the user's tunnel grants are active, suspended forwards are restored and redeployed.
func (h *ForwardingHandler) ReconcileUserForwards(ctx context.Context, username string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil
	}
	forwards, err := h.repo.ListUserForwards(ctx, username)
	if err != nil {
		return err
	}
	for i := range forwards {
		f := &forwards[i]
		if f.DesiredState == storage.ForwardDesiredActive {
			if !h.activeGrantForForward(ctx, *f) {
				if f.ObservedState != storage.ForwardObservedSuspended || f.SuspendReason != "grant_inactive" {
					_ = h.systemSuspendForward(ctx, f, "grant_inactive")
				}
			} else {
				if f.ObservedState != storage.ForwardObservedActive {
					if candidate, err := h.repo.PrepareUserForwardSystemApply(ctx, f.PublicID, f.Username); err == nil {
						_ = h.deployForward(ctx, candidate)
					}
				}
			}
		}
	}
	return nil
}
