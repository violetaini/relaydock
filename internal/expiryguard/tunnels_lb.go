package expiryguard

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	TunnelStrategySingle        = "single"
	TunnelStrategyFailover      = "failover"
	TunnelStrategyRoundRobin    = "round_robin"
	TunnelStrategyLowestLatency = "lowest_latency"

	healthProbeInterval       = 500 * time.Millisecond
	healthProbeTimeout        = 800 * time.Millisecond
	healthFailThreshold       = 2
	healthOKThreshold         = 2
	healthFailbackCool        = 5 * time.Second
	healthLossWindow          = 20
	defaultLatencyToleranceMs = 15
	compositeJitterWeight     = 1.5
	compositeLossWeight       = 80.0
	defaultPreferTTLSeconds   = 90
	maxTunnelTargets          = 8
)

type TunnelTarget struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`
}

type TunnelTargetHealth struct {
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

type TunnelPreferRequest struct {
	ResourceID string `json:"resource_id"`
	TargetHost string `json:"target_host,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

// ComputeEdgeCost returns the additive composite edge cost combining effective
// RTT, jitter, and probe loss percentage (lower is better). Additive semantics
// ensure exact global shortest-path optimality across multi-hop Layered DAGs.
func ComputeEdgeCost(rttMs, jitterMs, lossPct float64) float64 {
	if rttMs < 0 {
		rttMs = 0
	}
	if jitterMs < 0 {
		jitterMs = 0
	}
	if lossPct < 0 {
		lossPct = 0
	}
	return round2(rttMs + compositeJitterWeight*jitterMs + compositeLossWeight*lossPct)
}

// ComputeCompositeIndex converts aggregate latency + stability metrics into an
// intuitive 0–100 quality score (higher is better; 55% latency + 45% stability).
func ComputeCompositeIndex(totalRTTMs, totalJitterMs, totalLossPct float64) int {
	if totalRTTMs < 0 {
		totalRTTMs = 0
	}
	if totalJitterMs < 0 {
		totalJitterMs = 0
	}
	if totalLossPct < 0 {
		totalLossPct = 0
	}
	latencyScore := 100.0 * math.Exp(-totalRTTMs/350.0)
	stabilityScore := 100.0 - 2.0*totalJitterMs - 15.0*totalLossPct
	if stabilityScore < 0 {
		stabilityScore = 0
	}
	if stabilityScore > 100 {
		stabilityScore = 100
	}
	idx := int(math.Round(0.55*latencyScore + 0.45*stabilityScore))
	if idx < 0 {
		return 0
	}
	if idx > 100 {
		return 100
	}
	return idx
}

func normalizeTunnelTargets(request TunnelApplyRequest) ([]TunnelTarget, string, error) {
	strategy := strings.ToLower(strings.TrimSpace(request.Strategy))
	if len(request.Targets) == 0 {
		if strategy != "" && strategy != TunnelStrategySingle {
			return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_strategy", "strategy requires targets")
		}
		return nil, TunnelStrategySingle, nil
	}
	if len(request.Targets) > maxTunnelTargets {
		return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_targets", "too many targets")
	}
	if strategy == "" {
		if len(request.Targets) == 1 {
			strategy = TunnelStrategySingle
		} else {
			strategy = TunnelStrategyFailover
		}
	}
	switch strategy {
	case TunnelStrategySingle, TunnelStrategyFailover, TunnelStrategyRoundRobin, TunnelStrategyLowestLatency:
	default:
		return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_strategy", "unsupported tunnel strategy")
	}
	if strategy == TunnelStrategySingle && len(request.Targets) != 1 {
		return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_strategy", "single strategy requires one target")
	}
	seen := map[string]bool{}
	targets := make([]TunnelTarget, 0, len(request.Targets))
	for i, t := range request.Targets {
		host, err := normalizeTargetHost(t.Host, "targets.host")
		if err != nil {
			return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_targets", err.Error())
		}
		if t.Port < 1 || t.Port > 65535 {
			return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_targets", "target port must be 1-65535")
		}
		key := net.JoinHostPort(host, strconv.Itoa(t.Port))
		if seen[key] {
			return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_targets", "duplicate target")
		}
		seen[key] = true
		weight := t.Weight
		if weight <= 0 {
			weight = 1
		}
		if weight > 100 {
			return nil, "", tunnelErr(http.StatusUnprocessableEntity, "invalid_targets", "weight must be 1-100")
		}
		priority := t.Priority
		if priority == 0 {
			priority = i + 1
		}
		targets = append(targets, TunnelTarget{Host: host, Port: t.Port, Priority: priority, Weight: weight})
	}
	sort.SliceStable(targets, func(i, j int) bool { return targets[i].Priority < targets[j].Priority })
	return targets, strategy, nil
}

func (r TunnelResource) multiTarget() bool {
	return len(r.Targets) > 1 || (len(r.Targets) == 1 && r.Strategy != "" && r.Strategy != TunnelStrategySingle)
}

func (r TunnelResource) effectiveTargets() []TunnelTarget {
	if len(r.Targets) > 0 {
		return r.Targets
	}
	return []TunnelTarget{{Host: r.TargetIP, Port: r.TargetPort, Priority: 1, Weight: 1}}
}

func tunnelOutboundTag(resource TunnelResource, index int) string {
	return fmt.Sprintf("%s-out-%d", resource.Tag, index)
}
func tunnelBalancerTag(resource TunnelResource) string { return resource.Tag + "-lb" }

// tunnelLBConfig builds outbounds + balancer + rule for a multi-target resource.
// selected restricts the balancer selector (failover: one tag; round_robin: healthy tags).
func tunnelLBConfig(resource TunnelResource, selected []int) (outbounds []map[string]interface{}, balancer, rule map[string]interface{}) {
	targets := resource.effectiveTargets()
	for i, t := range targets {
		redirectHost, redirectPort := t.Host, t.Port
		if resource.multiTarget() && resource.needsLocalRelay() && i < len(resource.LocalRelayPorts) && resource.LocalRelayPorts[i] > 0 {
			redirectHost = "127.0.0.1"
			redirectPort = resource.LocalRelayPorts[i]
		}
		// Weight via repeated outbounds is avoided; roundRobin weights are
		// expressed by the balancer strategy settings when supported.
		outbounds = append(outbounds, map[string]interface{}{
			"tag":      tunnelOutboundTag(resource, i),
			"protocol": "freedom",
			"settings": map[string]interface{}{"redirect": net.JoinHostPort(redirectHost, strconv.Itoa(redirectPort))},
		})
	}
	if len(selected) == 0 {
		for i := range targets {
			selected = append(selected, i)
		}
	}
	selector := make([]interface{}, 0, len(selected))
	for _, i := range selected {
		selector = append(selector, tunnelOutboundTag(resource, i))
	}
	strategyType := "roundRobin"
	if resource.Strategy == TunnelStrategyFailover || resource.Strategy == TunnelStrategyLowestLatency {
		// Selector is narrowed to the single chosen member by the health
		// checker, so roundRobin over one tag is exact priority failover or
		// lowest-latency selection with tolerance hysteresis.
		strategyType = "roundRobin"
	}
	balancer = map[string]interface{}{
		"tag":         tunnelBalancerTag(resource),
		"selector":    selector,
		"strategy":    map[string]interface{}{"type": strategyType},
		"fallbackTag": tunnelOutboundTag(resource, 0),
	}
	rule = map[string]interface{}{
		"type":        "field",
		"marktag":     resource.Tag,
		"inboundTag":  []interface{}{resource.Tag},
		"balancerTag": tunnelBalancerTag(resource),
	}
	return outbounds, balancer, rule
}

// burstObservatoryUnion builds one burstObservatory covering every LB
// resource; the top-level object is a singleton, so per-resource writes
// would clobber each other.
func burstObservatoryUnion(resources []TunnelResource) map[string]interface{} {
	seen := map[string]bool{}
	selector := []interface{}{}
	for _, r := range resources {
		prefix := r.Tag + "-out-"
		if !seen[prefix] {
			seen[prefix] = true
			selector = append(selector, prefix)
		}
	}
	sort.Slice(selector, func(i, j int) bool { return selector[i].(string) < selector[j].(string) })
	return map[string]interface{}{
		"subjectSelector": selector,
		"pingConfig": map[string]interface{}{
			"destination":   "http://127.0.0.1/",
			"interval":      "1s",
			"samplingCount": 2,
			"timeout":       "1s",
		},
	}
}

// --- health state machine (pure, unit-tested) ---

type targetHealthState struct {
	healthy      bool
	failStreak   int
	okStreak     int
	recoveredAt  time.Time // when it last became healthy again
	everHealthy  bool
	rttMs        float64 // EWMA raw handshake RTT in ms
	jitterMs     float64 // EWMA RTT jitter in ms
	ecmpFastMs   float64 // ECMP fast-band median RTT when active
	ecmpJitterMs float64 // ECMP P95-P50 tail jitter floor
	ring         [healthLossWindow]bool
	ringLen      int
	ringPos      int
}

func (s *targetHealthState) recordProbe(ok bool) {
	s.ring[s.ringPos] = ok
	s.ringPos = (s.ringPos + 1) % healthLossWindow
	if s.ringLen < healthLossWindow {
		s.ringLen++
	}
}

func (s *targetHealthState) lossPct() float64 {
	if s.ringLen == 0 {
		return 0
	}
	fails := 0
	for i := 0; i < s.ringLen; i++ {
		if !s.ring[i] {
			fails++
		}
	}
	return round2(float64(fails) / float64(s.ringLen) * 100.0)
}

func (s *targetHealthState) applyECMPMetrics(fastMedianMs, tailJitterMs float64) {
	if fastMedianMs > 0 {
		s.ecmpFastMs = round2(fastMedianMs)
	} else {
		s.ecmpFastMs = 0
	}
	if tailJitterMs > 0 {
		s.ecmpJitterMs = round2(tailJitterMs)
	} else {
		s.ecmpJitterMs = 0
	}
}

func (s *targetHealthState) effectiveRTTMs() float64 {
	if s.ecmpFastMs > 0 && (s.rttMs <= 0 || s.ecmpFastMs < s.rttMs) {
		return s.ecmpFastMs
	}
	return s.rttMs
}

func (s *targetHealthState) effectiveJitterMs() float64 {
	if s.ecmpJitterMs > s.jitterMs {
		return s.ecmpJitterMs
	}
	return s.jitterMs
}

func (s *targetHealthState) compositeCost() float64 {
	eff := s.effectiveRTTMs()
	if eff <= 0 {
		return 0
	}
	return ComputeEdgeCost(eff, s.effectiveJitterMs(), s.lossPct())
}

func (s *targetHealthState) observe(ok bool, now time.Time) (changed bool) {
	return s.observeWithRTT(ok, 0, now)
}

func (s *targetHealthState) observeWithRTT(ok bool, rttMs float64, now time.Time) (changed bool) {
	s.recordProbe(ok)
	if ok {
		if rttMs > 0 {
			if s.rttMs <= 0 {
				s.rttMs = round2(rttMs)
			} else {
				diff := math.Abs(rttMs - s.rttMs)
				if s.jitterMs <= 0 {
					s.jitterMs = round2(diff)
				} else {
					s.jitterMs = round2(s.jitterMs*0.75 + diff*0.25)
				}
				s.rttMs = round2(s.rttMs*0.6 + rttMs*0.4)
			}
		}
		s.okStreak++
		s.failStreak = 0
		if !s.healthy && s.okStreak >= healthOKThreshold {
			s.healthy = true
			if s.everHealthy {
				s.recoveredAt = now
			}
			s.everHealthy = true
			return true
		}
		if !s.everHealthy && s.okStreak >= 1 {
			s.healthy = true
			s.everHealthy = true
			return true
		}
		return false
	}
	s.failStreak++
	s.okStreak = 0
	if s.healthy && s.failStreak >= healthFailThreshold {
		s.healthy = false
		return true
	}
	if !s.everHealthy && s.failStreak >= healthFailThreshold {
		s.everHealthy = true // known-unhealthy
		return true
	}
	return false
}

// selectTargets returns indices the balancer selector should contain using the
// default latency hysteresis tolerance (15 ms) for lowest_latency strategy.
func selectTargets(strategy string, states []targetHealthState, current int, now time.Time) []int {
	return selectTargetsWithTolerance(strategy, states, current, defaultLatencyToleranceMs, now)
}

// selectTargetsWithTolerance returns indices the balancer selector should contain.
// failover: highest-priority healthy (respecting failback cooldown).
// round_robin: all healthy, or all when none healthy.
// lowest_latency: healthy member with lowest composite latency+stability cost;
// if current is healthy, switches ONLY when currentCost > bestCost + toleranceMs.
func selectTargetsWithTolerance(strategy string, states []targetHealthState, current int, toleranceMs int, now time.Time) []int {
	healthy := []int{}
	for i, s := range states {
		if s.healthy {
			healthy = append(healthy, i)
		}
	}
	if strategy == TunnelStrategyRoundRobin {
		if len(healthy) == 0 {
			all := make([]int, len(states))
			for i := range states {
				all[i] = i
			}
			return all
		}
		return healthy
	}
	if len(healthy) == 0 {
		return []int{0}
	}
	if strategy == TunnelStrategyLowestLatency {
		best := healthy[0]
		for _, idx := range healthy[1:] {
			candCost := states[idx].compositeCost()
			bestCost := states[best].compositeCost()
			if candCost > 0 && (bestCost <= 0 || candCost < bestCost) {
				best = idx
			}
		}
		if current >= 0 && current < len(states) && states[current].healthy {
			curCost := states[current].compositeCost()
			bestCost := states[best].compositeCost()
			if toleranceMs < 0 {
				toleranceMs = 0
			}
			if bestCost <= 0 || (curCost > 0 && curCost <= bestCost+float64(toleranceMs)) {
				return []int{current}
			}
		}
		return []int{best}
	}
	// failover
	best := healthy[0]
	if current >= 0 && current < len(states) && states[current].healthy && best < current {
		if now.Sub(states[best].recoveredAt) < healthFailbackCool && !states[best].recoveredAt.IsZero() {
			return []int{current}
		}
	}
	return []int{best}
}

// --- Guard health checker runtime ---

type tunnelHealthRuntime struct {
	cancel      context.CancelFunc
	states      []targetHealthState
	current     int
	applied     []int // selector last successfully pushed to the Agent
	preferIdx   int   // >= 0 when panel global DAG optimizer sets a TTL-bounded override
	preferUntil time.Time
	mu          sync.Mutex
}

var (
	healthMu       sync.Mutex
	healthRuntimes = map[string]*tunnelHealthRuntime{}
	// lbMu serializes routing read-merge-write cycles across resources.
	lbMu sync.Mutex
	// observatoryWritten tracks whether we own the top-level
	// burstObservatory, so removal only clears what we wrote.
	observatoryWritten bool
)

func sameSelection(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func normalizeSelection(resource TunnelResource, selected []int) []int {
	if len(selected) > 0 {
		return append([]int(nil), selected...)
	}
	all := make([]int, len(resource.effectiveTargets()))
	for i := range all {
		all[i] = i
	}
	return all
}

func probeTargetRTT(ctx context.Context, t TunnelTarget) (float64, bool) {
	d := net.Dialer{Timeout: healthProbeTimeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return 0, false
	}
	rttMs := float64(time.Since(start).Microseconds()) / 1000.0
	if rttMs < 0.01 {
		rttMs = 0.01
	}
	_ = conn.Close()
	return round2(rttMs), true
}

func dialTarget(ctx context.Context, t TunnelTarget) bool {
	_, ok := probeTargetRTT(ctx, t)
	return ok
}

func (g *Guard) startTunnelHealth(resource TunnelResource) {
	g.startTunnelHealthSeeded(resource, nil)
}

// startTunnelHealthSeeded starts probing; seed is the selector already live
// on the Agent (restart recovery), so an unchanged selection is not re-pushed.
func (g *Guard) startTunnelHealthSeeded(resource TunnelResource, seed []int) {
	if !resource.multiTarget() {
		return
	}
	g.stopTunnelHealth(resource.ResourceID)
	ctx, cancel := context.WithCancel(context.Background())
	rt := &tunnelHealthRuntime{cancel: cancel, states: make([]targetHealthState, len(resource.Targets)), current: 0, applied: normalizeSelection(resource, seed), preferIdx: -1}
	if len(seed) == 1 {
		rt.current = seed[0]
	}
	healthMu.Lock()
	healthRuntimes[resource.ResourceID] = rt
	healthMu.Unlock()
	go func() {
		ticker := time.NewTicker(healthProbeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				spStatus := g.sourcePortStatus(resource.ResourceID)
				rt.mu.Lock()
				for i, t := range resource.Targets {
					rttMs, ok := probeTargetRTT(ctx, t)
					rt.states[i].observeWithRTT(ok, rttMs, now)
					var fastMs, tailJitter float64
					if spStatus != nil && i < len(spStatus.Targets) {
						sp := spStatus.Targets[i]
						if (sp.EffectiveState == "active_band" || sp.EffectiveState == "active_percentile") && sp.Band.FastMedianMs > 0 {
							fastMs = sp.Band.FastMedianMs
						}
						if sp.Band.OverallP95Ms > sp.Band.OverallMedianMs && sp.Band.OverallMedianMs > 0 {
							tailJitter = round2((sp.Band.OverallP95Ms - sp.Band.OverallMedianMs) * 0.6)
						}
					}
					rt.states[i].applyECMPMetrics(fastMs, tailJitter)
				}
				var selected []int
				if rt.preferIdx >= 0 && rt.preferIdx < len(rt.states) && now.Before(rt.preferUntil) && rt.states[rt.preferIdx].healthy {
					selected = []int{rt.preferIdx}
				} else {
					if rt.preferIdx >= 0 && !now.Before(rt.preferUntil) {
						rt.preferIdx = -1
						rt.preferUntil = time.Time{}
					}
					selected = selectTargets(resource.Strategy, rt.states, rt.current, now)
				}
				if len(selected) == 1 {
					rt.current = selected[0]
				}
				// Health flips that do not change the selector (e.g. a
				// standby member flapping) must not touch the Agent.
				needPush := !sameSelection(selected, rt.applied)
				rt.mu.Unlock()
				if needPush {
					if err := g.applyTunnelLBSelection(context.Background(), resource, selected); err == nil {
						rt.mu.Lock()
						rt.applied = append([]int(nil), selected...)
						rt.mu.Unlock()
					}
					// On failure applied stays stale; next tick retries.
				}
			}
		}
	}()
}

// PreferTunnelTarget applies a fail-safe, TTL-bounded target preference pushed
// by the panel's global DAG optimal-path scheduler. If the preferred member
// fails local health probes or the TTL expires (e.g. panel offline), Guard
// immediately reverts to autonomous local failover / lowest_latency selection.
func (g *Guard) PreferTunnelTarget(ctx context.Context, req TunnelPreferRequest) error {
	req.ResourceID = strings.TrimSpace(req.ResourceID)
	if !validResourceID(req.ResourceID) {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_resource_id", "invalid resource_id")
	}
	resource, exists := g.tunnelSnapshot(req.ResourceID)
	if !exists || resource.State != TunnelStateActive {
		return tunnelErr(http.StatusNotFound, "not_found", "active tunnel resource not found")
	}
	if !resource.multiTarget() {
		return nil
	}
	healthMu.Lock()
	rt := healthRuntimes[req.ResourceID]
	healthMu.Unlock()
	if rt == nil {
		return nil
	}
	host := strings.TrimSpace(req.TargetHost)
	if host == "" && req.TargetPort == 0 {
		rt.mu.Lock()
		rt.preferIdx = -1
		rt.preferUntil = time.Time{}
		rt.mu.Unlock()
		return nil
	}
	normHost, err := normalizeTargetHost(host, "target_host")
	if err != nil {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_targets", err.Error())
	}
	matchIdx := -1
	for i, t := range resource.Targets {
		if strings.EqualFold(t.Host, normHost) && t.Port == req.TargetPort {
			matchIdx = i
			break
		}
	}
	if matchIdx < 0 {
		return tunnelErr(http.StatusNotFound, "target_not_found", "preferred target not in tunnel targets")
	}
	ttl := req.TTLSeconds
	if ttl <= 0 {
		ttl = defaultPreferTTLSeconds
	}
	if ttl < 15 {
		ttl = 15
	}
	if ttl > 300 {
		ttl = 300
	}
	now := time.Now().UTC()
	var needPush bool
	rt.mu.Lock()
	rt.preferIdx = matchIdx
	rt.preferUntil = now.Add(time.Duration(ttl) * time.Second)
	canPush := matchIdx < len(rt.states) && (rt.states[matchIdx].healthy || !rt.states[matchIdx].everHealthy)
	if canPush {
		rt.current = matchIdx
		needPush = !sameSelection([]int{matchIdx}, rt.applied)
	}
	rt.mu.Unlock()
	if needPush {
		if err := g.applyTunnelLBSelection(ctx, resource, []int{matchIdx}); err != nil {
			return err
		}
		rt.mu.Lock()
		rt.applied = []int{matchIdx}
		rt.mu.Unlock()
	}
	return nil
}

func (g *Guard) stopTunnelHealth(resourceID string) {
	healthMu.Lock()
	rt := healthRuntimes[resourceID]
	delete(healthRuntimes, resourceID)
	healthMu.Unlock()
	if rt != nil {
		rt.cancel()
	}
}

func tunnelTargetHealth(resource TunnelResource) []TunnelTargetHealth {
	targets := resource.effectiveTargets()
	out := make([]TunnelTargetHealth, len(targets))
	healthMu.Lock()
	rt := healthRuntimes[resource.ResourceID]
	healthMu.Unlock()
	for i, t := range targets {
		h := TunnelTargetHealth{Host: t.Host, Port: t.Port, Priority: t.Priority, Healthy: true}
		if rt != nil {
			rt.mu.Lock()
			if i < len(rt.states) {
				st := &rt.states[i]
				h.Healthy = st.healthy
				effRTT := st.effectiveRTTMs()
				effJitter := st.effectiveJitterMs()
				loss := st.lossPct()
				h.LatencyMs = effRTT
				h.JitterMs = effJitter
				h.LossPct = loss
				h.ECMPFastMs = st.ecmpFastMs
				if effRTT > 0 {
					h.ScoreCost = ComputeEdgeCost(effRTT, effJitter, loss)
					h.QualityIndex = ComputeCompositeIndex(effRTT, effJitter, loss)
				}
			}
			h.Selected = rt.current == i
			rt.mu.Unlock()
		}
		out[i] = h
	}
	return out
}

// --- Agent config merge/apply ---

func (g *Guard) agentJSON(ctx context.Context, method, path string, payload interface{}) (map[string]interface{}, error) {
	raw, err := g.agentRequest(ctx, method, path, payload)
	if err != nil {
		return nil, err
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if success, _ := out["success"].(bool); !success {
		return nil, fmt.Errorf("agent %s %s not acknowledged", method, path)
	}
	return out, nil
}

func mergeRoutingLB(routing map[string]interface{}, resource TunnelResource, selected []int) map[string]interface{} {
	if routing == nil {
		routing = map[string]interface{}{}
	}
	_, balancer, rule := tunnelLBConfig(resource, selected)
	rules, _ := routing["rules"].([]interface{})
	kept := rules[:0]
	for _, r := range rules {
		if rm, ok := r.(map[string]interface{}); ok && rm["marktag"] == resource.Tag {
			continue
		}
		kept = append(kept, r)
	}
	routing["rules"] = append([]interface{}{rule}, kept...)
	balancers, _ := routing["balancers"].([]interface{})
	keptB := balancers[:0]
	for _, b := range balancers {
		if bm, ok := b.(map[string]interface{}); ok && bm["tag"] == tunnelBalancerTag(resource) {
			continue
		}
		keptB = append(keptB, b)
	}
	routing["balancers"] = append(keptB, balancer)
	return routing
}

func removeRoutingLB(routing map[string]interface{}, resource TunnelResource) map[string]interface{} {
	if routing == nil {
		return routing
	}
	if rules, ok := routing["rules"].([]interface{}); ok {
		kept := rules[:0]
		for _, r := range rules {
			if rm, ok := r.(map[string]interface{}); ok && rm["marktag"] == resource.Tag {
				continue
			}
			kept = append(kept, r)
		}
		routing["rules"] = kept
	}
	if balancers, ok := routing["balancers"].([]interface{}); ok {
		kept := balancers[:0]
		for _, b := range balancers {
			if bm, ok := b.(map[string]interface{}); ok && bm["tag"] == tunnelBalancerTag(resource) {
				continue
			}
			kept = append(kept, b)
		}
		routing["balancers"] = kept
	}
	return routing
}

// applyTunnelLBSelection hot-swaps routing (rules+balancers) via the
// Agent's set_hot action: Xray is not restarted and live connections stay
// up. set_hot rejects observatory fields, which are persisted separately.
func (g *Guard) applyTunnelLBSelection(ctx context.Context, resource TunnelResource, selected []int) error {
	lbMu.Lock()
	defer lbMu.Unlock()
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err != nil {
		return err
	}
	routing, _ := current["routing"].(map[string]interface{})
	routing = mergeRoutingLB(routing, resource, selected)
	_, err = g.agentJSON(ctx, http.MethodPost, "/api/child/routing", map[string]interface{}{
		"action":  "set_hot",
		"routing": routing,
	})
	return err
}

// lbResources returns active multi-target resources, optionally excluding one.
func (g *Guard) lbResources(excludeID string) []TunnelResource {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []TunnelResource
	for _, r := range g.tunnels {
		if r.ResourceID != excludeID && r.multiTarget() && r.State == TunnelStateActive {
			out = append(out, r)
		}
	}
	return out
}

// syncBurstObservatory persists the union observatory for all LB resources
// without restarting Xray (no_restart); it takes effect on next Xray start
// and is only a second signal behind Guard probing.
func (g *Guard) syncBurstObservatory(ctx context.Context, excludeID string, extra *TunnelResource) error {
	resources := g.lbResources(excludeID)
	if extra != nil {
		resources = append(resources, *extra)
	}
	lbMu.Lock()
	defer lbMu.Unlock()
	if len(resources) == 0 && !observatoryWritten {
		return nil
	}
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err != nil {
		return err
	}
	routing, _ := current["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
	}
	var observatory interface{}
	if len(resources) > 0 {
		observatory = burstObservatoryUnion(resources)
	}
	_, err = g.agentJSON(ctx, http.MethodPost, "/api/child/routing", map[string]interface{}{
		"action":           "set",
		"routing":          routing,
		"burstObservatory": observatory,
		"no_restart":       true,
	})
	if err == nil {
		observatoryWritten = len(resources) > 0
	}
	return err
}

// selectorFromRouting extracts the live balancer selector indices for a
// resource, or nil when absent (restart recovery seeding).
func selectorFromRouting(routing map[string]interface{}, resource TunnelResource) []int {
	balancers, _ := routing["balancers"].([]interface{})
	for _, b := range balancers {
		bm, ok := b.(map[string]interface{})
		if !ok || bm["tag"] != tunnelBalancerTag(resource) {
			continue
		}
		raw, _ := bm["selector"].([]interface{})
		var out []int
		for _, item := range raw {
			tag, _ := item.(string)
			for i := range resource.effectiveTargets() {
				if tag == tunnelOutboundTag(resource, i) {
					out = append(out, i)
				}
			}
		}
		if len(out) > 0 {
			sort.Ints(out)
			return out
		}
	}
	return nil
}

// restoreTunnelLBHealth restarts probing for persisted LB resources after a
// Guard restart, seeding from the selector already live on the Agent.
func (g *Guard) restoreTunnelLBHealth(ctx context.Context) {
	resources := g.lbResources("")
	if len(resources) == 0 {
		return
	}
	var routing map[string]interface{}
	if current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil); err == nil {
		routing, _ = current["routing"].(map[string]interface{})
	}
	for _, resource := range resources {
		seed := selectorFromRouting(routing, resource)
		if seed == nil {
			// Balancer missing on Agent: re-apply initial selection hot.
			initial := []int{0}
			if resource.Strategy == TunnelStrategyRoundRobin {
				initial = normalizeSelection(resource, nil)
			}
			if err := g.applyTunnelLBSelection(ctx, resource, initial); err == nil {
				seed = initial
			}
		}
		g.startTunnelHealthSeeded(resource, seed)
	}
	_ = g.syncBurstObservatory(ctx, "", nil)
}

func (g *Guard) applyTunnelLB(ctx context.Context, resource TunnelResource) error {
	if !resource.multiTarget() {
		return nil
	}
	outbounds, _, _ := tunnelLBConfig(resource, nil)
	for _, ob := range outbounds {
		if _, err := g.agentJSON(ctx, http.MethodPost, "/api/child/outbounds", map[string]interface{}{
			"action": "add", "outbound": ob,
		}); err != nil {
			return err
		}
	}
	initial := []int{0}
	if resource.Strategy == TunnelStrategyRoundRobin {
		initial = normalizeSelection(resource, nil)
	}
	if err := g.applyTunnelLBSelection(ctx, resource, initial); err != nil {
		return err
	}
	extra := resource
	_ = g.syncBurstObservatory(ctx, resource.ResourceID, &extra)
	g.startTunnelHealthSeeded(resource, initial)
	return nil
}

func (g *Guard) removeTunnelLB(ctx context.Context, resource TunnelResource) error {
	g.stopTunnelHealth(resource.ResourceID)
	if !resource.multiTarget() {
		return nil
	}
	lbMu.Lock()
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err == nil {
		routing, _ := current["routing"].(map[string]interface{})
		routing = removeRoutingLB(routing, resource)
		_, _ = g.agentJSON(ctx, http.MethodPost, "/api/child/routing", map[string]interface{}{
			"action": "set_hot", "routing": routing,
		})
	}
	lbMu.Unlock()
	_ = g.syncBurstObservatory(ctx, resource.ResourceID, nil)
	for i := range resource.Targets {
		_, _ = g.agentJSON(ctx, http.MethodPost, "/api/child/outbounds", map[string]interface{}{
			"action": "remove", "tag": tunnelOutboundTag(resource, i),
		})
	}
	return nil
}

func relayDirectMarktag(resource TunnelResource) string {
	return resource.Tag + "-ecmp-relay"
}

func routingHasPrivateBlock(routing map[string]interface{}) bool {
	rules, _ := routing["rules"].([]interface{})
	for _, raw := range rules {
		rm, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if ips, ok := rm["ip"].([]interface{}); ok {
			for _, v := range ips {
				s, _ := v.(string)
				if strings.Contains(strings.ToLower(s), "geoip:private") || strings.HasPrefix(s, "127.") {
					return true
				}
			}
		}
	}
	return false
}

// routingBlocksLoopbackForTag evaluates Xray routing rules in order to report
// whether a dokodemo-door inbound targeting 127.0.0.1:<local_relay_port> will
// hit a blackhole/blocked rule (e.g. geoip:private -> blocked) before any
// matching direct allow rule.
func routingBlocksLoopbackForTag(routing map[string]interface{}, tag string) (bool, string) {
	if routing == nil || strings.TrimSpace(tag) == "" {
		return false, ""
	}
	rules, _ := routing["rules"].([]interface{})
	for _, raw := range rules {
		rm, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		inboundMatched := true
		if rawInbounds, exists := rm["inboundTag"]; exists {
			inboundMatched = false
			if list, ok := rawInbounds.([]interface{}); ok {
				for _, item := range list {
					if s, _ := item.(string); s == tag {
						inboundMatched = true
						break
					}
				}
			}
		}
		if !inboundMatched {
			continue
		}
		ipMatched := true
		if rawIPs, exists := rm["ip"]; exists {
			ipMatched = false
			if list, ok := rawIPs.([]interface{}); ok {
				for _, item := range list {
					s := strings.ToLower(strings.TrimSpace(fmt.Sprint(item)))
					if s == "127.0.0.1" || s == "127.0.0.1/32" || strings.HasPrefix(s, "127.") || strings.Contains(s, "geoip:private") {
						ipMatched = true
						break
					}
				}
			}
		}
		if !ipMatched {
			continue
		}
		// Rule matches both tag and 127.0.0.1 (skip domain/protocol-only rules).
		if _, hasDomain := rm["domain"]; hasDomain {
			continue
		}
		if _, hasProto := rm["protocol"]; hasProto {
			continue
		}
		outbound := strings.ToLower(strings.TrimSpace(fmt.Sprint(rm["outboundTag"])))
		if outbound == "blocked" || outbound == "block" || outbound == "blackhole" {
			return true, "入口 Xray 路由拦截了回环中继（geoip:private -> blocked），请升级或重载守卫"
		}
		if outbound != "" {
			return false, ""
		}
	}
	return false, ""
}

// mergeRoutingRelayDirect ensures a single-target ECMP loopback dokodemo-door
// inbound (targeting 127.0.0.1:<local_relay_port>) is routed to the direct
// freedom outbound BEFORE any geoip:private -> blocked rule can reset it.
func mergeRoutingRelayDirect(routing map[string]interface{}, resource TunnelResource, directTag string) (map[string]interface{}, bool) {
	if routing == nil {
		routing = map[string]interface{}{}
	}
	if strings.TrimSpace(directTag) == "" {
		directTag = "direct"
	}
	mark := relayDirectMarktag(resource)
	rules, _ := routing["rules"].([]interface{})
	want := map[string]interface{}{
		"type":        "field",
		"marktag":     mark,
		"inboundTag":  []interface{}{resource.Tag},
		"ip":          []interface{}{"127.0.0.1/32"},
		"outboundTag": directTag,
	}
	wantJSON, _ := json.Marshal(want)
	if len(rules) > 0 {
		if firstJSON, err := json.Marshal(rules[0]); err == nil && string(firstJSON) == string(wantJSON) {
			// Verify no duplicate later entries.
			dup := false
			for _, raw := range rules[1:] {
				if rm, ok := raw.(map[string]interface{}); ok && rm["marktag"] == mark {
					dup = true
					break
				}
			}
			if !dup {
				return routing, false
			}
		}
	}
	kept := make([]interface{}, 0, len(rules))
	for _, raw := range rules {
		if rm, ok := raw.(map[string]interface{}); ok && rm["marktag"] == mark {
			continue
		}
		kept = append(kept, raw)
	}
	routing["rules"] = append([]interface{}{want}, kept...)
	return routing, true
}

func removeRoutingRelayDirect(routing map[string]interface{}, resource TunnelResource) (map[string]interface{}, bool) {
	if routing == nil {
		return routing, false
	}
	mark := relayDirectMarktag(resource)
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		return routing, false
	}
	kept := make([]interface{}, 0, len(rules))
	removed := false
	for _, raw := range rules {
		if rm, ok := raw.(map[string]interface{}); ok && rm["marktag"] == mark {
			removed = true
			continue
		}
		kept = append(kept, raw)
	}
	if removed {
		routing["rules"] = kept
	}
	return routing, removed
}

func (g *Guard) resolveDirectOutboundTag(ctx context.Context) string {
	out, err := g.agentJSON(ctx, http.MethodGet, "/api/child/outbounds", nil)
	if err != nil {
		return "direct"
	}
	items, _ := out["outbounds"].([]interface{})
	fallback := ""
	for _, raw := range items {
		ob, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		proto, _ := ob["protocol"].(string)
		tag, _ := ob["tag"].(string)
		if proto == "freedom" && tag != "" {
			if tag == "direct" {
				return "direct"
			}
			if fallback == "" {
				fallback = tag
			}
		}
	}
	if fallback != "" {
		return fallback
	}
	return "direct"
}

func (g *Guard) syncSingleTargetRelayRouting(ctx context.Context, resource TunnelResource) error {
	needRule := !resource.multiTarget() && resource.needsLocalRelay() && resource.LocalRelayPort > 0
	lbMu.Lock()
	defer lbMu.Unlock()
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err != nil {
		// Older Agents / minimal test stubs without /api/child/routing do not
		// expose a routing table to check; skip gracefully only on 404.
		if strings.Contains(err.Error(), "HTTP 404") {
			return nil
		}
		return err
	}
	routing, _ := current["routing"].(map[string]interface{})
	var changed bool
	if needRule {
		if !routingHasPrivateBlock(routing) {
			routing, changed = removeRoutingRelayDirect(routing, resource)
		} else {
			directTag := g.resolveDirectOutboundTag(ctx)
			routing, changed = mergeRoutingRelayDirect(routing, resource, directTag)
		}
	} else {
		routing, changed = removeRoutingRelayDirect(routing, resource)
	}
	if !changed {
		return nil
	}
	_, err = g.agentJSON(ctx, http.MethodPost, "/api/child/routing", map[string]interface{}{
		"action":  "set_hot",
		"routing": routing,
	})
	return err
}

func (g *Guard) checkSingleTargetLoopbackRoutable(ctx context.Context, resource TunnelResource) (bool, string) {
	if resource.multiTarget() || !resource.needsLocalRelay() || resource.LocalRelayPort <= 0 {
		return true, ""
	}
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err != nil {
		return true, ""
	}
	routing, _ := current["routing"].(map[string]interface{})
	blocked, reason := routingBlocksLoopbackForTag(routing, resource.Tag)
	return !blocked, reason
}

func (g *Guard) removeSingleTargetRelayRouting(ctx context.Context, resource TunnelResource) {
	lbMu.Lock()
	defer lbMu.Unlock()
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err != nil {
		return
	}
	routing, _ := current["routing"].(map[string]interface{})
	if updated, changed := removeRoutingRelayDirect(routing, resource); changed {
		_, _ = g.agentJSON(ctx, http.MethodPost, "/api/child/routing", map[string]interface{}{
			"action":  "set_hot",
			"routing": updated,
		})
	}
}
