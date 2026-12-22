package expiryguard

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	TunnelStrategySingle     = "single"
	TunnelStrategyFailover   = "failover"
	TunnelStrategyRoundRobin = "round_robin"

	healthProbeInterval = 500 * time.Millisecond
	healthProbeTimeout  = 800 * time.Millisecond
	healthFailThreshold = 2
	healthOKThreshold   = 2
	healthFailbackCool  = 5 * time.Second
	maxTunnelTargets    = 8
)

type TunnelTarget struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`
}

type TunnelTargetHealth struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Priority int    `json:"priority"`
	Healthy  bool   `json:"healthy"`
	Selected bool   `json:"selected,omitempty"`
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
	case TunnelStrategySingle, TunnelStrategyFailover, TunnelStrategyRoundRobin:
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
		// Weight via repeated outbounds is avoided; roundRobin weights are
		// expressed by the balancer strategy settings when supported.
		outbounds = append(outbounds, map[string]interface{}{
			"tag":      tunnelOutboundTag(resource, i),
			"protocol": "freedom",
			"settings": map[string]interface{}{"redirect": net.JoinHostPort(t.Host, strconv.Itoa(t.Port))},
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
	if resource.Strategy == TunnelStrategyFailover {
		// Selector is narrowed to the single chosen member by the health
		// checker, so roundRobin over one tag is exact priority failover.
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

func burstObservatoryFor(resource TunnelResource) map[string]interface{} {
	return map[string]interface{}{
		"subjectSelector": []interface{}{resource.Tag + "-out-"},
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
	healthy     bool
	failStreak  int
	okStreak    int
	recoveredAt time.Time // when it last became healthy again
	everHealthy bool
}

func (s *targetHealthState) observe(ok bool, now time.Time) (changed bool) {
	if ok {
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

// selectTargets returns indices the balancer selector should contain.
// failover: highest-priority healthy (respecting failback cooldown: a just
// recovered higher-priority member does not preempt until cooldown passes,
// unless current selection is unhealthy). All unhealthy -> primary (fallback).
// round_robin: all healthy, or all when none healthy.
func selectTargets(strategy string, states []targetHealthState, current int, now time.Time) []int {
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
	// failover
	if len(healthy) == 0 {
		return []int{0}
	}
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
	cancel  context.CancelFunc
	states  []targetHealthState
	current int
	mu      sync.Mutex
}

var (
	healthMu       sync.Mutex
	healthRuntimes = map[string]*tunnelHealthRuntime{}
)

func dialTarget(ctx context.Context, t TunnelTarget) bool {
	d := net.Dialer{Timeout: healthProbeTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (g *Guard) startTunnelHealth(resource TunnelResource) {
	if !resource.multiTarget() {
		return
	}
	g.stopTunnelHealth(resource.ResourceID)
	ctx, cancel := context.WithCancel(context.Background())
	rt := &tunnelHealthRuntime{cancel: cancel, states: make([]targetHealthState, len(resource.Targets)), current: 0}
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
				changed := false
				rt.mu.Lock()
				for i, t := range resource.Targets {
					if rt.states[i].observe(dialTarget(ctx, t), now) {
						changed = true
					}
				}
				selected := selectTargets(resource.Strategy, rt.states, rt.current, now)
				if len(selected) == 1 {
					if selected[0] != rt.current {
						changed = true
					}
					rt.current = selected[0]
				}
				rt.mu.Unlock()
				if changed {
					_ = g.applyTunnelLBSelection(context.Background(), resource, selected)
				}
			}
		}
	}()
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
				h.Healthy = rt.states[i].healthy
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

func (g *Guard) applyTunnelLBSelection(ctx context.Context, resource TunnelResource, selected []int) error {
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err != nil {
		return err
	}
	routing, _ := current["routing"].(map[string]interface{})
	routing = mergeRoutingLB(routing, resource, selected)
	_, err = g.agentJSON(ctx, http.MethodPost, "/api/child/routing", map[string]interface{}{
		"action":           "set",
		"routing":          routing,
		"burstObservatory": burstObservatoryFor(resource),
	})
	return err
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
		initial = nil
	}
	if err := g.applyTunnelLBSelection(ctx, resource, initial); err != nil {
		return err
	}
	g.startTunnelHealth(resource)
	return nil
}

func (g *Guard) removeTunnelLB(ctx context.Context, resource TunnelResource) error {
	g.stopTunnelHealth(resource.ResourceID)
	if !resource.multiTarget() {
		return nil
	}
	current, err := g.agentJSON(ctx, http.MethodGet, "/api/child/routing", nil)
	if err == nil {
		routing, _ := current["routing"].(map[string]interface{})
		routing = removeRoutingLB(routing, resource)
		_, _ = g.agentJSON(ctx, http.MethodPost, "/api/child/routing", map[string]interface{}{
			"action": "set", "routing": routing,
		})
	}
	for i := range resource.Targets {
		_, _ = g.agentJSON(ctx, http.MethodPost, "/api/child/outbounds", map[string]interface{}{
			"action": "remove", "tag": tunnelOutboundTag(resource, i),
		})
	}
	return nil
}
