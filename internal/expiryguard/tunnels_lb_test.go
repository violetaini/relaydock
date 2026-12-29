package expiryguard

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestNormalizeTunnelTargetsLegacySingle(t *testing.T) {
	targets, strategy, err := normalizeTunnelTargets(TunnelApplyRequest{TargetIP: "1.2.3.4", TargetPort: 443})
	if err != nil || targets != nil || strategy != TunnelStrategySingle {
		t.Fatalf("legacy = %v %q %v", targets, strategy, err)
	}
}

func TestNormalizeTunnelTargetsSortsAndDefaults(t *testing.T) {
	targets, strategy, err := normalizeTunnelTargets(TunnelApplyRequest{
		Strategy: "failover",
		Targets:  []TunnelTarget{{Host: "10.0.0.2", Port: 567, Priority: 2}, {Host: "10.0.0.1", Port: 567, Priority: 1}},
	})
	if err != nil || strategy != TunnelStrategyFailover || targets[0].Host != "10.0.0.1" || targets[0].Weight != 1 {
		t.Fatalf("targets = %+v %q %v", targets, strategy, err)
	}
	if _, _, err := normalizeTunnelTargets(TunnelApplyRequest{Strategy: "bogus", Targets: targets}); err == nil {
		t.Fatal("bogus strategy accepted")
	}
	if _, _, err := normalizeTunnelTargets(TunnelApplyRequest{Targets: []TunnelTarget{{Host: "10.0.0.1", Port: 1}, {Host: "10.0.0.1", Port: 1}}}); err == nil {
		t.Fatal("duplicate target accepted")
	}
}

func TestTunnelLBConfigGeneration(t *testing.T) {
	resource := TunnelResource{Tag: "hop-x", Strategy: TunnelStrategyFailover, Targets: []TunnelTarget{
		{Host: "10.0.0.1", Port: 567, Priority: 1, Weight: 1},
		{Host: "10.0.0.2", Port: 567, Priority: 2, Weight: 1},
	}}
	outbounds, balancer, rule := tunnelLBConfig(resource, []int{1})
	if len(outbounds) != 2 || outbounds[1]["tag"] != "hop-x-out-1" {
		t.Fatalf("outbounds = %+v", outbounds)
	}
	selector := balancer["selector"].([]interface{})
	if len(selector) != 1 || selector[0] != "hop-x-out-1" || balancer["fallbackTag"] != "hop-x-out-0" {
		t.Fatalf("balancer = %+v", balancer)
	}
	if rule["balancerTag"] != "hop-x-lb" || rule["marktag"] != "hop-x" {
		t.Fatalf("rule = %+v", rule)
	}
	routing := mergeRoutingLB(map[string]interface{}{"rules": []interface{}{map[string]interface{}{"marktag": "other"}}}, resource, []int{0})
	if len(routing["rules"].([]interface{})) != 2 {
		t.Fatalf("merge clobbered existing rules: %+v", routing)
	}
	routing = removeRoutingLB(routing, resource)
	if len(routing["rules"].([]interface{})) != 1 || len(routing["balancers"].([]interface{})) != 0 {
		t.Fatalf("remove left residue: %+v", routing)
	}
}

func TestHealthStateMachineAndSelection(t *testing.T) {
	now := time.Now()
	states := []targetHealthState{{}, {}}
	states[0].observe(true, now)
	states[1].observe(true, now)
	if got := selectTargets(TunnelStrategyFailover, states, 0, now); len(got) != 1 || got[0] != 0 {
		t.Fatalf("initial select = %v", got)
	}
	// One failure does not flip; two do.
	states[0].observe(false, now)
	if !states[0].healthy {
		t.Fatal("single failure marked unhealthy")
	}
	states[0].observe(false, now)
	if states[0].healthy {
		t.Fatal("two failures still healthy")
	}
	if got := selectTargets(TunnelStrategyFailover, states, 0, now); got[0] != 1 {
		t.Fatalf("failover select = %v", got)
	}
	// Recovery needs two successes and cooldown before failback.
	states[0].observe(true, now)
	states[0].observe(true, now)
	if got := selectTargets(TunnelStrategyFailover, states, 1, now.Add(time.Second)); got[0] != 1 {
		t.Fatalf("failback during cooldown = %v", got)
	}
	if got := selectTargets(TunnelStrategyFailover, states, 1, now.Add(6*time.Second)); got[0] != 0 {
		t.Fatalf("failback after cooldown = %v", got)
	}
	// Round robin excludes unhealthy, all-unhealthy degrades to all.
	states[0].observe(false, now)
	states[0].observe(false, now)
	if got := selectTargets(TunnelStrategyRoundRobin, states, 0, now); len(got) != 1 || got[0] != 1 {
		t.Fatalf("rr select = %v", got)
	}
	states[1].observe(false, now)
	states[1].observe(false, now)
	if got := selectTargets(TunnelStrategyRoundRobin, states, 0, now); len(got) != 2 {
		t.Fatalf("rr all-unhealthy = %v", got)
	}
	if got := selectTargets(TunnelStrategyFailover, states, 1, now); got[0] != 0 {
		t.Fatalf("failover all-unhealthy fallback = %v", got)
	}
}

type recordingAgent struct {
	mu      sync.Mutex
	routing map[string]interface{}
	posts   []map[string]interface{}
}

func (a *recordingAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "routing": a.routing})
		return
	}
	var body map[string]interface{}
	_ = json.NewDecoder(r.Body).Decode(&body)
	a.posts = append(a.posts, body)
	if routing, ok := body["routing"].(map[string]interface{}); ok {
		a.routing = routing
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
}

func lbTestResource(id, tag string) TunnelResource {
	return TunnelResource{ResourceID: id, Tag: tag, State: TunnelStateActive, Strategy: TunnelStrategyFailover,
		Targets: []TunnelTarget{{Host: "127.0.0.1", Port: 1, Priority: 1, Weight: 1}, {Host: "127.0.0.1", Port: 2, Priority: 2, Weight: 1}}}
}

func TestApplySelectionUsesSetHot(t *testing.T) {
	agent := &recordingAgent{routing: map[string]interface{}{}}
	guard, _, _ := newTestGuard(t, agent)
	res := lbTestResource("r1", "hop-a")
	if err := guard.applyTunnelLBSelection(context.Background(), res, []int{1}); err != nil {
		t.Fatal(err)
	}
	if len(agent.posts) != 1 || agent.posts[0]["action"] != "set_hot" {
		t.Fatalf("posts = %+v", agent.posts)
	}
	if _, ok := agent.posts[0]["burstObservatory"]; ok {
		t.Fatal("set_hot must not carry observatory")
	}
}

func TestBurstObservatoryUnionAndSync(t *testing.T) {
	union := burstObservatoryUnion([]TunnelResource{lbTestResource("r1", "hop-a"), lbTestResource("r2", "hop-b"), lbTestResource("r1", "hop-a")})
	selector := union["subjectSelector"].([]interface{})
	if len(selector) != 2 || selector[0] != "hop-a-out-" || selector[1] != "hop-b-out-" {
		t.Fatalf("selector = %v", selector)
	}
	agent := &recordingAgent{routing: map[string]interface{}{}}
	guard, _, _ := newTestGuard(t, agent)
	guard.tunnels["r1"] = lbTestResource("r1", "hop-a")
	guard.tunnels["r2"] = lbTestResource("r2", "hop-b")
	if err := guard.syncBurstObservatory(context.Background(), "", nil); err != nil {
		t.Fatal(err)
	}
	post := agent.posts[len(agent.posts)-1]
	if post["action"] != "set" || post["no_restart"] != true {
		t.Fatalf("observatory post = %+v", post)
	}
	obs := post["burstObservatory"].(map[string]interface{})
	if len(obs["subjectSelector"].([]interface{})) != 2 {
		t.Fatalf("union not synced: %+v", obs)
	}
}

func TestRestoreSeedsFromLiveSelector(t *testing.T) {
	res := lbTestResource("r1", "hop-a")
	routing := mergeRoutingLB(map[string]interface{}{}, res, []int{1})
	if got := selectorFromRouting(routing, res); len(got) != 1 || got[0] != 1 {
		t.Fatalf("selector = %v", got)
	}
	agent := &recordingAgent{routing: routing}
	guard, _, _ := newTestGuard(t, agent)
	guard.tunnels["r1"] = res
	guard.restoreTunnelLBHealth(context.Background())
	defer guard.stopTunnelHealth("r1")
	healthMu.Lock()
	rt := healthRuntimes["r1"]
	healthMu.Unlock()
	if rt == nil {
		t.Fatal("health runtime not restored")
	}
	rt.mu.Lock()
	applied, current := rt.applied, rt.current
	rt.mu.Unlock()
	if len(applied) != 1 || applied[0] != 1 || current != 1 {
		t.Fatalf("seed applied=%v current=%d", applied, current)
	}
	// No set_hot re-push when selection already live (only observatory sync).
	for _, post := range agent.posts {
		if post["action"] == "set_hot" {
			t.Fatalf("unchanged selection re-pushed: %+v", agent.posts)
		}
	}
	if !sameSelection([]int{1}, []int{1}) || sameSelection([]int{0}, []int{1}) {
		t.Fatal("sameSelection broken")
	}
}

func TestSelectTargetsLowestLatencyHysteresis(t *testing.T) {
	now := time.Unix(2000, 0)
	states := []targetHealthState{
		{healthy: true, rttMs: 42.0},
		{healthy: true, rttMs: 14.0},
		{healthy: true, rttMs: 28.0},
	}
	// Initial choice from current=0 (42ms) vs best=1 (14ms): 42 > 14+15 -> switches to 1!
	if got := selectTargetsWithTolerance(TunnelStrategyLowestLatency, states, 0, 15, now); len(got) != 1 || got[0] != 1 {
		t.Fatalf("expected lowest latency switch to 1, got %v", got)
	}
	// Hysteresis: current=1 (20ms), member 0 improves to 10ms -> 20 <= 10+15 -> stays on 1 (no flap!).
	states[0].rttMs = 10.0
	states[1].rttMs = 20.0
	if got := selectTargetsWithTolerance(TunnelStrategyLowestLatency, states, 1, 15, now); len(got) != 1 || got[0] != 1 {
		t.Fatalf("expected hysteresis to keep current=1, got %v", got)
	}
	// Member 0 improves further to 4ms -> 20 > 4+15 -> switches to 0!
	states[0].rttMs = 4.0
	if got := selectTargetsWithTolerance(TunnelStrategyLowestLatency, states, 1, 15, now); len(got) != 1 || got[0] != 0 {
		t.Fatalf("expected switch to 0 beyond tolerance, got %v", got)
	}
	// If current=0 becomes unhealthy, immediately switch to lowest healthy (1 at 20ms vs 2 at 28ms).
	states[0].healthy = false
	if got := selectTargetsWithTolerance(TunnelStrategyLowestLatency, states, 0, 15, now); len(got) != 1 || got[0] != 1 {
		t.Fatalf("expected immediate failover to 1 when current unhealthy, got %v", got)
	}
}

func TestRoutingBlocksLoopbackForTag(t *testing.T) {
	tag := "rd-tun-deadbeef"
	blockedRouting := map[string]interface{}{
		"rules": []interface{}{
			map[string]interface{}{"type": "field", "inboundTag": []interface{}{"api"}, "outboundTag": "api"},
			map[string]interface{}{"type": "field", "ip": []interface{}{"geoip:private"}, "outboundTag": "blocked"},
		},
	}
	if blocked, _ := routingBlocksLoopbackForTag(blockedRouting, tag); !blocked {
		t.Fatal("expected geoip:private -> blocked to report loopback blocked")
	}
	allowedRouting := map[string]interface{}{
		"rules": []interface{}{
			map[string]interface{}{"type": "field", "inboundTag": []interface{}{tag}, "ip": []interface{}{"127.0.0.1/32"}, "outboundTag": "direct"},
			map[string]interface{}{"type": "field", "ip": []interface{}{"geoip:private"}, "outboundTag": "blocked"},
		},
	}
	if blocked, reason := routingBlocksLoopbackForTag(allowedRouting, tag); blocked {
		t.Fatalf("expected direct rule before geoip:private to allow loopback, got blocked=%v reason=%q", blocked, reason)
	}
}

func TestCompositeEdgeCostAndIndexPrefersStablePathOverLossyFastPath(t *testing.T) {
	// Clean 155ms path (0% loss, 4ms jitter) vs lossy 105ms path (5% loss, 20ms jitter).
	cleanCost := ComputeEdgeCost(155, 4, 0)
	lossyCost := ComputeEdgeCost(105, 20, 5)
	if !(cleanCost < lossyCost) {
		t.Fatalf("expected clean path cost (%.2f) < lossy path cost (%.2f)", cleanCost, lossyCost)
	}
	cleanIdx := ComputeCompositeIndex(155, 4, 0)
	lossyIdx := ComputeCompositeIndex(105, 20, 5)
	if !(cleanIdx > lossyIdx) {
		t.Fatalf("expected clean composite index (%d) > lossy composite index (%d)", cleanIdx, lossyIdx)
	}
	ultraCleanIdx := ComputeCompositeIndex(15, 1, 0)
	if ultraCleanIdx < 90 || ultraCleanIdx > 100 {
		t.Fatalf("expected ultra-clean 15ms/0%% path index in [90,100], got %d", ultraCleanIdx)
	}
}

func TestECMPFastBandSynergyDrivesLowestLatencySelection(t *testing.T) {
	now := time.Unix(3000, 0)
	var a, b targetHealthState
	// Member A: raw RTT 28ms, ECMP fast-band 12ms.
	a.observeWithRTT(true, 28, now)
	a.applyECMPMetrics(12, 0.5)
	// Member B: flat 20ms, no ECMP band.
	b.observeWithRTT(true, 20, now)
	b.applyECMPMetrics(0, 0.5)

	// Even with current=1 (B, 20ms), A's effective ECMP cost (~12.75) beats B (20.75)
	// by 8ms; with tolerance=5ms it switches to A (0).
	states := []targetHealthState{a, b}
	if got := selectTargetsWithTolerance(TunnelStrategyLowestLatency, states, 1, 5, now); len(got) != 1 || got[0] != 0 {
		t.Fatalf("expected ECMP fast-band member 0 (12ms) to beat flat member 1 (20ms), got %v", got)
	}
	// If member A starts suffering probe loss (1 failure out of 4 => 25% loss), B wins immediately!
	a.observeWithRTT(false, 0, now.Add(time.Second))
	states = []targetHealthState{a, b}
	if got := selectTargetsWithTolerance(TunnelStrategyLowestLatency, states, 0, 15, now.Add(time.Second)); len(got) != 1 || got[0] != 1 {
		t.Fatalf("expected lossy member 0 to lose to stable member 1, got %v", got)
	}
}

func TestPreferTunnelTargetPushesHotSelection(t *testing.T) {
	res := lbTestResource("r-prefer", "hop-pref")
	res.Strategy = TunnelStrategyLowestLatency
	agent := &recordingAgent{routing: map[string]interface{}{}}
	guard, _, _ := newTestGuard(t, agent)
	guard.tunnels[res.ResourceID] = res
	guard.startTunnelHealthSeeded(res, []int{0})
	defer guard.stopTunnelHealth(res.ResourceID)

	// Push preference for target 1 (203.0.113.2:39600).
	if err := guard.PreferTunnelTarget(context.Background(), TunnelPreferRequest{
		ResourceID: res.ResourceID,
		TargetHost: res.Targets[1].Host,
		TargetPort: res.Targets[1].Port,
		TTLSeconds: 60,
	}); err != nil {
		t.Fatalf("PreferTunnelTarget: %v", err)
	}
	healthMu.Lock()
	rt := healthRuntimes[res.ResourceID]
	healthMu.Unlock()
	rt.mu.Lock()
	gotCurrent, gotPrefer := rt.current, rt.preferIdx
	rt.mu.Unlock()
	if gotCurrent != 1 || gotPrefer != 1 {
		t.Fatalf("expected current=1 preferIdx=1, got current=%d prefer=%d", gotCurrent, gotPrefer)
	}
	foundHot := false
	for _, post := range agent.posts {
		if post["action"] == "set_hot" {
			foundHot = true
		}
	}
	if !foundHot {
		t.Fatalf("expected set_hot push on PreferTunnelTarget, posts=%+v", agent.posts)
	}
}
