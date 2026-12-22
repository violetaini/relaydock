package expiryguard

import (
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
