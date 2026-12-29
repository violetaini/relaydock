package handler

import (
	"testing"

	"github.com/violetaini/relaydock/internal/expiryguard"
)

func TestSolveLayeredDAGFindsGlobalOptimumOverGreedyTrap(t *testing.T) {
	// Reproduces user's exact 3-hop topology:
	// Layer 0: Oracle SJC
	// Layer 1: DDPS JP (0), BOIL HKT (1)
	// Layer 2: FAST-LINE TW (0), Bestvm TW (1)
	// Layer 3: Target
	layers := [][]DAGNode{
		{{ServerID: 1, Name: "Oracle SJC"}},
		{{ServerID: 2, Name: "DDPS JP", Strategy: "lowest_latency"}, {ServerID: 3, Name: "BOIL HKT", Strategy: "lowest_latency"}},
		{{ServerID: 4, Name: "FAST-LINE TW", Strategy: "lowest_latency"}, {ServerID: 5, Name: "Bestvm TW", Strategy: "lowest_latency"}},
		{{Name: "Target", Host: "103.122.189.115", ListenPort: 2133, IsTarget: true}},
	}
	edges := map[dagEdgeKey]GlobalRouteEdge{
		// SJC -> DDPS JP is faster locally (105ms) than SJC -> BOIL HKT (155ms)
		{Layer: 0, From: 0, To: 0}: {RTTMs: 105, JitterMs: 3, LossPct: 0, EdgeCost: expiryguard.ComputeEdgeCost(105, 3, 0), Healthy: true, Selected: true},
		{Layer: 0, From: 0, To: 1}: {RTTMs: 155, JitterMs: 2, LossPct: 0, EdgeCost: expiryguard.ComputeEdgeCost(155, 2, 0), Healthy: true},
		// DDPS JP -> TW is slow (300ms / 320ms), whereas BOIL HKT -> Bestvm TW is 100ms!
		{Layer: 1, From: 0, To: 0}: {RTTMs: 320, JitterMs: 10, LossPct: 0, EdgeCost: expiryguard.ComputeEdgeCost(320, 10, 0), Healthy: true},
		{Layer: 1, From: 0, To: 1}: {RTTMs: 300, JitterMs: 8, LossPct: 0, EdgeCost: expiryguard.ComputeEdgeCost(300, 8, 0), Healthy: true, Selected: true},
		{Layer: 1, From: 1, To: 0}: {RTTMs: 140, JitterMs: 4, LossPct: 0, EdgeCost: expiryguard.ComputeEdgeCost(140, 4, 0), Healthy: true},
		{Layer: 1, From: 1, To: 1}: {RTTMs: 100, JitterMs: 2, LossPct: 0, EdgeCost: expiryguard.ComputeEdgeCost(100, 2, 0), Healthy: true, Selected: true},
		// Exit -> Target
		{Layer: 2, From: 0, To: 0}: {RTTMs: 18, EdgeCost: 18, Healthy: true, Selected: true},
		{Layer: 2, From: 1, To: 0}: {RTTMs: 12, EdgeCost: 12, Healthy: true, Selected: true},
	}

	paths, bestByEntry := SolveLayeredDAG(layers, edges, 6)
	if len(paths) != 4 {
		t.Fatalf("expected 4 ranked paths, got %d", len(paths))
	}
	// Global optimum MUST be Oracle SJC -> BOIL HKT -> Bestvm TW (155+100+12 = 267ms), NOT greedy DDPS JP (417ms)!
	best := paths[0]
	if best.Key != "1->3->5" || !best.Optimal || !best.Healthy {
		t.Fatalf("expected global optimum 1->3->5 (BOIL HKT -> Bestvm TW), got %+v", best)
	}
	if best.TotalRTTMs != 267 {
		t.Fatalf("expected total RTT 267ms, got %.2f", best.TotalRTTMs)
	}
	if got := bestByEntry[0]; len(got) != 4 || got[1] != 1 || got[2] != 1 {
		t.Fatalf("unexpected bestByEntry[0]: %v", got)
	}

	// Now simulate evening-peak packet loss (5% loss) on BOIL HKT -> Bestvm TW:
	// BOIL HKT -> FAST-LINE TW (155+140+18 = 313ms, 0% loss) MUST beat lossy Bestvm TW!
	edges[dagEdgeKey{Layer: 1, From: 1, To: 1}] = GlobalRouteEdge{
		RTTMs: 100, JitterMs: 20, LossPct: 5,
		EdgeCost: expiryguard.ComputeEdgeCost(100, 20, 5),
		Healthy:  true,
	}
	pathsAfterLoss, _ := SolveLayeredDAG(layers, edges, 6)
	if pathsAfterLoss[0].Key != "1->3->4" {
		t.Fatalf("expected loss-free 1->3->4 (BOIL HKT -> FAST-LINE TW) to beat 5%%-loss path, got %+v", pathsAfterLoss[0])
	}
	if pathsAfterLoss[0].QualityIndex <= pathsAfterLoss[len(pathsAfterLoss)-1].QualityIndex {
		t.Fatalf("expected optimal quality index (%d) > worst (%d)", pathsAfterLoss[0].QualityIndex, pathsAfterLoss[len(pathsAfterLoss)-1].QualityIndex)
	}
}

func TestDecideGlobalRouteSwitchHysteresisAndFailover(t *testing.T) {
	// Small improvement (10ms on 200ms cost < 12% = 24ms) must NOT switch.
	smallDiff := []GlobalRoutePath{
		{Key: "1->3->5", TotalCost: 190, Healthy: true},
		{Key: "1->2->5", TotalCost: 200, Healthy: true},
	}
	chosen, cand, streak, switched := decideGlobalRouteSwitch("1->2->5", "", 0, smallDiff)
	if switched || chosen != "1->2->5" || streak != 0 || cand != "" {
		t.Fatalf("expected hysteresis hold, got chosen=%s cand=%s streak=%d switched=%v", chosen, cand, streak, switched)
	}

	// Real improvement (150ms advantage > 12%): requires 2 consecutive wins.
	bigDiff := []GlobalRoutePath{
		{Key: "1->3->5", TotalCost: 267, Healthy: true},
		{Key: "1->2->5", TotalCost: 417, Healthy: true},
	}
	chosen, cand, streak, switched = decideGlobalRouteSwitch("1->2->5", "", 0, bigDiff)
	if switched || chosen != "1->2->5" || cand != "1->3->5" || streak != 1 {
		t.Fatalf("expected streak=1 before switch, got chosen=%s cand=%s streak=%d switched=%v", chosen, cand, streak, switched)
	}
	chosen, cand, streak, switched = decideGlobalRouteSwitch("1->2->5", cand, streak, bigDiff)
	if !switched || chosen != "1->3->5" || streak != 0 {
		t.Fatalf("expected switch on 2nd consecutive win, got chosen=%s cand=%s streak=%d switched=%v", chosen, cand, streak, switched)
	}

	// Current path unhealthy: switches immediately (streak not needed).
	unhealthyCur := []GlobalRoutePath{
		{Key: "1->3->5", TotalCost: 267, Healthy: true},
		{Key: "1->2->5", TotalCost: 250, Healthy: false},
	}
	chosen, _, _, switched = decideGlobalRouteSwitch("1->2->5", "", 0, unhealthyCur)
	if !switched || chosen != "1->3->5" {
		t.Fatalf("expected immediate failover when current path unhealthy, got chosen=%s switched=%v", chosen, switched)
	}
}
