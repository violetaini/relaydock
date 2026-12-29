package handler

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/expiryguard"
	"github.com/violetaini/relaydock/internal/storage"
)

const (
	forwardingGlobalRouteInterval   = 25 * time.Second
	globalRoutePreferTTLSeconds     = 90
	globalRouteExitProbeCacheTTL    = 30 * time.Second
	globalRouteMinSwitchMarginCost  = 15.0
	globalRouteMinSwitchMarginRatio = 0.12
	globalRouteSwitchStreakNeeded   = 2
	globalRouteMaxRankedPaths       = 6
	globalRouteLoadFreeMBps         = 40.0
	globalRouteLoadPenaltyPerMBps   = 0.8
	globalRouteLoadPenaltyCap       = 40.0
	globalRouteFormulaDescription   = "综合指数 = 延迟(55%) + 稳定性(45%) · 边代价 = ECMP有效RTT + 1.5×抖动 + 80×丢包% + 负载惩罚"
)

type DAGNode struct {
	ServerID   int64
	Name       string
	Host       string
	ListenPort int
	ResourceID string
	Strategy   string
	IsTarget   bool
}

type dagEdgeKey struct {
	Layer int
	From  int
	To    int
}

type GlobalRouteEdge struct {
	RTTMs       float64
	JitterMs    float64
	LossPct     float64
	LoadPenalty float64
	EdgeCost    float64
	ECMPFastMs  float64
	Healthy     bool
	Selected    bool
}

type GlobalRoutePath struct {
	Key             string   `json:"key"`
	NodeNames       []string `json:"node_names"`
	ServerIDs       []int64  `json:"server_ids"`
	EntryServerID   int64    `json:"entry_server_id,omitempty"`
	TargetHost      string   `json:"target_host,omitempty"`
	TargetPort      int      `json:"target_port,omitempty"`
	TotalRTTMs      float64  `json:"total_rtt_ms"`
	TotalJitterMs   float64  `json:"total_jitter_ms"`
	TotalLossPct    float64  `json:"total_loss_pct"`
	TotalLoadCost   float64  `json:"total_load_cost,omitempty"`
	TotalCost       float64  `json:"total_cost"`
	QualityIndex    int      `json:"quality_index"`
	Healthy         bool     `json:"healthy"`
	Optimal         bool     `json:"optimal"`
	Active          bool     `json:"active"`
	ECMPAccelerated bool     `json:"ecmp_accelerated,omitempty"`
}

type GlobalRouteSnapshot struct {
	Enabled     bool              `json:"enabled"`
	MultiHop    bool              `json:"multi_hop"`
	Formula     string            `json:"formula"`
	EvaluatedAt time.Time         `json:"evaluated_at"`
	SelectedKey string            `json:"selected_key,omitempty"`
	OptimalKey  string            `json:"optimal_key,omitempty"`
	Paths       []GlobalRoutePath `json:"paths,omitempty"`
}

type forwardGlobalRouteState struct {
	CurrentByEntry  map[int64]string
	CandByEntry     map[int64]string
	StreakByEntry   map[int64]int
	LastSnapshot    *GlobalRouteSnapshot
	LastEvaluatedAt time.Time
}

type exitProbeCacheEntry struct {
	rttMs     float64
	healthy   bool
	checkedAt time.Time
}

func round2Float(v float64) float64 {
	return math.Round(v*100) / 100
}

func computeNodeLoadPenalty(srv *storage.RemoteServer) float64 {
	if srv == nil {
		return 0
	}
	totalBytesPerSec := float64(srv.CurrentUploadSpeed + srv.CurrentDownloadSpeed)
	if totalBytesPerSec <= 0 {
		return 0
	}
	mbps := totalBytesPerSec / (1024 * 1024)
	if mbps <= globalRouteLoadFreeMBps {
		return 0
	}
	penalty := (mbps - globalRouteLoadFreeMBps) * globalRouteLoadPenaltyPerMBps
	if penalty > globalRouteLoadPenaltyCap {
		penalty = globalRouteLoadPenaltyCap
	}
	return round2Float(penalty)
}

type dagSuffix struct {
	indices         []int // node index per layer from current layer to L-1
	totalRTT        float64
	totalJitter     float64
	totalLoss       float64
	totalLoad       float64
	totalCost       float64
	healthy         bool
	allSelected     bool
	ecmpAccelerated bool
}

func sortDAGSuffixes(list []dagSuffix) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].healthy != list[j].healthy {
			return list[i].healthy
		}
		if list[i].totalCost != list[j].totalCost {
			return list[i].totalCost < list[j].totalCost
		}
		return list[i].totalRTT < list[j].totalRTT
	})
}

// SolveLayeredDAG executes exact Reverse Dynamic Programming across a multi-hop
// Layered DAG to compute mathematically optimal global paths in O(K * M^2 * R)
// time instead of O(M^K) brute-force probing. Returns ranked full paths (per
// entry node merged and globally sorted) plus each entry node's optimal index
// chain so multi-entry tunnels each pick their own global optimum.
func SolveLayeredDAG(layers [][]DAGNode, edges map[dagEdgeKey]GlobalRouteEdge, maxRank int) ([]GlobalRoutePath, map[int][]int) {
	L := len(layers)
	if L < 2 {
		return nil, nil
	}
	if maxRank <= 0 {
		maxRank = globalRouteMaxRankedPaths
	}
	dp := make([][][]dagSuffix, L)
	// Base case: last layer (target or exit).
	dp[L-1] = make([][]dagSuffix, len(layers[L-1]))
	for i := range layers[L-1] {
		dp[L-1][i] = []dagSuffix{{
			indices:     []int{i},
			healthy:     true,
			allSelected: true,
		}}
	}

	// Reverse DP from layer L-2 back to layer 0.
	for layer := L - 2; layer >= 0; layer-- {
		dp[layer] = make([][]dagSuffix, len(layers[layer]))
		for u := range layers[layer] {
			candidates := make([]dagSuffix, 0, len(layers[layer+1])*maxRank)
			for v := range layers[layer+1] {
				edge, ok := edges[dagEdgeKey{Layer: layer, From: u, To: v}]
				if !ok {
					continue
				}
				for _, suf := range dp[layer+1][v] {
					pathIndices := make([]int, 0, len(suf.indices)+1)
					pathIndices = append(pathIndices, u)
					pathIndices = append(pathIndices, suf.indices...)
					edgeCost := edge.EdgeCost
					if edgeCost <= 0 && edge.RTTMs > 0 {
						edgeCost = expiryguard.ComputeEdgeCost(edge.RTTMs, edge.JitterMs, edge.LossPct) + edge.LoadPenalty
					}
					candidates = append(candidates, dagSuffix{
						indices:         pathIndices,
						totalRTT:        round2Float(edge.RTTMs + suf.totalRTT),
						totalJitter:     round2Float(edge.JitterMs + suf.totalJitter),
						totalLoss:       round2Float(edge.LossPct + suf.totalLoss),
						totalLoad:       round2Float(edge.LoadPenalty + suf.totalLoad),
						totalCost:       round2Float(edgeCost + suf.totalCost),
						healthy:         edge.Healthy && suf.healthy,
						allSelected:     edge.Selected && suf.allSelected,
						ecmpAccelerated: edge.ECMPFastMs > 0 || suf.ecmpAccelerated,
					})
				}
			}
			sortDAGSuffixes(candidates)
			if len(candidates) > maxRank {
				candidates = candidates[:maxRank]
			}
			dp[layer][u] = candidates
		}
	}

	bestByEntry := make(map[int][]int, len(layers[0]))
	allPaths := make([]GlobalRoutePath, 0, len(layers[0])*maxRank)
	for entryIdx := range layers[0] {
		cands := dp[0][entryIdx]
		if len(cands) == 0 {
			continue
		}
		bestByEntry[entryIdx] = append([]int(nil), cands[0].indices...)
		for rank, c := range cands {
			names := make([]string, 0, len(c.indices))
			serverIDs := make([]int64, 0, len(c.indices))
			keyParts := make([]string, 0, len(c.indices))
			var tgtHost string
			var tgtPort int
			for layer, nodeIdx := range c.indices {
				n := layers[layer][nodeIdx]
				if n.IsTarget {
					tgtHost = n.Host
					tgtPort = n.ListenPort
					continue
				}
				names = append(names, n.Name)
				serverIDs = append(serverIDs, n.ServerID)
				keyParts = append(keyParts, strconv.FormatInt(n.ServerID, 10))
			}
			qIdx := expiryguard.ComputeCompositeIndex(c.totalRTT, c.totalJitter, c.totalLoss)
			if !c.healthy {
				qIdx = 0
			}
			var entryServerID int64
			if len(serverIDs) > 0 {
				entryServerID = serverIDs[0]
			}
			allPaths = append(allPaths, GlobalRoutePath{
				Key:             strings.Join(keyParts, "->"),
				NodeNames:       names,
				ServerIDs:       serverIDs,
				EntryServerID:   entryServerID,
				TargetHost:      tgtHost,
				TargetPort:      tgtPort,
				TotalRTTMs:      c.totalRTT,
				TotalJitterMs:   c.totalJitter,
				TotalLossPct:    c.totalLoss,
				TotalLoadCost:   c.totalLoad,
				TotalCost:       c.totalCost,
				QualityIndex:    qIdx,
				Healthy:         c.healthy,
				Optimal:         rank == 0 && c.healthy,
				Active:          c.allSelected,
				ECMPAccelerated: c.ecmpAccelerated,
			})
		}
	}

	sort.SliceStable(allPaths, func(i, j int) bool {
		if allPaths[i].Healthy != allPaths[j].Healthy {
			return allPaths[i].Healthy
		}
		if allPaths[i].TotalCost != allPaths[j].TotalCost {
			return allPaths[i].TotalCost < allPaths[j].TotalCost
		}
		return allPaths[i].TotalRTTMs < allPaths[j].TotalRTTMs
	})
	if len(allPaths) > maxRank {
		allPaths = allPaths[:maxRank]
	}
	return allPaths, bestByEntry
}

// decideGlobalRouteSwitch applies hysteresis + consecutive-win streak guarding
// so global optimal routing never flaps on minor latency noise while still
// failing over immediately when the active path degrades or goes unhealthy.
func decideGlobalRouteSwitch(
	currentKey string,
	candKey string,
	candStreak int,
	entryPaths []GlobalRoutePath,
) (chosenKey string, nextCandKey string, nextStreak int, switched bool) {
	if len(entryPaths) == 0 {
		return currentKey, "", 0, false
	}
	optimal := entryPaths[0]
	if !optimal.Healthy {
		return currentKey, "", 0, false
	}
	if currentKey == "" {
		return optimal.Key, "", 0, true
	}
	if optimal.Key == currentKey {
		return currentKey, "", 0, false
	}
	var cur *GlobalRoutePath
	for i := range entryPaths {
		if entryPaths[i].Key == currentKey {
			cur = &entryPaths[i]
			break
		}
	}
	if cur == nil || !cur.Healthy {
		return optimal.Key, "", 0, true
	}
	margin := math.Max(globalRouteMinSwitchMarginCost, cur.TotalCost*globalRouteMinSwitchMarginRatio)
	if cur.TotalCost-optimal.TotalCost >= margin {
		if candKey == optimal.Key {
			candStreak++
		} else {
			candKey = optimal.Key
			candStreak = 1
		}
		if candStreak >= globalRouteSwitchStreakNeeded {
			return optimal.Key, "", 0, true
		}
		return currentKey, candKey, candStreak, false
	}
	return currentKey, "", 0, false
}

func forwardHasGlobalLowestLatency(f *storage.UserForwardRule) (eligible bool, multiHop bool) {
	if f == nil || len(f.Hops) < 2 {
		return false, false
	}
	byPos := make(map[int][]storage.UserForwardHop)
	for _, hop := range f.Hops {
		byPos[hop.Position] = append(byPos[hop.Position], hop)
	}
	if len(byPos) < 2 {
		return false, false
	}
	hasLowestLatencyGroup := false
	totalChoices := 1
	for pos, members := range byPos {
		if pos > 0 && len(members) > 1 {
			totalChoices *= len(members)
			for _, m := range members {
				if strings.EqualFold(strings.TrimSpace(m.Strategy), expiryguard.TunnelStrategyLowestLatency) {
					hasLowestLatencyGroup = true
				}
			}
		}
	}
	return hasLowestLatencyGroup && totalChoices > 1, len(byPos) >= 3
}

func (h *ForwardingHandler) cachedExitProbe(ctx context.Context, serverID int64, host string, port int) (float64, bool) {
	if host == "" || port <= 0 {
		return 0, true
	}
	key := fmt.Sprintf("%d|%s:%d", serverID, strings.ToLower(host), port)
	now := time.Now().UTC()
	h.globalRouteMu.Lock()
	if h.exitProbeCache == nil {
		h.exitProbeCache = make(map[string]exitProbeCacheEntry)
	}
	if entry, ok := h.exitProbeCache[key]; ok && now.Sub(entry.checkedAt) < globalRouteExitProbeCacheTTL {
		h.globalRouteMu.Unlock()
		return entry.rttMs, entry.healthy
	}
	h.globalRouteMu.Unlock()

	if h.remoteManage == nil {
		return 0, true
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	lat, err := h.probeAgentLatency(probeCtx, serverID, host, port, 1500)
	healthy := err == nil
	if !healthy {
		lat = 0
	}
	h.globalRouteMu.Lock()
	h.exitProbeCache[key] = exitProbeCacheEntry{rttMs: round2Float(lat), healthy: healthy, checkedAt: now}
	h.globalRouteMu.Unlock()
	return round2Float(lat), healthy
}

func (h *ForwardingHandler) evaluateForwardGlobalRoute(
	ctx context.Context,
	f *storage.UserForwardRule,
	preloadedHealth map[string][]ForwardTargetHealth,
	pushOverrides bool,
) *GlobalRouteSnapshot {
	eligible, multiHop := forwardHasGlobalLowestLatency(f)
	if !eligible {
		return nil
	}
	reporter, hasReporter := h.deployer.(ForwardTunnelHealthReporter)
	if !hasReporter && len(preloadedHealth) == 0 {
		return nil
	}

	byPos := make(map[int][]storage.UserForwardHop)
	posList := make([]int, 0)
	for _, hop := range f.Hops {
		if _, exists := byPos[hop.Position]; !exists {
			posList = append(posList, hop.Position)
		}
		byPos[hop.Position] = append(byPos[hop.Position], hop)
	}
	sort.Ints(posList)

	serverMap := make(map[int64]*storage.RemoteServer)
	layers := make([][]DAGNode, 0, len(posList)+1)
	for _, pos := range posList {
		hops := byPos[pos]
		sort.SliceStable(hops, func(i, j int) bool { return hops[i].MemberIndex < hops[j].MemberIndex })
		layer := make([]DAGNode, 0, len(hops))
		for _, hop := range hops {
			srv, _ := h.repo.GetRemoteServer(ctx, hop.ServerID)
			if srv != nil {
				serverMap[hop.ServerID] = srv
			}
			name := strings.TrimSpace(hop.ServerName)
			if name == "" && srv != nil {
				name = strings.TrimSpace(srv.Name)
			}
			if name == "" {
				name = fmt.Sprintf("节点 #%d", hop.ServerID)
			}
			host := strings.TrimSpace(hop.ConnectHost)
			if host == "" && srv != nil {
				host = strings.TrimSpace(srv.IPAddress)
				if host == "" {
					host = strings.TrimSpace(srv.IPAddressV6)
				}
			}
			layer = append(layer, DAGNode{
				ServerID:   hop.ServerID,
				Name:       name,
				Host:       host,
				ListenPort: hop.ListenPort,
				ResourceID: hop.ResourceID,
				Strategy:   hop.Strategy,
			})
		}
		layers = append(layers, layer)
	}

	hasTargetLayer := strings.TrimSpace(f.TargetHost) != "" && f.TargetPort > 0
	if hasTargetLayer {
		layers = append(layers, []DAGNode{{
			Name:       strings.TrimSpace(f.TargetHost),
			Host:       strings.TrimSpace(f.TargetHost),
			ListenPort: f.TargetPort,
			IsTarget:   true,
		}})
	}

	edges := make(map[dagEdgeKey]GlobalRouteEdge)
	for p := 0; p < len(posList)-1; p++ {
		for uIdx, u := range layers[p] {
			var targetHealth []ForwardTargetHealth
			if preloadedHealth != nil {
				targetHealth = preloadedHealth[u.ResourceID]
			}
			if len(targetHealth) == 0 && hasReporter && u.ResourceID != "" {
				if fetched, err := reporter.TargetHealth(ctx, u.ServerID, u.ResourceID); err == nil {
					targetHealth = fetched
				}
			}
			byAddr := make(map[string]ForwardTargetHealth, len(targetHealth))
			for _, th := range targetHealth {
				byAddr[fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(th.Host)), th.Port)] = th
			}
			for vIdx, v := range layers[p+1] {
				loadPen := computeNodeLoadPenalty(serverMap[v.ServerID])
				addrKey := fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(v.Host)), v.ListenPort)
				if th, ok := byAddr[addrKey]; ok {
					cost := th.ScoreCost
					if cost <= 0 && th.LatencyMs > 0 {
						cost = expiryguard.ComputeEdgeCost(th.LatencyMs, th.JitterMs, th.LossPct)
					}
					edges[dagEdgeKey{Layer: p, From: uIdx, To: vIdx}] = GlobalRouteEdge{
						RTTMs:       th.LatencyMs,
						JitterMs:    th.JitterMs,
						LossPct:     th.LossPct,
						LoadPenalty: loadPen,
						EdgeCost:    round2Float(cost + loadPen),
						ECMPFastMs:  th.ECMPFastMs,
						Healthy:     th.Healthy,
						Selected:    th.Selected,
					}
				} else if len(layers[p+1]) == 1 {
					// Single-member next hop: Guard doesn't emit target_health; treat as healthy neutral link.
					edges[dagEdgeKey{Layer: p, From: uIdx, To: vIdx}] = GlobalRouteEdge{
						LoadPenalty: loadPen,
						EdgeCost:    loadPen,
						Healthy:     true,
						Selected:    true,
					}
				}
			}
		}
	}

	if hasTargetLayer {
		exitLayerIdx := len(posList) - 1
		for uIdx, exitNode := range layers[exitLayerIdx] {
			rtt, healthy := h.cachedExitProbe(ctx, exitNode.ServerID, f.TargetHost, f.TargetPort)
			edges[dagEdgeKey{Layer: exitLayerIdx, From: uIdx, To: 0}] = GlobalRouteEdge{
				RTTMs:    rtt,
				EdgeCost: expiryguard.ComputeEdgeCost(rtt, 0, 0),
				Healthy:  healthy,
				Selected: true,
			}
		}
	}

	paths, bestByEntry := SolveLayeredDAG(layers, edges, globalRouteMaxRankedPaths)
	if len(paths) == 0 {
		return nil
	}

	now := time.Now().UTC()
	snap := &GlobalRouteSnapshot{
		Enabled:     true,
		MultiHop:    multiHop,
		Formula:     globalRouteFormulaDescription,
		EvaluatedAt: now,
		OptimalKey:  paths[0].Key,
		Paths:       paths,
	}
	for _, p := range paths {
		if p.Active {
			snap.SelectedKey = p.Key
			break
		}
	}

	if pushOverrides {
		preferDeployer, canPrefer := h.deployer.(ForwardTunnelPreferDeployer)
		if canPrefer {
			h.applyGlobalRouteDecisions(ctx, f, layers, paths, bestByEntry, preferDeployer)
		}
	}

	h.globalRouteMu.Lock()
	if h.globalRouteStates == nil {
		h.globalRouteStates = make(map[int64]*forwardGlobalRouteState)
	}
	st := h.globalRouteStates[f.ID]
	if st == nil {
		st = &forwardGlobalRouteState{
			CurrentByEntry: make(map[int64]string),
			CandByEntry:    make(map[int64]string),
			StreakByEntry:  make(map[int64]int),
		}
		h.globalRouteStates[f.ID] = st
	}
	st.LastSnapshot = snap
	st.LastEvaluatedAt = now
	h.globalRouteMu.Unlock()

	return snap
}

func (h *ForwardingHandler) applyGlobalRouteDecisions(
	ctx context.Context,
	f *storage.UserForwardRule,
	layers [][]DAGNode,
	allPaths []GlobalRoutePath,
	bestByEntry map[int][]int,
	preferDeployer ForwardTunnelPreferDeployer,
) {
	// Only push global overrides when multi-hop (>= 3 server layers) or when
	// exit-to-target probing differentiates otherwise-tied last-hop choices.
	hopLayerCount := len(layers)
	if hopLayerCount > 0 && layers[hopLayerCount-1][0].IsTarget {
		hopLayerCount--
	}
	if hopLayerCount < 2 {
		return
	}

	h.globalRouteMu.Lock()
	if h.globalRouteStates == nil {
		h.globalRouteStates = make(map[int64]*forwardGlobalRouteState)
	}
	st := h.globalRouteStates[f.ID]
	if st == nil {
		st = &forwardGlobalRouteState{
			CurrentByEntry: make(map[int64]string),
			CandByEntry:    make(map[int64]string),
			StreakByEntry:  make(map[int64]int),
		}
		h.globalRouteStates[f.ID] = st
	}
	h.globalRouteMu.Unlock()

	for entryIdx, entryNode := range layers[0] {
		entryPaths := make([]GlobalRoutePath, 0, len(allPaths))
		for _, p := range allPaths {
			if p.EntryServerID == entryNode.ServerID {
				entryPaths = append(entryPaths, p)
			}
		}
		if len(entryPaths) == 0 {
			continue
		}
		h.globalRouteMu.Lock()
		curKey := st.CurrentByEntry[entryNode.ServerID]
		candKey := st.CandByEntry[entryNode.ServerID]
		streak := st.StreakByEntry[entryNode.ServerID]
		chosenKey, nextCand, nextStreak, _ := decideGlobalRouteSwitch(curKey, candKey, streak, entryPaths)
		st.CurrentByEntry[entryNode.ServerID] = chosenKey
		st.CandByEntry[entryNode.ServerID] = nextCand
		st.StreakByEntry[entryNode.ServerID] = nextStreak
		h.globalRouteMu.Unlock()

		// Find the chosen path's server ID sequence.
		var chosenServerIDs []int64
		for _, p := range entryPaths {
			if p.Key == chosenKey {
				chosenServerIDs = p.ServerIDs
				break
			}
		}
		if len(chosenServerIDs) == 0 {
			if bestIndices, ok := bestByEntry[entryIdx]; ok {
				for l := 0; l < hopLayerCount && l < len(bestIndices); l++ {
					chosenServerIDs = append(chosenServerIDs, layers[l][bestIndices[l]].ServerID)
				}
			}
		}
		if len(chosenServerIDs) < 2 {
			continue
		}

		// Push TTL-bounded preference on each hop whose next hop group uses lowest_latency.
		for l := 0; l < hopLayerCount-1 && l+1 < len(chosenServerIDs); l++ {
			nextLayer := layers[l+1]
			if len(nextLayer) <= 1 {
				continue
			}
			isLowestLatency := false
			for _, candidate := range nextLayer {
				if strings.EqualFold(strings.TrimSpace(candidate.Strategy), expiryguard.TunnelStrategyLowestLatency) {
					isLowestLatency = true
					break
				}
			}
			if !isLowestLatency {
				continue
			}
			var fromNode, toNode *DAGNode
			for i := range layers[l] {
				if layers[l][i].ServerID == chosenServerIDs[l] {
					fromNode = &layers[l][i]
					break
				}
			}
			for i := range nextLayer {
				if nextLayer[i].ServerID == chosenServerIDs[l+1] {
					toNode = &nextLayer[i]
					break
				}
			}
			if fromNode == nil || toNode == nil || fromNode.ResourceID == "" || toNode.Host == "" || toNode.ListenPort <= 0 {
				continue
			}
			_ = preferDeployer.PreferTarget(ctx, fromNode.ServerID, fromNode.ResourceID, toNode.Host, toNode.ListenPort, globalRoutePreferTTLSeconds)
		}
	}
}

func (h *ForwardingHandler) optimizeGlobalRoutes(ctx context.Context) {
	if h == nil || h.repo == nil || h.deployer == nil {
		return
	}
	if _, ok := h.deployer.(ForwardTunnelHealthReporter); !ok {
		return
	}
	forwards, err := h.repo.ListAdminForwards(ctx, "")
	if err != nil {
		return
	}
	for i := range forwards {
		f := &forwards[i]
		if f.DesiredState != storage.ForwardDesiredActive || f.ObservedState != storage.ForwardObservedActive {
			continue
		}
		if eligible, _ := forwardHasGlobalLowestLatency(f); !eligible {
			continue
		}
		evalCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		h.evaluateForwardGlobalRoute(evalCtx, f, nil, true)
		cancel()
	}
}
