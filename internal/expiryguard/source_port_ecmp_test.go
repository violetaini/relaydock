package expiryguard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestRand(seed int64) *rand.Rand {
	return rand.New(rand.NewSource(seed))
}

func TestAnalyzeSourcePortBands(t *testing.T) {
	// 1. Clear bimodal distribution (like ECMPilot's ~129ms vs ~141ms example).
	bimodal := []float64{
		128.1, 128.4, 128.7, 128.9, 129.0, 129.1, 129.2, 129.3, 129.4, 129.6, 129.8, 130.0,
		139.8, 140.1, 140.4, 140.7, 141.0, 141.1, 141.3, 141.5, 141.8, 142.0, 142.2, 142.5,
	}
	res := analyzeSourcePortBands(bimodal, []float64{129.0, 141.0})
	if !res.BandDetected {
		t.Fatalf("expected bimodal band detected, got %+v", res)
	}
	if res.BoundaryMs < 133 || res.BoundaryMs > 136 {
		t.Fatalf("expected boundary near 134.9ms, got %+v", res)
	}
	if res.FastSampleCount != 12 || res.SlowSampleCount != 12 {
		t.Fatalf("expected 12/12 split, got %+v", res)
	}

	// 2. Single outlier among dense fast samples MUST NOT trigger band detection.
	outlier := make([]float64, 0, 24)
	for i := 0; i < 23; i++ {
		outlier = append(outlier, 129.0+float64(i)*0.05)
	}
	outlier = append(outlier, 145.0)
	resOutlier := analyzeSourcePortBands(outlier, nil)
	if resOutlier.BandDetected {
		t.Fatalf("single outlier must not trigger band detection, got %+v", resOutlier)
	}

	// 3. Smooth continuous distribution MUST NOT trigger band detection.
	continuous := make([]float64, 0, 32)
	for i := 0; i < 32; i++ {
		continuous = append(continuous, 120.0+float64(i)*1.0)
	}
	resCont := analyzeSourcePortBands(continuous, nil)
	if resCont.BandDetected {
		t.Fatalf("smooth continuous distribution must not trigger band detection, got %+v", resCont)
	}

	// 4. Too few samples (< 16) MUST NOT trigger band detection.
	few := []float64{30, 30, 30, 30, 30, 30, 120, 120, 120, 120, 120, 120}
	if analyzeSourcePortBands(few, nil).BandDetected {
		t.Fatalf("fewer than 16 samples must not trigger band detection")
	}

	// 5. Low-latency regional link with tight 0.9ms split (13.3ms vs 14.2ms):
	//    standard stays conservative (flat), high sensitivity detects the split!
	lowLatencySplit := []float64{
		13.2, 13.25, 13.28, 13.3, 13.3, 13.32, 13.35, 13.35,
		14.12, 14.15, 14.18, 14.2, 14.2, 14.22, 14.25, 14.3,
	}
	if analyzeSourcePortBandsWithSensitivity(lowLatencySplit, nil, SourcePortECMPSensitivityStandard).BandDetected {
		t.Fatalf("standard sensitivity should ignore 0.9ms split")
	}
	resLow := analyzeSourcePortBandsWithSensitivity(lowLatencySplit, nil, SourcePortECMPSensitivityHigh)
	if !resLow.BandDetected {
		t.Fatalf("expected high sensitivity to detect low-latency 0.9ms split, got %+v", resLow)
	}
	if resLow.FastSampleCount != 8 || resLow.SlowSampleCount != 8 {
		t.Fatalf("expected 8/8 split for low-latency test, got %+v", resLow)
	}

	// 6. Ultra-low-latency tight 0.35ms split (13.3ms vs 13.65ms):
	//    high ignores it, ultra detects it!
	ultraSplit := []float64{
		13.26, 13.27, 13.28, 13.29, 13.30, 13.31, 13.32, 13.33,
		13.61, 13.62, 13.63, 13.64, 13.65, 13.66, 13.67, 13.68,
	}
	if analyzeSourcePortBandsWithSensitivity(ultraSplit, nil, SourcePortECMPSensitivityHigh).BandDetected {
		t.Fatalf("high sensitivity should ignore 0.35ms split")
	}
	resUltra := analyzeSourcePortBandsWithSensitivity(ultraSplit, nil, SourcePortECMPSensitivityUltra)
	if !resUltra.BandDetected {
		t.Fatalf("expected ultra sensitivity to detect 0.35ms split, got %+v", resUltra)
	}
}

func TestMergeRoutingRelayDirectBeforeGeoIPPrivate(t *testing.T) {
	res := TunnelResource{
		ResourceID: "rd_test_ecmp_relay",
		Tag:        "rd-tun-abcdef1234567890",
	}
	routing := map[string]interface{}{
		"rules": []interface{}{
			map[string]interface{}{"type": "field", "inboundTag": []interface{}{"api"}, "outboundTag": "api"},
			map[string]interface{}{"type": "field", "ip": []interface{}{"geoip:private"}, "outboundTag": "blocked"},
		},
	}
	if !routingHasPrivateBlock(routing) {
		t.Fatal("expected routingHasPrivateBlock to detect geoip:private rule")
	}
	updated, changed := mergeRoutingRelayDirect(routing, res, "direct")
	if !changed {
		t.Fatal("expected first mergeRoutingRelayDirect to report changed=true")
	}
	rules := updated["rules"].([]interface{})
	if len(rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(rules))
	}
	first := rules[0].(map[string]interface{})
	if first["marktag"] != relayDirectMarktag(res) || first["outboundTag"] != "direct" {
		t.Fatalf("expected ecmp relay direct rule at index 0, got %+v", first)
	}
	// Second call must be idempotent.
	if _, changed2 := mergeRoutingRelayDirect(updated, res, "direct"); changed2 {
		t.Fatal("expected second mergeRoutingRelayDirect to be idempotent")
	}
	// Removal must leave geoip:private rule intact.
	cleaned, removed := removeRoutingRelayDirect(updated, res)
	if !removed {
		t.Fatal("expected removeRoutingRelayDirect to report removed=true")
	}
	if len(cleaned["rules"].([]interface{})) != 2 || !routingHasPrivateBlock(cleaned) {
		t.Fatalf("expected original 2 rules intact after removal, got %+v", cleaned["rules"])
	}
}

func TestSharedSourcePortPoolRegistryDeduplicatesAndRefCounts(t *testing.T) {
	reg := newSharedSourcePortPoolRegistry()
	cfg, err := normalizeSourcePortECMPConfig(&SourcePortECMPConfig{
		Mode:          SourcePortECMPModeAuto,
		WarmupSamples: 16,
		CooldownSec:   1,
	})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	probeFn := func(_ context.Context, _ string, _ int) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	}
	k1, p1 := reg.Acquire("t1", "198.51.100.10", 443, cfg, probeFn, 0)
	k2, p2 := reg.Acquire("t2", "198.51.100.10", 443, cfg, probeFn, 0)
	if k1 != k2 || p1 != p2 {
		t.Fatalf("expected identical (host, port, cfg) to share the same pool instance")
	}
	k3, p3 := reg.Acquire("t3", "198.51.100.10", 8443, cfg, probeFn, 0)
	if k3 == k1 || p3 == p1 {
		t.Fatalf("expected different target port to get an independent pool for 5-tuple accuracy")
	}
	// Release one ref of shared pool -> still present in registry.
	reg.Release(k1, p1)
	reg.mu.Lock()
	refAfterOne := reg.pools[k1]
	reg.mu.Unlock()
	if refAfterOne == nil || refAfterOne.refs != 1 {
		t.Fatalf("expected shared pool to remain with refs=1, got %+v", refAfterOne)
	}
	reg.Release(k2, p2)
	reg.Release(k3, p3)
	reg.mu.Lock()
	remaining := len(reg.pools)
	reg.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected all pools released and stopped, remaining=%d", remaining)
	}
}

func TestApplyTunnelRollsBackOnLoopbackRoutingFailure(t *testing.T) {
	var mu sync.Mutex
	inbounds := map[string]map[string]interface{}{}
	removedTags := []string{}
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/child/inbounds":
			if r.Method == http.MethodGet {
				mu.Lock()
				list := make([]map[string]interface{}, 0, len(inbounds))
				for _, ib := range inbounds {
					list = append(list, ib)
				}
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "inbounds": list})
				return
			}
			var req map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			if req["action"] == "add" {
				ib := req["inbound"].(map[string]interface{})
				ib["_runtime_status"] = "running"
				ib["_source"] = "config"
				inbounds[ib["tag"].(string)] = ib
			} else if req["action"] == "remove" {
				tag := req["tag"].(string)
				delete(inbounds, tag)
				removedTags = append(removedTags, tag)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
		case "/api/child/routing":
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"success": true,
					"routing": map[string]interface{}{
						"rules": []interface{}{
							map[string]interface{}{"type": "field", "ip": []interface{}{"geoip:private"}, "outboundTag": "blocked"},
						},
					},
				})
				return
			}
			// Simulate set_hot failure so transactional rollback MUST fire!
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"error":"routing set_hot failed"}`))
		case "/api/child/outbounds":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "outbounds": []interface{}{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer agent.Close()

	statePath := filepath.Join(t.TempDir(), "state.json")
	guard, err := New(statePath, "secret-key-1234567890", "agent-token", agent.URL, agent.Client())
	if err != nil {
		t.Fatalf("New guard: %v", err)
	}
	defer guard.Close()
	guard.SetSourcePortRateDelay(0)
	guard.SetSourcePortProbe(func(_ context.Context, _ string, _ int) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})

	now := time.Now().UTC()
	_, _, err = guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID:     "rd_rollback_ecmp_01",
		Generation:     1,
		ListenPort:     24567,
		TargetIP:       "198.51.100.55",
		TargetPort:     443,
		Network:        tunnelNetworkTCPUDP,
		SourcePortECMP: &SourcePortECMPConfig{Mode: SourcePortECMPModeAuto},
		HardNotAfter:   now.Add(time.Hour),
		LeaseUntil:     now.Add(5 * time.Minute),
	})
	if err == nil {
		t.Fatal("expected ApplyTunnel to fail closed when loopback routing set_hot fails")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(inbounds) != 0 || len(removedTags) != 1 {
		t.Fatalf("expected transactional rollback to remove newly added inbound, inbounds=%d removed=%v", len(inbounds), removedTags)
	}
}

func TestSourcePortPoolAutoBimodalCooldownAndAcquire(t *testing.T) {
	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
	}

	// Even source ports hash to 35ms fast path, odd source ports hash to 115ms slow path.
	probeFn := func(_ context.Context, _ string, srcPort int) (time.Duration, error) {
		if srcPort == 0 {
			return 75 * time.Millisecond, nil
		}
		if srcPort%2 == 0 {
			return 35 * time.Millisecond, nil
		}
		return 115 * time.Millisecond, nil
	}

	cfg, err := normalizeSourcePortECMPConfig(&SourcePortECMPConfig{
		Mode:          SourcePortECMPModeAuto,
		PoolGoal:      16,
		WarmupSamples: 40,
		CooldownSec:   125,
	})
	if err != nil {
		t.Fatalf("normalizeSourcePortECMPConfig: %v", err)
	}
	pool := &sourcePortPool{
		targetID:        "path-0",
		host:            "198.51.100.10",
		port:            443,
		cfg:             cfg,
		probeFn:         probeFn,
		nowFn:           nowFn,
		rng:             newTestRand(42),
		entries:         make(map[int]*sourcePortEntry),
		cooldownUntil:   make(map[int]time.Time),
		retestCh:        make(chan struct{}, 1),
		ctx:             context.Background(),
		refreshInterval: time.Hour,
		rateLimitDelay:  0,
	}

	pool.runRound(true)
	st := pool.Status()
	if st.EffectiveState != "active_band" || !st.Band.BandDetected {
		t.Fatalf("expected active_band after bimodal warmup, got %+v", st)
	}
	if st.CoolingPorts == 0 || st.ReadyPorts != 0 {
		t.Fatalf("all newly probed ports should start in 125s cooldown, got ready=%d cooling=%d", st.ReadyPorts, st.CoolingPorts)
	}

	// During cooldown, AcquirePort MUST immediately fall back to 0 without blocking.
	if got := pool.AcquirePort(); got != 0 {
		t.Fatalf("expected 0 during cooldown, got %d", got)
	}
	if pool.Status().FallbackEmpty != 1 {
		t.Fatalf("expected FallbackEmpty=1 during cooldown, got %d", pool.Status().FallbackEmpty)
	}

	// Advance clock past 125s cooldown -> fast even ports become ready!
	advance(126 * time.Second)
	st = pool.Status()
	if st.ReadyPorts == 0 {
		t.Fatalf("expected ready ports after cooldown cleared, got %+v", st)
	}

	p1 := pool.AcquirePort()
	if p1 < defaultSourcePortMin || p1 > defaultSourcePortMax || p1%2 != 0 {
		t.Fatalf("expected acquired port to be even fast-band port in [61000..65535], got %d", p1)
	}
	if pool.Status().InUsePorts != 1 {
		t.Fatalf("expected InUsePorts=1, got %d", pool.Status().InUsePorts)
	}

	// Releasing port places it back into cooldown (cannot be immediately re-acquired).
	pool.ReleasePort(p1, false)
	if pool.Status().InUsePorts != 0 {
		t.Fatalf("expected InUsePorts=0 after release")
	}
}

func TestSourcePortPoolAutoFlatPassthroughAndObserveMode(t *testing.T) {
	// Flat distribution -> auto mode stays passthrough_flat with zero fallback penalties.
	cfgAuto, _ := normalizeSourcePortECMPConfig(&SourcePortECMPConfig{
		Mode:          SourcePortECMPModeAuto,
		WarmupSamples: 24,
		CooldownSec:   10,
	})
	poolFlat := &sourcePortPool{
		targetID:      "flat",
		host:          "198.51.100.11",
		port:          443,
		cfg:           cfgAuto,
		probeFn:       func(_ context.Context, _ string, srcPort int) (time.Duration, error) { return time.Duration(40+(srcPort%2)) * time.Millisecond, nil },
		nowFn:         time.Now,
		rng:           newTestRand(7),
		entries:       make(map[int]*sourcePortEntry),
		cooldownUntil: make(map[int]time.Time),
		retestCh:      make(chan struct{}, 1),
		ctx:           context.Background(),
	}
	poolFlat.runRound(true)
	if st := poolFlat.Status(); st.EffectiveState != "passthrough_flat" || st.Band.BandDetected {
		t.Fatalf("expected passthrough_flat for flat target, got %+v", st)
	}
	if got := poolFlat.AcquirePort(); got != 0 || poolFlat.Status().FallbackEmpty != 0 {
		t.Fatalf("passthrough_flat must return 0 without incrementing fallback_empty, got port=%d fb=%d", got, poolFlat.Status().FallbackEmpty)
	}

	// Observe mode detects bimodal bands but NEVER overrides source ports.
	cfgObs, _ := normalizeSourcePortECMPConfig(&SourcePortECMPConfig{
		Mode:          SourcePortECMPModeObserve,
		WarmupSamples: 32,
		CooldownSec:   1,
	})
	fakeNow := time.Now().UTC()
	poolObs := &sourcePortPool{
		targetID: "obs",
		host:     "198.51.100.12",
		port:     443,
		cfg:      cfgObs,
		probeFn: func(_ context.Context, _ string, srcPort int) (time.Duration, error) {
			if srcPort%2 == 0 {
				return 30 * time.Millisecond, nil
			}
			return 120 * time.Millisecond, nil
		},
		nowFn:         func() time.Time { return fakeNow },
		rng:           newTestRand(9),
		entries:       make(map[int]*sourcePortEntry),
		cooldownUntil: make(map[int]time.Time),
		retestCh:      make(chan struct{}, 1),
		ctx:           context.Background(),
	}
	poolObs.runRound(true)
	fakeNow = fakeNow.Add(5 * time.Second)
	stObs := poolObs.Status()
	if stObs.EffectiveState != "observing" || !stObs.Band.BandDetected {
		t.Fatalf("observe mode should detect bands and report observing, got %+v", stObs)
	}
	if got := poolObs.AcquirePort(); got != 0 {
		t.Fatalf("observe mode must never issue source ports, got %d", got)
	}
}

func TestSourcePortPoolPercentileRetestAndDeferral(t *testing.T) {
	fakeNow := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	cfgPct, _ := normalizeSourcePortECMPConfig(&SourcePortECMPConfig{
		Mode:          SourcePortECMPModePercentile,
		WarmupSamples: 25,
		CooldownSec:   125,
	})
	poolPct := &sourcePortPool{
		targetID: "pct",
		host:     "198.51.100.13",
		port:     443,
		cfg:      cfgPct,
		probeFn: func(_ context.Context, _ string, srcPort int) (time.Duration, error) {
			if srcPort == 0 {
				return 45 * time.Millisecond, nil
			}
			// Smooth spread 20..69ms based on port mod 50.
			return time.Duration(20+(srcPort%50)) * time.Millisecond, nil
		},
		nowFn:         func() time.Time { return fakeNow },
		rng:           newTestRand(11),
		entries:       make(map[int]*sourcePortEntry),
		cooldownUntil: make(map[int]time.Time),
		retestCh:      make(chan struct{}, 1),
		ctx:           context.Background(),
	}
	poolPct.runRound(true)
	st1 := poolPct.Status()
	if st1.EffectiveState != "active_percentile" || st1.PendingRetest == 0 || st1.ReadyPorts != 0 {
		t.Fatalf("percentile warmup should stage top 20%% into pending_retest, got %+v", st1)
	}

	// Advance past cooldown -> retest round promotes confirmed fast candidates.
	fakeNow = fakeNow.Add(130 * time.Second)
	poolPct.runRound(false)
	fakeNow = fakeNow.Add(130 * time.Second)
	st2 := poolPct.Status()
	if st2.ReadyPorts == 0 {
		t.Fatalf("expected percentile candidates promoted after independent retest & cooldown, got %+v", st2)
	}

	// 3 consecutive probe failures must defer target.
	poolFail := &sourcePortPool{
		targetID:      "dead",
		host:          "198.51.100.14",
		port:          443,
		cfg:           cfgPct,
		probeFn:       func(_ context.Context, _ string, _ int) (time.Duration, error) { return 0, errors.New("connection refused") },
		nowFn:         func() time.Time { return fakeNow },
		rng:           newTestRand(13),
		entries:       make(map[int]*sourcePortEntry),
		cooldownUntil: make(map[int]time.Time),
		retestCh:      make(chan struct{}, 1),
		ctx:           context.Background(),
	}
	poolFail.runRound(true)
	stFail := poolFail.Status()
	if stFail.EffectiveState != "deferred" || stFail.DeferredUntil == nil {
		t.Fatalf("expected target deferred after 3 consecutive failures, got %+v", stFail)
	}
}

func TestGuardSinglePathSourcePortECMPEndToEnd(t *testing.T) {
	// Echo server that replies with the client's observed TCP source port!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, portStr, _ := net.SplitHostPort(conn.RemoteAddr().String())
				r := bufio.NewReader(conn)
				if _, err := r.ReadString('\n'); err == nil {
					_, _ = io.WriteString(conn, portStr+"\n")
				}
			}(c)
		}
	}()
	targetPort := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	inbounds := map[string]map[string]interface{}{}
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/child/inbounds":
			if r.Method == http.MethodGet {
				mu.Lock()
				list := make([]map[string]interface{}, 0, len(inbounds))
				for _, ib := range inbounds {
					list = append(list, ib)
				}
				mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "inbounds": list})
				return
			}
			var req map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			if req["action"] == "add" {
				ib := req["inbound"].(map[string]interface{})
				ib["_runtime_status"] = "running"
				ib["_source"] = "config"
				inbounds[ib["tag"].(string)] = ib
			} else if req["action"] == "remove" {
				delete(inbounds, req["tag"].(string))
			}
			mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
		default:
			writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "stats": map[string]interface{}{"inbound": map[string]interface{}{}}})
		}
	}))
	defer agentSrv.Close()

	statePath := filepath.Join(t.TempDir(), "state.json")
	guard, err := New(statePath, "secret-source-port-ecmp", "agent-token", agentSrv.URL, agentSrv.Client())
	if err != nil {
		t.Fatalf("New guard: %v", err)
	}
	defer guard.Close()

	// Fast bimodal probe mock: even ports 20ms, odd ports 120ms (instantaneous!).
	guard.SetSourcePortRateDelay(0)
	guard.SetSourcePortProbe(func(_ context.Context, _ string, srcPort int) (time.Duration, error) {
		if srcPort == 0 {
			return 70 * time.Millisecond, nil
		}
		if srcPort%2 == 0 {
			return 20 * time.Millisecond, nil
		}
		return 120 * time.Millisecond, nil
	})

	now := time.Now().UTC()
	res, _, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID: "rd_specmp_h0",
		Generation: 1,
		ListenPort: 23500,
		TargetIP:   "127.0.0.1",
		TargetPort: targetPort,
		Network:    tunnelNetworkTCPUDP,
		SourcePortECMP: &SourcePortECMPConfig{
			Mode:          SourcePortECMPModeAuto,
			PortMin:       61000,
			PortMax:       61200,
			PoolGoal:      8,
			WarmupSamples: 20,
			CooldownSec:   1,
		},
		HardNotAfter: now.Add(time.Hour),
		LeaseUntil:   now.Add(5 * time.Minute),
	})
	if err != nil || res.LocalRelayPort <= 0 {
		t.Fatalf("ApplyTunnel with source_port_ecmp failed: port=%d err=%v", res.LocalRelayPort, err)
	}

	// Wait for instant warmup + 1s cooldown to clear.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := guard.sourcePortStatus("rd_specmp_h0")
		if st != nil && len(st.Targets) == 1 && st.Targets[0].EffectiveState == "active_band" && st.Targets[0].ReadyPorts > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := guard.sourcePortStatus("rd_specmp_h0")
	if st == nil || len(st.Targets) != 1 || st.Targets[0].EffectiveState != "active_band" || st.Targets[0].ReadyPorts == 0 {
		t.Fatalf("expected active_band with ready ports, got %+v", st)
	}

	// Dial through the local relay -> observed peer source port MUST be an even port in [61000..61200]!
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", res.LocalRelayPort), time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	_, _ = io.WriteString(conn, "check\n")
	observedPortLine, err := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read observed port: %v", err)
	}
	observedPort, err := strconv.Atoi(strings.TrimSpace(observedPortLine))
	if err != nil {
		t.Fatalf("parse observed port %q: %v", observedPortLine, err)
	}
	if observedPort < 61000 || observedPort > 61200 || observedPort%2 != 0 {
		t.Fatalf("expected actual dialed TCP source port to be even in [61000..61200], got %d", observedPort)
	}

	// Verify TunnelStatus exposes SourcePortECMP telemetry.
	tStatus, err := guard.TunnelStatus(context.Background(), TunnelIdentityRequest{ResourceID: "rd_specmp_h0"})
	if err != nil || tStatus.SourcePortECMP == nil {
		t.Fatalf("unexpected TunnelStatus: sp=%+v err=%v", tStatus.SourcePortECMP, err)
	}

	// Turning SourcePortECMP off via generation 2 must stop the local relay and restore direct dokodemo-door.
	res2, _, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID:   "rd_specmp_h0",
		Generation:   2,
		ListenPort:   23500,
		TargetIP:     "127.0.0.1",
		TargetPort:   targetPort,
		Network:      tunnelNetworkTCPUDP,
		HardNotAfter: now.Add(time.Hour),
		LeaseUntil:   now.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("ApplyTunnel disable source_port_ecmp: %v", err)
	}
	if res2.SourcePortECMP != nil || guard.sourcePortStatus("rd_specmp_h0") != nil {
		t.Fatalf("expected source_port_ecmp stopped when disabled")
	}
}

func TestGuardLegacyTunnelRenewalWithDefaultAutoSourcePortECMP(t *testing.T) {
	var mu sync.Mutex
	inbounds := map[string]map[string]interface{}{}
	applyCalls := 0
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/child/inbounds":
			if r.Method == http.MethodGet {
				mu.Lock()
				list := make([]map[string]interface{}, 0, len(inbounds))
				for _, ib := range inbounds {
					list = append(list, ib)
				}
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "inbounds": list})
				return
			}
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["action"] == "add" {
				ib := body["inbound"].(map[string]interface{})
				ib["_runtime_status"] = "running"
				ib["_source"] = "config"
				mu.Lock()
				applyCalls++
				inbounds[ib["tag"].(string)] = ib
				mu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer agentSrv.Close()

	guard, err := New(filepath.Join(t.TempDir(), "state.json"), "secret", "tok", agentSrv.URL, agentSrv.Client())
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	defer guard.Close()

	now := time.Now().UTC()
	// 1. Deploy a pre-v0.6.167 style tunnel with SourcePortECMP == nil.
	res1, changed, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID:   "rd_legacy_renew01",
		Generation:   1,
		ListenPort:   23510,
		TargetIP:     "198.51.100.20",
		TargetPort:   443,
		Network:      tunnelNetworkTCPUDP,
		HardNotAfter: now.Add(time.Hour),
		LeaseUntil:   now.Add(4 * time.Minute),
	})
	if err != nil || !changed || res1.LocalRelayPort != 0 {
		t.Fatalf("initial legacy apply failed: changed=%v port=%d err=%v", changed, res1.LocalRelayPort, err)
	}

	// 2. Upgraded panel renews the same generation with default source_port_ecmp.mode="auto".
	// Must renew smoothly with ZERO 409 conflict and ZERO inbound restart / local relay creation.
	resRenew, changed, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID:     "rd_legacy_renew01",
		Generation:     1,
		ListenPort:     23510,
		TargetIP:       "198.51.100.20",
		TargetPort:     443,
		Network:        tunnelNetworkTCPUDP,
		SourcePortECMP: &SourcePortECMPConfig{Mode: SourcePortECMPModeAuto},
		HardNotAfter:   res1.HardNotAfter,
		LeaseUntil:     now.Add(8 * time.Minute),
	})
	if err != nil || !changed {
		t.Fatalf("legacy renewal with default auto mode must succeed seamlessly, got changed=%v err=%v", changed, err)
	}
	if resRenew.LocalRelayPort != 0 || resRenew.SourcePortECMP != nil {
		t.Fatalf("legacy renewal must keep live direct dokodemo-door untouched, got %+v", resRenew)
	}
	mu.Lock()
	calls := applyCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatalf("legacy renewal must not restart live inbound, got %d apply calls", calls)
	}

	// 3. Changing mode to percentile on the SAME generation must STILL fail closed with 409.
	if _, _, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID:     "rd_legacy_renew01",
		Generation:     1,
		ListenPort:     23510,
		TargetIP:       "198.51.100.20",
		TargetPort:     443,
		Network:        tunnelNetworkTCPUDP,
		SourcePortECMP: &SourcePortECMPConfig{Mode: SourcePortECMPModePercentile},
		HardNotAfter:   res1.HardNotAfter,
		LeaseUntil:     now.Add(9 * time.Minute),
	}); err == nil {
		t.Fatalf("expected non-default mode change on same generation to fail with generation_conflict")
	}
}

func TestGuardMultiTargetRoundRobinAndFailoverSourcePortECMP(t *testing.T) {
	startEcho := func() (net.Listener, int) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen echo: %v", err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, portStr, _ := net.SplitHostPort(conn.RemoteAddr().String())
					r := bufio.NewReader(conn)
					if _, err := r.ReadString('\n'); err == nil {
						_, _ = io.WriteString(conn, portStr+"\n")
					}
				}(c)
			}
		}()
		return ln, ln.Addr().(*net.TCPAddr).Port
	}
	lnA, portA := startEcho()
	defer lnA.Close()
	lnB, portB := startEcho()
	defer lnB.Close()

	var mu sync.Mutex
	inbounds := map[string]map[string]interface{}{}
	outbounds := map[string]map[string]interface{}{}
	routing := map[string]interface{}{}
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/child/inbounds":
			if r.Method == http.MethodGet {
				mu.Lock()
				list := make([]map[string]interface{}, 0, len(inbounds))
				for _, ib := range inbounds {
					list = append(list, ib)
				}
				mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "inbounds": list})
				return
			}
			var req map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			if req["action"] == "add" {
				ib := req["inbound"].(map[string]interface{})
				ib["_runtime_status"] = "running"
				ib["_source"] = "config"
				inbounds[ib["tag"].(string)] = ib
			} else if req["action"] == "remove" {
				delete(inbounds, req["tag"].(string))
			}
			mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
		case "/api/child/outbounds":
			var req map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			if req["action"] == "add" {
				ob := req["outbound"].(map[string]interface{})
				outbounds[ob["tag"].(string)] = ob
			} else if req["action"] == "remove" {
				delete(outbounds, req["tag"].(string))
			}
			mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
		case "/api/child/routing":
			if r.Method == http.MethodGet {
				mu.Lock()
				rCopy := routing
				mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "routing": rCopy})
				return
			}
			var req map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			if next, ok := req["routing"].(map[string]interface{}); ok {
				routing = next
			}
			mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
		default:
			writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "stats": map[string]interface{}{"inbound": map[string]interface{}{}}})
		}
	}))
	defer agentSrv.Close()

	guard, err := New(filepath.Join(t.TempDir(), "state.json"), "secret-multi-sp", "agent-tok", agentSrv.URL, agentSrv.Client())
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	defer guard.Close()

	guard.SetSourcePortRateDelay(0)
	guard.SetSourcePortProbe(func(_ context.Context, _ string, srcPort int) (time.Duration, error) {
		if srcPort == 0 {
			return 70 * time.Millisecond, nil
		}
		if srcPort%2 == 0 {
			return 18 * time.Millisecond, nil
		}
		return 115 * time.Millisecond, nil
	})

	dialCheck := func(relayPort int) int {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), time.Second)
		if err != nil {
			t.Fatalf("dial relay %d: %v", relayPort, err)
		}
		_, _ = io.WriteString(c, "ping\n")
		line, err := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if err != nil {
			t.Fatalf("read port: %v", err)
		}
		p, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil {
			t.Fatalf("parse port %q: %v", line, err)
		}
		return p
	}

	now := time.Now().UTC()
	for idx, strategy := range []string{TunnelStrategyRoundRobin, TunnelStrategyFailover} {
		resID := fmt.Sprintf("rd_mt_sp_%s", strategy)
		res, _, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
			ResourceID: resID,
			Generation: 1,
			ListenPort: 23600 + idx,
			Targets: []TunnelTarget{
				{Host: "127.0.0.1", Port: portA, Priority: 1, Weight: 1},
				{Host: "127.0.0.1", Port: portB, Priority: 2, Weight: 1},
			},
			Strategy: strategy,
			Network:  tunnelNetworkTCPUDP,
			SourcePortECMP: &SourcePortECMPConfig{
				Mode:          SourcePortECMPModeAuto,
				PortMin:       61000,
				PortMax:       61300,
				PoolGoal:      6,
				WarmupSamples: 20,
				CooldownSec:   1,
			},
			HardNotAfter: now.Add(time.Hour),
			LeaseUntil:   now.Add(5 * time.Minute),
		})
		if err != nil {
			t.Fatalf("%s ApplyTunnel failed: %v", strategy, err)
		}
		if len(res.LocalRelayPorts) != 2 || res.LocalRelayPorts[0] == 0 || res.LocalRelayPorts[1] == 0 || res.LocalRelayPorts[0] == res.LocalRelayPorts[1] {
			t.Fatalf("%s expected 2 distinct local relay ports, got %v", strategy, res.LocalRelayPorts)
		}

		// Verify freedom outbounds redirect to each member's local source-port relay!
		mu.Lock()
		ob0 := outbounds[tunnelOutboundTag(res, 0)]
		ob1 := outbounds[tunnelOutboundTag(res, 1)]
		mu.Unlock()
		if ob0 == nil || ob1 == nil {
			t.Fatalf("%s missing LB outbounds: ob0=%v ob1=%v", strategy, ob0, ob1)
		}
		want0 := fmt.Sprintf("127.0.0.1:%d", res.LocalRelayPorts[0])
		want1 := fmt.Sprintf("127.0.0.1:%d", res.LocalRelayPorts[1])
		if ob0["settings"].(map[string]interface{})["redirect"] != want0 || ob1["settings"].(map[string]interface{})["redirect"] != want1 {
			t.Fatalf("%s outbound redirects mismatch: ob0=%v ob1=%v want %s / %s", strategy, ob0["settings"], ob1["settings"], want0, want1)
		}

		// Wait for BOTH primary & secondary/peer targets to warm up active_band pools.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			st := guard.sourcePortStatus(resID)
			if st != nil && len(st.Targets) == 2 &&
				st.Targets[0].EffectiveState == "active_band" && st.Targets[0].ReadyPorts > 0 &&
				st.Targets[1].EffectiveState == "active_band" && st.Targets[1].ReadyPorts > 0 {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		tStatus, err := guard.TunnelStatus(context.Background(), TunnelIdentityRequest{ResourceID: resID})
		if err != nil || tStatus.SourcePortECMP == nil || len(tStatus.SourcePortECMP.Targets) != 2 {
			t.Fatalf("%s expected 2 SourcePortECMP targets in TunnelStatus, got %+v err=%v", strategy, tStatus.SourcePortECMP, err)
		}

		// Dial BOTH relays (simulating round_robin peer traffic AND pre/post-failover traffic!).
		for ti, lp := range res.LocalRelayPorts {
			gotPort := dialCheck(lp)
			if gotPort < 61000 || gotPort > 61300 || gotPort%2 != 0 {
				t.Fatalf("%s target[%d] expected fast even source port in [61000..61300], got %d", strategy, ti, gotPort)
			}
		}
	}

	// Legacy multi-target failover renewal with default mode="auto" must NOT 409.
	legRes, _, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID: "rd_legacy_failover",
		Generation: 1,
		ListenPort: 23620,
		Targets: []TunnelTarget{
			{Host: "127.0.0.1", Port: portA, Priority: 1, Weight: 1},
			{Host: "127.0.0.1", Port: portB, Priority: 2, Weight: 1},
		},
		Strategy:     TunnelStrategyFailover,
		Network:      tunnelNetworkTCPUDP,
		HardNotAfter: now.Add(time.Hour),
		LeaseUntil:   now.Add(4 * time.Minute),
	})
	if err != nil {
		t.Fatalf("legacy failover apply: %v", err)
	}
	if _, _, err := guard.ApplyTunnel(context.Background(), TunnelApplyRequest{
		ResourceID: "rd_legacy_failover",
		Generation: 1,
		ListenPort: 23620,
		Targets: []TunnelTarget{
			{Host: "127.0.0.1", Port: portA, Priority: 1, Weight: 1},
			{Host: "127.0.0.1", Port: portB, Priority: 2, Weight: 1},
		},
		Strategy:       TunnelStrategyFailover,
		Network:        tunnelNetworkTCPUDP,
		SourcePortECMP: &SourcePortECMPConfig{Mode: SourcePortECMPModeAuto},
		HardNotAfter:   legRes.HardNotAfter,
		LeaseUntil:     now.Add(8 * time.Minute),
	}); err != nil {
		t.Fatalf("legacy failover renewal with default auto mode must succeed without 409, got %v", err)
	}
}

