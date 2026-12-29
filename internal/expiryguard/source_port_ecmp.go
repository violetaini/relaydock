package expiryguard

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	SourcePortECMPModeOff        = "off"
	SourcePortECMPModeObserve    = "observe"
	SourcePortECMPModeAuto       = "auto"
	SourcePortECMPModePercentile = "percentile"

	SourcePortECMPSensitivityStandard = "standard"
	SourcePortECMPSensitivityHigh     = "high"
	SourcePortECMPSensitivityUltra    = "ultra"

	defaultSourcePortMin          = 61000
	defaultSourcePortMax          = 65535
	defaultSourcePortPoolGoal     = 32
	maxSourcePortPoolGoal         = 128
	defaultSourcePortCooldownSec  = 125
	defaultSourcePortWarmupCount  = 48
	defaultSourcePortProbeTimeout = 2500 * time.Millisecond
	defaultSourcePortRefreshEvery = 15 * time.Minute
	sourcePortRatingTTL           = 60 * time.Minute
	sourcePortRatingRotateAge     = 45 * time.Minute
	sourcePortConsecFailDefer     = 3
	sourcePortDeferDuration       = 15 * time.Minute
	sourcePortMaxBaselineSamples  = 96
	sourcePortMinBandSamples      = 16
	sourcePortPercentileTopFrac   = 0.20
	sourcePortWarmupRatePerSec    = 4
	sourcePortRoutineRatePerSec   = 2
	sourcePortMaxInFlight         = 2
)

// SourcePortECMPConfig configures ECMP-aware TCP source-port selection on an
// egress/entry relay hop. Design principles follow ECMPilot's band-detection,
// cooldown isolation, observation mode, and zero-wait ordinary fallback.
type SourcePortECMPConfig struct {
	Mode          string `json:"mode"`                      // off, observe, auto, percentile
	Sensitivity   string `json:"sensitivity,omitempty"`     // standard (default), high
	PortMin       int    `json:"port_min,omitempty"`        // default 61000
	PortMax       int    `json:"port_max,omitempty"`        // default 65535
	PoolGoal      int    `json:"pool_goal,omitempty"`       // default 32 (8..128)
	CooldownSec   int    `json:"cooldown_sec,omitempty"`    // default 125 (0..600)
	WarmupSamples int    `json:"warmup_samples,omitempty"`  // default 48 (16..128)
	ProbeTimeout  int    `json:"probe_timeout_ms,omitempty"` // default 2500 (100..10000)
}

// SourcePortBandAnalysis summarizes the bimodal / band-gap test over clean
// random exploration and control RTT samples.
type SourcePortBandAnalysis struct {
	SampleCount     int     `json:"sample_count"`
	BandDetected    bool    `json:"band_detected"`
	BoundaryMs      float64 `json:"boundary_ms,omitempty"`
	FastMedianMs    float64 `json:"fast_median_ms,omitempty"`
	SlowMedianMs    float64 `json:"slow_median_ms,omitempty"`
	GapMs           float64 `json:"gap_ms,omitempty"`
	IQRMs           float64 `json:"iqr_ms,omitempty"`
	OverallMedianMs float64 `json:"overall_median_ms,omitempty"`
	OverallP95Ms    float64 `json:"overall_p95_ms,omitempty"`
	ControlMedianMs float64 `json:"control_median_ms,omitempty"`
	FastSampleCount int     `json:"fast_sample_count,omitempty"`
	SlowSampleCount int     `json:"slow_sample_count,omitempty"`
}

// SourcePortTargetStatus reports live port-pool and band metrics for one target.
type SourcePortTargetStatus struct {
	TargetID       string                 `json:"target_id"`
	Host           string                 `json:"host"`
	Port           int                    `json:"port"`
	Mode           string                 `json:"mode"`
	Sensitivity    string                 `json:"sensitivity,omitempty"`
	EffectiveState string                 `json:"effective_state"` // warming_up, observing, active_band, active_percentile, passthrough_flat, deferred
	ReadyPorts     int                    `json:"ready_ports"`
	CoolingPorts   int                    `json:"cooling_ports"`
	PendingRetest  int                    `json:"pending_retest"`
	InUsePorts     int                    `json:"in_use_ports"`
	PoolGoal       int                    `json:"pool_goal"`
	IssuedCount    int64                  `json:"issued_count"`
	FallbackEmpty  int64                  `json:"fallback_empty"`
	FallbackBind   int64                  `json:"fallback_bind"`
	ProbeFailed    int64                  `json:"probe_failed"`
	HitRatePercent float64                `json:"hit_rate_percent"`
	Band           SourcePortBandAnalysis `json:"band"`
	LastRoundAt    time.Time              `json:"last_round_at,omitempty"`
	DeferredUntil  *time.Time             `json:"deferred_until,omitempty"`
}

// SourcePortECMPStatus aggregates live status across all targets on a relay.
type SourcePortECMPStatus struct {
	Mode    string                   `json:"mode"`
	PortMin int                      `json:"port_min"`
	PortMax int                      `json:"port_max"`
	Targets []SourcePortTargetStatus `json:"targets"`
}

func validSourcePortECMPMode(mode string) bool {
	switch mode {
	case SourcePortECMPModeOff,
		SourcePortECMPModeObserve,
		SourcePortECMPModeAuto,
		SourcePortECMPModePercentile:
		return true
	default:
		return false
	}
}

func effectiveSourcePortSensitivity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", SourcePortECMPSensitivityStandard:
		return SourcePortECMPSensitivityStandard
	case SourcePortECMPSensitivityHigh:
		return SourcePortECMPSensitivityHigh
	case SourcePortECMPSensitivityUltra:
		return SourcePortECMPSensitivityUltra
	default:
		return ""
	}
}

func normalizeSourcePortECMPConfig(raw *SourcePortECMPConfig) (*SourcePortECMPConfig, error) {
	if raw == nil {
		return nil, nil
	}
	mode := strings.ToLower(strings.TrimSpace(raw.Mode))
	if mode == "" || mode == SourcePortECMPModeOff {
		return nil, nil
	}
	if !validSourcePortECMPMode(mode) {
		return nil, tunnelErr(http.StatusUnprocessableEntity, "invalid_source_port_ecmp_mode", "unsupported source_port_ecmp mode")
	}
	sensitivity := effectiveSourcePortSensitivity(raw.Sensitivity)
	if sensitivity == "" {
		return nil, tunnelErr(http.StatusUnprocessableEntity, "invalid_source_port_ecmp_sensitivity", "unsupported source_port_ecmp sensitivity")
	}
	portMin := raw.PortMin
	if portMin == 0 {
		portMin = defaultSourcePortMin
	}
	portMax := raw.PortMax
	if portMax == 0 {
		portMax = defaultSourcePortMax
	}
	if portMin < 1024 || portMax > 65535 || portMax-portMin < 64 {
		return nil, tunnelErr(http.StatusUnprocessableEntity, "invalid_source_port_range", "source_port_ecmp range must be within 1024-65535 with at least 65 ports")
	}
	poolGoal := raw.PoolGoal
	if poolGoal == 0 {
		poolGoal = defaultSourcePortPoolGoal
	}
	if poolGoal < 4 || poolGoal > maxSourcePortPoolGoal {
		return nil, tunnelErr(http.StatusUnprocessableEntity, "invalid_source_port_goal", fmt.Sprintf("pool_goal must be between 4 and %d", maxSourcePortPoolGoal))
	}
	cooldownSec := raw.CooldownSec
	if cooldownSec == 0 {
		cooldownSec = defaultSourcePortCooldownSec
	}
	if cooldownSec < 0 || cooldownSec > 600 {
		return nil, tunnelErr(http.StatusUnprocessableEntity, "invalid_source_port_cooldown", "cooldown_sec must be between 0 and 600")
	}
	warmup := raw.WarmupSamples
	if warmup == 0 {
		warmup = defaultSourcePortWarmupCount
	}
	if warmup < sourcePortMinBandSamples || warmup > 256 {
		return nil, tunnelErr(http.StatusUnprocessableEntity, "invalid_source_port_warmup", "warmup_samples must be between 16 and 256")
	}
	probeTimeout := raw.ProbeTimeout
	if probeTimeout == 0 {
		probeTimeout = int(defaultSourcePortProbeTimeout / time.Millisecond)
	}
	if probeTimeout < 100 || probeTimeout > 10000 {
		return nil, tunnelErr(http.StatusUnprocessableEntity, "invalid_source_port_timeout", "probe_timeout_ms must be between 100 and 10000")
	}
	return &SourcePortECMPConfig{
		Mode:          mode,
		Sensitivity:   sensitivity,
		PortMin:       portMin,
		PortMax:       portMax,
		PoolGoal:      poolGoal,
		CooldownSec:   cooldownSec,
		WarmupSamples: warmup,
		ProbeTimeout:  probeTimeout,
	}, nil
}

func cloneSourcePortECMPConfig(cfg *SourcePortECMPConfig) *SourcePortECMPConfig {
	if cfg == nil {
		return nil
	}
	copied := *cfg
	return &copied
}

func sameSourcePortECMPConfig(left, right *SourcePortECMPConfig) bool {
	if left == nil && right == nil {
		return true
	}
	if left == nil || right == nil {
		return false
	}
	l := *left
	r := *right
	l.Sensitivity = effectiveSourcePortSensitivity(l.Sensitivity)
	r.Sensitivity = effectiveSourcePortSensitivity(r.Sensitivity)
	return l == r
}

// analyzeSourcePortBands implements the bimodal gap test using the standard
// (conservative) sensitivity profile.
func analyzeSourcePortBands(samples []float64, controlSamples []float64) SourcePortBandAnalysis {
	return analyzeSourcePortBandsWithSensitivity(samples, controlSamples, SourcePortECMPSensitivityStandard)
}

// analyzeSourcePortBandsWithSensitivity evaluates whether clean RTT samples
// split into distinct fast/slow ECMP latency bands:
//   - standard: g >= max(1.0ms, 0.30 * IQR)   AND  d >= max(2.0ms, 0.05 * median)   AND  g >= 0.28 * d
//   - high:     g >= max(0.4ms, 0.30 * IQR)   AND  d >= max(0.8ms, 0.03 * median)   AND  g >= 0.28 * d
//   - ultra:    g >= max(0.15ms, 0.20 * IQR)  AND  d >= max(0.3ms, 0.015 * median)  AND  g >= 0.20 * d
func analyzeSourcePortBandsWithSensitivity(samples []float64, controlSamples []float64, sensitivity string) SourcePortBandAnalysis {
	out := SourcePortBandAnalysis{
		SampleCount: len(samples),
	}
	if len(controlSamples) > 0 {
		out.ControlMedianMs = round2(sliceMedian(controlSamples))
	}
	if len(samples) == 0 {
		return out
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	n := len(sorted)
	out.OverallMedianMs = round2(sortedMedian(sorted))
	p95Idx := int(math.Ceil(float64(n)*0.95)) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= n {
		p95Idx = n - 1
	}
	out.OverallP95Ms = round2(sorted[p95Idx])

	if n < sourcePortMinBandSamples {
		return out
	}

	q1 := sorted[n/4]
	q3 := sorted[(3*n)/4]
	iqr := q3 - q1
	out.IQRMs = round2(iqr)

	minSide := n / 6
	if minSide < 4 {
		minSide = 4
	}
	if 2*minSide > n {
		return out
	}

	bestSplit := -1
	bestGap := -1.0
	for split := minSide; split <= n-minSide; split++ {
		gap := sorted[split] - sorted[split-1]
		if gap > bestGap {
			bestGap = gap
			bestSplit = split
		}
	}
	if bestSplit < 0 {
		return out
	}

	leftMed := sortedMedian(sorted[:bestSplit])
	rightMed := sortedMedian(sorted[bestSplit:])
	delta := rightMed - leftMed
	minGap := math.Max(1.0, 0.30*iqr)
	minDelta := math.Max(2.0, 0.05*out.OverallMedianMs)
	minGapRatio := 0.28
	switch effectiveSourcePortSensitivity(sensitivity) {
	case SourcePortECMPSensitivityHigh:
		minGap = math.Max(0.4, 0.30*iqr)
		minDelta = math.Max(0.8, 0.03*out.OverallMedianMs)
	case SourcePortECMPSensitivityUltra:
		minGap = math.Max(0.15, 0.20*iqr)
		minDelta = math.Max(0.3, 0.015*out.OverallMedianMs)
		minGapRatio = 0.20
	}

	out.GapMs = round2(bestGap)
	out.FastMedianMs = round2(leftMed)
	out.SlowMedianMs = round2(rightMed)
	out.FastSampleCount = bestSplit
	out.SlowSampleCount = n - bestSplit

	if bestGap >= minGap && delta >= minDelta && bestGap >= minGapRatio*delta {
		out.BandDetected = true
		out.BoundaryMs = round2((sorted[bestSplit-1] + sorted[bestSplit]) / 2.0)
	}
	return out
}

func sliceMedian(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	return sortedMedian(sorted)
}

func sortedMedian(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2.0
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// globalSourcePortRegistry prevents two concurrent outbound TCP connections
// within the same expiryguard process from attempting to bind the exact same
// local source port at the same instant.
var globalSourcePortRegistry = struct {
	mu    sync.Mutex
	inUse map[int]struct{}
}{
	inUse: make(map[int]struct{}),
}

func claimGlobalSourcePort(port int) bool {
	globalSourcePortRegistry.mu.Lock()
	defer globalSourcePortRegistry.mu.Unlock()
	if _, busy := globalSourcePortRegistry.inUse[port]; busy {
		return false
	}
	globalSourcePortRegistry.inUse[port] = struct{}{}
	return true
}

func releaseGlobalSourcePort(port int) {
	globalSourcePortRegistry.mu.Lock()
	delete(globalSourcePortRegistry.inUse, port)
	globalSourcePortRegistry.mu.Unlock()
}

// sourcePortProbeSem bounds total concurrent TCP handshake probes across all
// pools in the expiry-guard process (Zero Core style 8-probe cap) so many
// forwards on one server never trigger a SYN burst.
var sourcePortProbeSem = make(chan struct{}, 8)

// SourcePortProbeFunc dials dstAddr using the requested local TCP source port
// (0 means ordinary OS ephemeral port for random control probes) and returns
// handshake RTT.
type SourcePortProbeFunc func(ctx context.Context, dstAddr string, srcPort int) (time.Duration, error)

func defaultSourcePortTCPProbe(ctx context.Context, dstAddr string, srcPort int) (time.Duration, error) {
	dialer := net.Dialer{}
	if srcPort > 0 {
		dialer.LocalAddr = &net.TCPAddr{Port: srcPort}
	}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", dstAddr)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(start)
	_ = conn.Close()
	return rtt, nil
}

type sourcePortEntry struct {
	port          int
	rttMs         float64
	qualifiedAt   time.Time
	expiresAt     time.Time
	coolUntil     time.Time
	inUse         bool
	needsRetest   bool
	retestPending bool
}

type sourcePortPool struct {
	mu              sync.Mutex
	targetID        string
	host            string
	port            int
	cfg             *SourcePortECMPConfig
	probeFn         SourcePortProbeFunc
	nowFn           func() time.Time
	rng             *rand.Rand
	baseline        []float64
	controls        []float64
	band            SourcePortBandAnalysis
	entries         map[int]*sourcePortEntry
	readyOrder      []int
	cooldownUntil   map[int]time.Time
	warmedUp        bool
	consecFailures  int
	deferredUntil   time.Time
	lastRoundAt     time.Time
	issuedCount     atomic.Int64
	fallbackEmpty   atomic.Int64
	fallbackBind    atomic.Int64
	probeFailed     atomic.Int64
	retestCh        chan struct{}
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	stopOnce        sync.Once
	refreshInterval time.Duration
	rateLimitDelay  time.Duration
}

func newSourcePortPool(
	targetID, host string,
	port int,
	cfg *SourcePortECMPConfig,
	probeFn SourcePortProbeFunc,
	nowFn func() time.Time,
	rateLimitDelay time.Duration,
) *sourcePortPool {
	if probeFn == nil {
		probeFn = defaultSourcePortTCPProbe
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if rateLimitDelay < 0 {
		rateLimitDelay = time.Second / sourcePortWarmupRatePerSec
	}
	ctx, cancel := context.WithCancel(context.Background())
	pool := &sourcePortPool{
		targetID:        targetID,
		host:            host,
		port:            port,
		cfg:             cloneSourcePortECMPConfig(cfg),
		probeFn:         probeFn,
		nowFn:           nowFn,
		rng:             rand.New(rand.NewSource(time.Now().UnixNano() ^ int64(port))),
		entries:         make(map[int]*sourcePortEntry),
		cooldownUntil:   make(map[int]time.Time),
		retestCh:        make(chan struct{}, 1),
		ctx:             ctx,
		cancel:          cancel,
		refreshInterval: defaultSourcePortRefreshEvery,
		rateLimitDelay:  rateLimitDelay,
	}
	pool.wg.Add(1)
	go pool.loop()
	return pool
}

func (p *sourcePortPool) dstAddr() string {
	return net.JoinHostPort(p.host, fmt.Sprintf("%d", p.port))
}

func (p *sourcePortPool) Stop() {
	p.stopOnce.Do(func() {
		p.cancel()
		p.wg.Wait()
		p.mu.Lock()
		for port, entry := range p.entries {
			if entry.inUse {
				entry.inUse = false
				releaseGlobalSourcePort(port)
			}
		}
		p.mu.Unlock()
	})
}

func (p *sourcePortPool) TriggerRetest() {
	p.mu.Lock()
	p.deferredUntil = time.Time{}
	p.consecFailures = 0
	p.mu.Unlock()
	select {
	case p.retestCh <- struct{}{}:
	default:
	}
}

func (p *sourcePortPool) UpdateConfig(cfg *SourcePortECMPConfig) {
	p.mu.Lock()
	p.cfg = cloneSourcePortECMPConfig(cfg)
	p.mu.Unlock()
	p.TriggerRetest()
}

// AcquirePort returns a ready preferred TCP source port if the pool is active
// and has an eligible, cooled-down, non-expired port. Returns 0 immediately
// without blocking if in observe/passthrough mode or if inventory is empty.
func (p *sourcePortPool) AcquirePort() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.nowFn().UTC()
	if p.cfg == nil || p.cfg.Mode == SourcePortECMPModeOff || p.cfg.Mode == SourcePortECMPModeObserve {
		return 0
	}
	if !p.warmedUp {
		p.fallbackEmpty.Add(1)
		return 0
	}
	if p.cfg.Mode == SourcePortECMPModeAuto && !p.band.BandDetected {
		// No bimodal latency split detected -> zero-overhead direct passthrough.
		return 0
	}

	// Scan up to 16 slots (ECMPilot bounded skip) for an immediately usable port.
	checked := 0
	for len(p.readyOrder) > 0 && checked < 16 {
		port := p.readyOrder[0]
		p.readyOrder = p.readyOrder[1:]
		checked++

		entry, ok := p.entries[port]
		if !ok || entry.inUse || entry.needsRetest || !now.Before(entry.expiresAt) || now.Before(entry.coolUntil) {
			continue
		}
		if !claimGlobalSourcePort(port) {
			// Put back at tail for another attempt later.
			p.readyOrder = append(p.readyOrder, port)
			continue
		}
		entry.inUse = true
		p.issuedCount.Add(1)
		// Trigger early replenishment if ready stock drops below 25% of goal.
		if p.countReadyLocked(now) < p.cfg.PoolGoal/4 {
			select {
			case p.retestCh <- struct{}{}:
			default:
			}
		}
		return port
	}

	p.fallbackEmpty.Add(1)
	select {
	case p.retestCh <- struct{}{}:
	default:
	}
	return 0
}

// ReleasePort returns an acquired port after the TCP connection completes (or
// failed to bind), placing it into the reuse cooldown window.
func (p *sourcePortPool) ReleasePort(port int, bindFailed bool) {
	if port <= 0 {
		return
	}
	releaseGlobalSourcePort(port)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.nowFn().UTC()
	cooldown := time.Duration(p.cfg.CooldownSec) * time.Second
	if bindFailed {
		p.fallbackBind.Add(1)
		delete(p.entries, port)
		p.cooldownUntil[port] = now.Add(cooldown)
		return
	}
	if entry, ok := p.entries[port]; ok {
		entry.inUse = false
		entry.coolUntil = now.Add(cooldown)
		p.cooldownUntil[port] = entry.coolUntil
		if now.Before(entry.expiresAt) && !entry.needsRetest {
			p.readyOrder = append(p.readyOrder, port)
		}
	} else {
		p.cooldownUntil[port] = now.Add(cooldown)
	}
}

func (p *sourcePortPool) countReadyLocked(now time.Time) int {
	ready := 0
	for _, entry := range p.entries {
		if !entry.inUse && !entry.needsRetest && now.Before(entry.expiresAt) && !now.Before(entry.coolUntil) {
			ready++
		}
	}
	return ready
}

func (p *sourcePortPool) Status() SourcePortTargetStatus {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.nowFn().UTC()
	ready, cooling, pendingRetest, inUse := 0, 0, 0, 0
	for _, entry := range p.entries {
		switch {
		case entry.inUse:
			inUse++
		case entry.needsRetest:
			pendingRetest++
		case !now.Before(entry.expiresAt):
			continue
		case now.Before(entry.coolUntil):
			cooling++
		default:
			ready++
		}
	}

	effective := "warming_up"
	switch {
	case !p.deferredUntil.IsZero() && now.Before(p.deferredUntil):
		effective = "deferred"
	case p.cfg.Mode == SourcePortECMPModeObserve:
		if p.warmedUp {
			effective = "observing"
		}
	case !p.warmedUp:
		effective = "warming_up"
	case p.cfg.Mode == SourcePortECMPModeAuto:
		if p.band.BandDetected {
			effective = "active_band"
		} else {
			effective = "passthrough_flat"
		}
	case p.cfg.Mode == SourcePortECMPModePercentile:
		effective = "active_percentile"
	}

	issued := p.issuedCount.Load()
	fbEmpty := p.fallbackEmpty.Load()
	fbBind := p.fallbackBind.Load()
	hitRate := 0.0
	if denom := issued + fbEmpty + fbBind; denom > 0 {
		hitRate = round2(float64(issued) * 100.0 / float64(denom))
	}

	var deferredPtr *time.Time
	if !p.deferredUntil.IsZero() && now.Before(p.deferredUntil) {
		t := p.deferredUntil
		deferredPtr = &t
	}

	return SourcePortTargetStatus{
		TargetID:       p.targetID,
		Host:           p.host,
		Port:           p.port,
		Mode:           p.cfg.Mode,
		Sensitivity:    effectiveSourcePortSensitivity(p.cfg.Sensitivity),
		EffectiveState: effective,
		ReadyPorts:     ready,
		CoolingPorts:   cooling,
		PendingRetest:  pendingRetest,
		InUsePorts:     inUse,
		PoolGoal:       p.cfg.PoolGoal,
		IssuedCount:    issued,
		FallbackEmpty:  fbEmpty,
		FallbackBind:   fbBind,
		ProbeFailed:    p.probeFailed.Load(),
		HitRatePercent: hitRate,
		Band:           p.band,
		LastRoundAt:    p.lastRoundAt,
		DeferredUntil:  deferredPtr,
	}
}

func (p *sourcePortPool) loop() {
	defer p.wg.Done()
	p.runRound(true)
	for {
		p.mu.Lock()
		wait := p.refreshInterval
		if !p.deferredUntil.IsZero() {
			if rem := p.deferredUntil.Sub(p.nowFn().UTC()); rem > 0 && rem < wait {
				wait = rem
			}
		}
		// If we have pending retests or cooled-down candidates, check again once cooldown clears.
		if p.hasPendingRetestLocked() {
			cd := time.Duration(p.cfg.CooldownSec) * time.Second
			if cd > 0 && cd < wait {
				wait = cd + 50*time.Millisecond
			}
		}
		p.mu.Unlock()
		if wait < 50*time.Millisecond {
			wait = 50 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-p.ctx.Done():
			timer.Stop()
			return
		case <-p.retestCh:
			timer.Stop()
			p.runRound(false)
		case <-timer.C:
			p.runRound(false)
		}
	}
}

func (p *sourcePortPool) hasPendingRetestLocked() bool {
	for _, entry := range p.entries {
		if entry.needsRetest {
			return true
		}
	}
	return false
}

func (p *sourcePortPool) pickFreshCandidatePortLocked(now time.Time) (int, bool) {
	span := p.cfg.PortMax - p.cfg.PortMin + 1
	if span <= 0 {
		return 0, false
	}
	start := p.rng.Intn(span)
	for i := 0; i < span; i++ {
		port := p.cfg.PortMin + (start+i)%span
		if entry, exists := p.entries[port]; exists {
			if entry.inUse || entry.needsRetest || now.Before(entry.expiresAt) || now.Before(entry.coolUntil) {
				continue
			}
		}
		if until, cooling := p.cooldownUntil[port]; cooling && now.Before(until) {
			continue
		}
		return port, true
	}
	return 0, false
}

func (p *sourcePortPool) runRound(isWarmup bool) {
	p.mu.Lock()
	now := p.nowFn().UTC()
	if !p.deferredUntil.IsZero() && now.Before(p.deferredUntil) {
		p.mu.Unlock()
		return
	}
	cfg := cloneSourcePortECMPConfig(p.cfg)
	dst := p.dstAddr()
	// Prune expired unused entries & stale cooldown records.
	for port, entry := range p.entries {
		if !entry.inUse && !now.Before(entry.expiresAt) && !entry.needsRetest {
			delete(p.entries, port)
		}
	}
	for port, until := range p.cooldownUntil {
		if !now.Before(until) {
			delete(p.cooldownUntil, port)
		}
	}
	readyNow := p.countReadyLocked(now)
	rateDelay := p.rateLimitDelay
	if !isWarmup && p.warmedUp && rateDelay > 0 {
		// Routine maintenance runs at half the warm-up probe rate.
		rateDelay = rateDelay * 2
	}
	p.mu.Unlock()

	probeTimeout := time.Duration(cfg.ProbeTimeout) * time.Millisecond
	cooldown := time.Duration(cfg.CooldownSec) * time.Second

	doProbe := func(srcPort int) (float64, error) {
		select {
		case sourcePortProbeSem <- struct{}{}:
			defer func() { <-sourcePortProbeSem }()
		case <-p.ctx.Done():
			return 0, p.ctx.Err()
		}
		if srcPort > 0 && !claimGlobalSourcePort(srcPort) {
			return 0, errors.New("port busy in process")
		}
		if srcPort > 0 {
			defer releaseGlobalSourcePort(srcPort)
		}
		probeCtx, cancel := context.WithTimeout(p.ctx, probeTimeout)
		defer cancel()
		rtt, err := p.probeFn(probeCtx, dst, srcPort)
		if err != nil {
			p.probeFailed.Add(1)
			return 0, err
		}
		rttMs := float64(rtt.Microseconds()) / 1000.0
		if rttMs < 0.01 {
			rttMs = 0.01
		}
		return rttMs, nil
	}

	pace := func() bool {
		if rateDelay <= 0 {
			return p.ctx.Err() == nil
		}
		t := time.NewTimer(rateDelay)
		defer t.Stop()
		select {
		case <-p.ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}

	// 1. Collect random control samples (ordinary ephemeral source ports = 0).
	controlCount := 8
	if isWarmup || readyNow < cfg.PoolGoal/4 {
		controlCount = 8
	}
	roundControls := make([]float64, 0, controlCount)
	consecFail := 0
	for i := 0; i < controlCount; i++ {
		if p.ctx.Err() != nil {
			return
		}
		rttMs, err := doProbe(0)
		if err != nil {
			consecFail++
			if consecFail >= sourcePortConsecFailDefer {
				p.mu.Lock()
				p.consecFailures = consecFail
				p.deferredUntil = p.nowFn().UTC().Add(sourcePortDeferDuration)
				p.lastRoundAt = p.nowFn().UTC()
				p.mu.Unlock()
				return
			}
		} else {
			consecFail = 0
			roundControls = append(roundControls, rttMs)
		}
		if i+1 < controlCount && !pace() {
			return
		}
	}

	p.mu.Lock()
	if len(roundControls) > 0 {
		p.controls = append(p.controls, roundControls...)
		if len(p.controls) > sourcePortMaxBaselineSamples {
			p.controls = p.controls[len(p.controls)-sourcePortMaxBaselineSamples:]
		}
	}
	// 2. Retest cooled-down percentile candidates & rotating entries (45..60m old).
	now = p.nowFn().UTC()
	retestPorts := make([]int, 0, 16)
	for port, entry := range p.entries {
		if entry.inUse || now.Before(entry.coolUntil) {
			continue
		}
		if entry.needsRetest || now.Sub(entry.qualifiedAt) >= sourcePortRatingRotateAge {
			retestPorts = append(retestPorts, port)
			if len(retestPorts) >= 16 {
				break
			}
		}
	}
	p.mu.Unlock()

	roundControlMed := sliceMedian(roundControls)
	for _, port := range retestPorts {
		if p.ctx.Err() != nil {
			return
		}
		rttMs, err := doProbe(port)
		p.mu.Lock()
		now = p.nowFn().UTC()
		entry, ok := p.entries[port]
		if ok {
			entry.coolUntil = now.Add(cooldown)
			p.cooldownUntil[port] = entry.coolUntil
			if err != nil {
				delete(p.entries, port)
			} else {
				// Independent retest must beat BOTH rolling overall median and current control median.
				rollingMed := p.band.OverallMedianMs
				passesBand := p.band.BandDetected && rttMs <= p.band.BoundaryMs
				passesPercentile := (rollingMed <= 0 || rttMs <= rollingMed) && (roundControlMed <= 0 || rttMs <= roundControlMed)
				if passesBand || passesPercentile {
					entry.rttMs = rttMs
					entry.qualifiedAt = now
					entry.expiresAt = now.Add(sourcePortRatingTTL)
					entry.needsRetest = false
					p.appendReadyUniqueLocked(port)
				} else {
					delete(p.entries, port)
				}
			}
		}
		p.mu.Unlock()
		if !pace() {
			return
		}
	}

	// 3. Explore fresh ports in [PortMin..PortMax] to build/replenish baseline and pool.
	p.mu.Lock()
	now = p.nowFn().UTC()
	readyNow = p.countReadyLocked(now)
	freshCount := 0
	if !p.warmedUp {
		freshCount = cfg.WarmupSamples
	} else if readyNow < cfg.PoolGoal/4 {
		freshCount = cfg.PoolGoal
	} else if readyNow < cfg.PoolGoal {
		freshCount = 16
	}
	p.mu.Unlock()

	type freshObs struct {
		port  int
		rttMs float64
	}
	freshResults := make([]freshObs, 0, freshCount)
	for i := 0; i < freshCount; i++ {
		if p.ctx.Err() != nil {
			return
		}
		p.mu.Lock()
		candPort, ok := p.pickFreshCandidatePortLocked(p.nowFn().UTC())
		p.mu.Unlock()
		if !ok {
			break
		}
		rttMs, err := doProbe(candPort)
		p.mu.Lock()
		now = p.nowFn().UTC()
		p.cooldownUntil[candPort] = now.Add(cooldown)
		p.mu.Unlock()
		if err != nil {
			consecFail++
			if consecFail >= sourcePortConsecFailDefer {
				p.mu.Lock()
				p.consecFailures = consecFail
				p.deferredUntil = p.nowFn().UTC().Add(sourcePortDeferDuration)
				p.lastRoundAt = p.nowFn().UTC()
				p.mu.Unlock()
				return
			}
		} else {
			consecFail = 0
			freshResults = append(freshResults, freshObs{port: candPort, rttMs: rttMs})
		}
		if i+1 < freshCount && !pace() {
			return
		}
	}

	// 4. Recompute band analysis and qualify fresh candidates.
	p.mu.Lock()
	now = p.nowFn().UTC()
	for _, obs := range freshResults {
		p.baseline = append(p.baseline, obs.rttMs)
	}
	if len(p.baseline) > sourcePortMaxBaselineSamples {
		p.baseline = p.baseline[len(p.baseline)-sourcePortMaxBaselineSamples:]
	}
	p.band = analyzeSourcePortBandsWithSensitivity(p.baseline, p.controls, p.cfg.Sensitivity)
	p.warmedUp = true
	p.consecFailures = 0
	p.lastRoundAt = now

	if len(freshResults) > 0 {
		if p.band.BandDetected && p.cfg.Mode != SourcePortECMPModePercentile {
			// Clear bimodal split: fast-band ports qualify immediately (respecting cooldown).
			for _, obs := range freshResults {
				if obs.rttMs <= p.band.BoundaryMs {
					p.entries[obs.port] = &sourcePortEntry{
						port:        obs.port,
						rttMs:       obs.rttMs,
						qualifiedAt: now,
						expiresAt:   now.Add(sourcePortRatingTTL),
						coolUntil:   now.Add(cooldown),
						needsRetest: false,
					}
					p.appendReadyUniqueLocked(obs.port)
				}
			}
		} else if p.cfg.Mode == SourcePortECMPModePercentile {
			// Continuous distribution: top 20% fastest enter pending retest after cooldown.
			sortedFresh := append([]freshObs(nil), freshResults...)
			sort.Slice(sortedFresh, func(i, j int) bool { return sortedFresh[i].rttMs < sortedFresh[j].rttMs })
			topCount := int(math.Ceil(float64(len(sortedFresh)) * sourcePortPercentileTopFrac))
			if topCount < 1 {
				topCount = 1
			}
			for i := 0; i < topCount && i < len(sortedFresh); i++ {
				obs := sortedFresh[i]
				p.entries[obs.port] = &sourcePortEntry{
					port:        obs.port,
					rttMs:       obs.rttMs,
					qualifiedAt: now,
					expiresAt:   now.Add(sourcePortRatingTTL),
					coolUntil:   now.Add(cooldown),
					needsRetest: true,
				}
			}
		}
	}
	p.mu.Unlock()
}

func (p *sourcePortPool) appendReadyUniqueLocked(port int) {
	for _, existing := range p.readyOrder {
		if existing == port {
			return
		}
	}
	p.readyOrder = append(p.readyOrder, port)
}
