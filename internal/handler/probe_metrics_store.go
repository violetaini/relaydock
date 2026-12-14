package handler

import (
	"math"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/violetaini/relaydock/internal/storage"
)

// ProbeSysWire is the compact system-metrics payload sent by a RelayDock Agent
// inside its regular traffic report.  It is intentionally separate from
// RemoteSystemTraffic: the latter is accounting data, while these values are
// only used for the public probe's live display.
//
// The Has* flags make a zero value unambiguous.  Agents omit disabled probes
// by sending the corresponding flag as false, so the public API never has to
// guess whether a zero means "idle" or "not collected".
type ProbeSysWire struct {
	CPUPct    float64 `json:"cpu_pct"`
	LoadAvg   string  `json:"loadavg,omitempty"`
	MemUsed   int64   `json:"mem_used"`
	MemTotal  int64   `json:"mem_total"`
	DiskUsed  int64   `json:"disk_used"`
	DiskTotal int64   `json:"disk_total"`
	OSName    string `json:"os_name,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	HostArch  string `json:"host_arch,omitempty"`
	CPUModel  string `json:"cpu_model,omitempty"`
	CPUCores  int    `json:"cpu_cores,omitempty"`
	UptimeSec int64  `json:"uptime_sec,omitempty"`
	HasCPU    bool   `json:"has_cpu"`
	HasMem    bool   `json:"has_mem"`
	HasDisk   bool   `json:"has_disk"`
}

// ProbeSysSnapshot is a validated copy of the most recent Agent report. Its
// timestamp lets live callers distinguish fresh values from the last sample.
type ProbeSysSnapshot struct {
	CPUPct    float64
	LoadAvg   string
	MemUsed   int64
	MemTotal  int64
	DiskUsed  int64
	DiskTotal int64
	OSName    string
	OSVersion string
	HostArch  string
	CPUModel  string
	CPUCores  int
	UptimeSec int64
	HasCPU    bool
	HasMem    bool
	HasDisk   bool
	At        time.Time
}

const probeMetricsMaxAge = 90 * time.Second

// ProbeMetricsStore holds one sanitized live system snapshot per managed
// server.  The key is never exposed by public handlers; it is only used to
// associate an authenticated Agent report with the administrator-selected
// server record.
type ProbeMetricsStore struct {
	monitoring *MonitoringCollector
	mu         sync.RWMutex
	data       map[int64]ProbeSysSnapshot
	hosts      map[int64]storage.RemoteServerHostInfo
}

func (s *ProbeMetricsStore) SetMonitoringCollector(collector *MonitoringCollector) {
	s.monitoring = collector
}

func (s *ProbeMetricsStore) ingestMonitoringLatency(serverID int64, samples []monitoringLatency) {
	if s != nil {
		s.monitoring.recordLatency(serverID, samples, time.Now())
	}
}

func NewProbeMetricsStore() *ProbeMetricsStore {
	return &ProbeMetricsStore{
		data:  make(map[int64]ProbeSysSnapshot),
		hosts: make(map[int64]storage.RemoteServerHostInfo),
	}
}

func sanitizeProbeText(raw string, maxRunes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, raw)
	cleaned = strings.Join(strings.Fields(strings.TrimSpace(cleaned)), " ")
	if maxRunes <= 0 || cleaned == "" {
		return ""
	}
	if utf8.RuneCountInString(cleaned) <= maxRunes {
		return cleaned
	}
	var b strings.Builder
	count := 0
	for _, r := range cleaned {
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func sanitizeProbeOSName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return -1
	}, s)
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

func sanitizeProbeCPUModel(raw string) string {
	s := sanitizeProbeText(raw, 96)
	if s == "" {
		return ""
	}
	allDigits := true
	for _, r := range s {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return ""
	}
	return s
}

func sanitizeProbeHostInfo(serverID int64, wire ProbeSysWire) storage.RemoteServerHostInfo {
	cores := wire.CPUCores
	if cores < 0 || cores > 4096 {
		cores = 0
	}
	return storage.RemoteServerHostInfo{
		ServerID:  serverID,
		OSName:    sanitizeProbeOSName(wire.OSName),
		OSVersion: sanitizeProbeText(wire.OSVersion, 96),
		HostArch:  sanitizeProbeOSName(wire.HostArch),
		CPUModel:  sanitizeProbeCPUModel(wire.CPUModel),
		CPUCores:  cores,
	}
}

func mergeHostInfo(prev, next storage.RemoteServerHostInfo) (storage.RemoteServerHostInfo, bool) {
	merged := prev
	merged.ServerID = next.ServerID
	if next.OSName != "" {
		merged.OSName = next.OSName
	}
	if next.OSVersion != "" {
		merged.OSVersion = next.OSVersion
	}
	if next.HostArch != "" {
		merged.HostArch = next.HostArch
	}
	if next.CPUModel != "" {
		merged.CPUModel = next.CPUModel
	}
	if next.CPUCores > 0 {
		merged.CPUCores = next.CPUCores
	}
	changed := merged != prev && (merged.OSName != "" || merged.OSVersion != "" || merged.HostArch != "" || merged.CPUModel != "" || merged.CPUCores > 0)
	return merged, changed
}

// IngestHostInfo caches sanitized OS/hardware metadata and reports whether stored metadata changed.
func (s *ProbeMetricsStore) IngestHostInfo(serverID int64, wire ProbeSysWire) (storage.RemoteServerHostInfo, bool) {
	info := sanitizeProbeHostInfo(serverID, wire)
	if serverID <= 0 || (info.OSName == "" && info.OSVersion == "" && info.HostArch == "" && info.CPUModel == "" && info.CPUCores == 0) {
		return storage.RemoteServerHostInfo{}, false
	}
	if s == nil {
		return info, true
	}
	s.mu.Lock()
	if s.hosts == nil {
		s.hosts = make(map[int64]storage.RemoteServerHostInfo)
	}
	merged, changed := mergeHostInfo(s.hosts[serverID], info)
	s.hosts[serverID] = merged
	s.mu.Unlock()
	return merged, changed
}

// HostInfo returns the cached static host metadata for serverID.
func (s *ProbeMetricsStore) HostInfo(serverID int64) (storage.RemoteServerHostInfo, bool) {
	if s == nil || serverID <= 0 {
		return storage.RemoteServerHostInfo{}, false
	}
	s.mu.RLock()
	info, ok := s.hosts[serverID]
	s.mu.RUnlock()
	return info, ok
}

// IngestSys validates a report before making it visible.  Invalid individual
// metric groups are discarded rather than poisoning the whole snapshot.  The
// return value is false when the report contained no usable metric at all.
func (s *ProbeMetricsStore) IngestSys(serverID int64, wire ProbeSysWire) bool {
	if s == nil || serverID <= 0 {
		return false
	}

	snapshot := ProbeSysSnapshot{At: time.Now()}
	if wire.HasCPU && !math.IsNaN(wire.CPUPct) && !math.IsInf(wire.CPUPct, 0) && wire.CPUPct >= 0 && wire.CPUPct <= 100 {
		snapshot.HasCPU = true
		snapshot.CPUPct = wire.CPUPct
		// Load average is presentation-only. Keep it bounded and free of
		// controls because it ultimately reaches an unauthenticated response.
		loadAvg := strings.TrimSpace(wire.LoadAvg)
		if len(loadAvg) <= 96 && !strings.ContainsAny(loadAvg, "\r\n\x00") {
			snapshot.LoadAvg = loadAvg
		}
	}
	if wire.HasMem && wire.MemTotal > 0 && wire.MemUsed >= 0 && wire.MemUsed <= wire.MemTotal {
		snapshot.HasMem = true
		snapshot.MemUsed = wire.MemUsed
		snapshot.MemTotal = wire.MemTotal
	}
	if wire.HasDisk && wire.DiskTotal > 0 && wire.DiskUsed >= 0 && wire.DiskUsed <= wire.DiskTotal {
		snapshot.HasDisk = true
		snapshot.DiskUsed = wire.DiskUsed
		snapshot.DiskTotal = wire.DiskTotal
	}
	if !snapshot.HasCPU && !snapshot.HasMem && !snapshot.HasDisk {
		return false
	}

	hostInfo := sanitizeProbeHostInfo(serverID, wire)
	snapshot.OSName = hostInfo.OSName
	snapshot.OSVersion = hostInfo.OSVersion
	snapshot.HostArch = hostInfo.HostArch
	snapshot.CPUModel = hostInfo.CPUModel
	snapshot.CPUCores = hostInfo.CPUCores
	if wire.UptimeSec > 0 {
		snapshot.UptimeSec = wire.UptimeSec
	}

	s.mu.Lock()
	if s.hosts == nil {
		s.hosts = make(map[int64]storage.RemoteServerHostInfo)
	}
	if merged, _ := mergeHostInfo(s.hosts[serverID], hostInfo); merged.OSName != "" || merged.OSVersion != "" || merged.HostArch != "" || merged.CPUModel != "" || merged.CPUCores > 0 {
		s.hosts[serverID] = merged
		snapshot.OSName = merged.OSName
		snapshot.OSVersion = merged.OSVersion
		snapshot.HostArch = merged.HostArch
		snapshot.CPUModel = merged.CPUModel
		snapshot.CPUCores = merged.CPUCores
	}
	s.data[serverID] = snapshot
	s.mu.Unlock()
	return true
}

// Snapshot returns a copy only while it is recent enough to describe a live
// Agent.  A paused/old Agent must not leave stale CPU or disk data on the
// public page indefinitely.
func (s *ProbeMetricsStore) Snapshot(serverID int64) (ProbeSysSnapshot, bool) {
	snapshot, ok := s.LatestSnapshot(serverID)
	if !ok || time.Since(snapshot.At) > probeMetricsMaxAge {
		return ProbeSysSnapshot{}, false
	}
	return snapshot, true
}

// LatestSnapshot also serves disconnected nodes, whose metrics are labelled as historical.
func (s *ProbeMetricsStore) LatestSnapshot(serverID int64) (ProbeSysSnapshot, bool) {
	if s == nil || serverID <= 0 {
		return ProbeSysSnapshot{}, false
	}
	s.mu.RLock()
	snapshot, ok := s.data[serverID]
	s.mu.RUnlock()
	if !ok || snapshot.At.IsZero() {
		return ProbeSysSnapshot{}, false
	}
	return snapshot, true
}

// PruneMissing retains one sample per registered node and releases samples from
// removed nodes. A new report can arrive after the registered-node list was read.
func (s *ProbeMetricsStore) PruneMissing(registered map[int64]struct{}, now time.Time) {
	if s == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	for serverID, snapshot := range s.data {
		if _, exists := registered[serverID]; !exists && now.Sub(snapshot.At) > probeMetricsMaxAge {
			delete(s.data, serverID)
		}
	}
	for serverID := range s.hosts {
		if _, exists := registered[serverID]; !exists {
			delete(s.hosts, serverID)
		}
	}
	s.mu.Unlock()
}

func (s *ProbeMetricsStore) Delete(serverID int64) {
	if s == nil || serverID <= 0 {
		return
	}
	s.mu.Lock()
	delete(s.data, serverID)
	delete(s.hosts, serverID)
	s.mu.Unlock()
}
