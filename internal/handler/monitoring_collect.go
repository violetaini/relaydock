package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/logger"
	"github.com/violetaini/relaydock/internal/storage"
)

const monitoringInterval = time.Minute
const monitoringRetention = 7 * 24 * time.Hour

type agentPingTarget struct {
	Key         string `json:"key"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Type        string `json:"type,omitempty"`
	Target      string `json:"target,omitempty"`
	IntervalSec int    `json:"interval_sec,omitempty"`
}

func monitoringTaskKey(id int64) string {
	return "task_" + strconv.FormatInt(id, 10)
}

func parseMonitoringTaskKey(key string) (int64, bool) {
	if !strings.HasPrefix(key, "task_") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(key, "task_"), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func monitoringAgentUpdates(ctx context.Context, repo *storage.TrafficRepository, serverID int64, updates map[string]string) {
	if repo == nil || serverID <= 0 {
		return
	}
	enabled, _, err := repo.MonitoringSettings(ctx)
	if err != nil || !enabled {
		updates["probe_collect_ping"] = "0"
		return
	}
	retention, _ := repo.GetMonitoringRetentionConfig(ctx)
	if !retention.MetricEnabled("ping") {
		updates["probe_collect_ping"] = "0"
		updates["probe_ping_targets"] = "[]"
		return
	}
	tasks, err := repo.ListMonitoringPingTasksForServer(ctx, serverID)
	if err != nil || len(tasks) == 0 {
		updates["probe_collect_ping"] = "0"
		updates["probe_ping_targets"] = "[]"
		return
	}
	targets := make([]agentPingTarget, 0, len(tasks))
	minInterval := 60
	for i, task := range tasks {
		normType, normTarget, host, port, vErr := storage.ValidateMonitoringPingTarget(task.Type, task.Target)
		if vErr != nil {
			continue
		}
		interval := task.IntervalSec
		if interval < 3 {
			interval = 3
		}
		if i == 0 || interval < minInterval {
			minInterval = interval
		}
		targets = append(targets, agentPingTarget{
			Key:         monitoringTaskKey(task.ID),
			Host:        host,
			Port:        port,
			Type:        normType,
			Target:      normTarget,
			IntervalSec: interval,
		})
	}
	if len(targets) == 0 {
		updates["probe_collect_ping"] = "0"
		updates["probe_ping_targets"] = "[]"
		return
	}
	raw, _ := json.Marshal(targets)
	intervalMs := minInterval * 1000
	if intervalMs < 3000 {
		intervalMs = 3000
	}
	if intervalMs > 300000 {
		intervalMs = 300000
	}
	updates["probe_collect_ping"] = "1"
	updates["probe_ping_targets"] = string(raw)
	updates["probe_ping_interval_ms"] = strconv.Itoa(intervalMs)
}

type monitoringLatency struct {
	Key       string `json:"key"`
	At        int64  `json:"at"`
	Success   bool   `json:"success"`
	LatencyMs int64  `json:"latency_ms"`
}

type monitoringSampleKey struct {
	serverID int64
	at       int64
}

type monitoringPingSampleKey struct {
	serverID int64
	taskID   int64
	at       int64
}

type MonitoringCollector struct {
	repo        *storage.TrafficRepository
	store       *ProbeMetricsStore
	mu          sync.Mutex
	enabled     bool
	retention   storage.MonitoringRetentionConfig
	pending     map[monitoringSampleKey]storage.MonitoringPoint
	pendingPing map[monitoringPingSampleKey]storage.MonitoringPingPoint
}

func NewMonitoringCollector(repo *storage.TrafficRepository, store *ProbeMetricsStore) *MonitoringCollector {
	c := &MonitoringCollector{
		repo:        repo,
		store:       store,
		retention:   storage.DefaultMonitoringRetentionConfig(),
		pending:     make(map[monitoringSampleKey]storage.MonitoringPoint),
		pendingPing: make(map[monitoringPingSampleKey]storage.MonitoringPingPoint),
	}
	c.Refresh(context.Background())
	return c
}

func (c *MonitoringCollector) Refresh(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	enabled, _, err := c.repo.MonitoringSettings(ctx)
	c.enabled = enabled && err == nil
	if cfg, cfgErr := c.repo.GetMonitoringRetentionConfig(ctx); cfgErr == nil {
		c.retention = cfg
	}
	if !c.enabled {
		clear(c.pending)
		clear(c.pendingPing)
	}
}

func monitoringValue[T ~int64 | ~float64](v T) *float64 {
	value := float64(v)
	return &value
}

func (c *MonitoringCollector) recordLatency(id int64, samples []monitoringLatency, now time.Time) {
	if c == nil || id <= 0 || len(samples) == 0 || len(samples) > 128 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled || !c.retention.MetricEnabled("ping") {
		return
	}
	for _, sample := range samples {
		if sample.Success && (sample.LatencyMs < 0 || sample.LatencyMs > 10000) {
			continue
		}
		at := now
		if sample.At != 0 {
			at = time.Unix(sample.At, 0)
			if at.Before(now.Add(-5*monitoringInterval)) || at.After(now.Add(15*time.Second)) {
				continue
			}
			if at.After(now) {
				at = now
			}
		}

		var latency *float64
		failed := 1.0
		if sample.Success {
			latency, failed = monitoringValue(sample.LatencyMs), 0
		}

		if taskID, ok := parseMonitoringTaskKey(sample.Key); ok {
			pKey := monitoringPingSampleKey{serverID: id, taskID: taskID, at: at.Unix()}
			c.pendingPing[pKey] = storage.MonitoringPingPoint{
				ServerID:  id,
				TaskID:    taskID,
				At:        at.Unix(),
				LatencyMs: latency,
				Failed:    failed,
			}
			continue
		}

		// Backward compatibility for legacy agents reporting hardcoded keys
		if sample.Key != "cloudflare" && sample.Key != "alidns" {
			continue
		}
		key := monitoringSampleKey{serverID: id, at: at.Truncate(monitoringInterval).Unix()}
		point := c.pending[key]
		point.ServerID, point.At = id, key.at
		if sample.Key == "cloudflare" {
			point.Cloudflare, point.CloudflareFailure = latency, &failed
		} else {
			point.AliDNS, point.AliDNSFailure = latency, &failed
		}
		c.pending[key] = point
	}
}

func parseLoadAvgMetrics(raw string) (load1, processes *float64) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) >= 1 {
		if v, err := strconv.ParseFloat(fields[0], 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
			load1 = monitoringValue(v)
		}
	}
	if len(fields) >= 4 {
		if _, totalStr, ok := strings.Cut(fields[3], "/"); ok {
			if n, err := strconv.ParseInt(totalStr, 10, 64); err == nil && n >= 0 {
				processes = monitoringValue(n)
			}
		}
	}
	return load1, processes
}

func (c *MonitoringCollector) collect(ctx context.Context, now time.Time) error {
	enabled, _, err := c.repo.MonitoringSettings(ctx)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
		return nil
	}
	if err != nil {
		return err
	}
	retention, err := c.repo.GetMonitoringRetentionConfig(ctx)
	if err != nil {
		retention = storage.DefaultMonitoringRetentionConfig()
	}
	servers, err := c.repo.ListRemoteServers(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.retention = retention
	pending := c.pending
	pendingPing := c.pendingPing
	c.pending = make(map[monitoringSampleKey]storage.MonitoringPoint)
	c.pendingPing = make(map[monitoringPingSampleKey]storage.MonitoringPingPoint)
	c.mu.Unlock()

	at := now.Truncate(monitoringInterval).Unix()
	points := make([]storage.MonitoringPoint, 0, len(servers)+len(pending))
	saveCPU := retention.MetricEnabled("cpu")
	saveMem := retention.MetricEnabled("memory")
	saveDisk := retention.MetricEnabled("disk")
	saveNet := retention.MetricEnabled("network")
	saveLoad := retention.MetricEnabled("load")
	saveProc := retention.MetricEnabled("processes")
	savePing := retention.MetricEnabled("ping")

	for _, node := range servers {
		if node.IsFederated {
			continue
		}
		key := monitoringSampleKey{serverID: node.ID, at: at}
		point := pending[key]
		delete(pending, key)
		point.ServerID, point.At = node.ID, at
		if !savePing {
			point.Cloudflare, point.CloudflareFailure = nil, nil
			point.AliDNS, point.AliDNSFailure = nil, nil
		}
		if s, ok := c.store.Snapshot(node.ID); ok && now.Sub(s.At) < monitoringInterval {
			if s.HasCPU {
				if saveCPU {
					point.CPU = monitoringValue(s.CPUPct)
				}
				load1, procs := parseLoadAvgMetrics(s.LoadAvg)
				if saveLoad {
					point.Load1 = load1
				}
				if saveProc {
					point.Processes = procs
				}
			}
			if s.HasMem && saveMem {
				point.Memory = monitoringValue(100 * float64(s.MemUsed) / float64(s.MemTotal))
			}
			if s.HasDisk && saveDisk {
				point.Disk = monitoringValue(100 * float64(s.DiskUsed) / float64(s.DiskTotal))
			}
		}
		if saveNet && node.SpeedUpdatedAt != nil && now.Sub(*node.SpeedUpdatedAt) < monitoringInterval &&
			node.CurrentUploadSpeed >= 0 && node.CurrentDownloadSpeed >= 0 {
			point.Upload, point.Download = monitoringValue(node.CurrentUploadSpeed), monitoringValue(node.CurrentDownloadSpeed)
		}
		if point.CPU != nil || point.Memory != nil || point.Disk != nil || point.Upload != nil ||
			point.Load1 != nil || point.Processes != nil ||
			point.CloudflareFailure != nil || point.AliDNSFailure != nil {
			points = append(points, point)
		}
	}
	if savePing {
		for _, point := range pending {
			points = append(points, point)
		}
	}
	if err := c.repo.SaveMonitoringPoints(ctx, points); err != nil {
		return err
	}
	if savePing && len(pendingPing) > 0 {
		pingList := make([]storage.MonitoringPingPoint, 0, len(pendingPing))
		for _, p := range pendingPing {
			pingList = append(pingList, p)
		}
		if err := c.repo.SaveMonitoringPingPoints(ctx, pingList); err != nil {
			return err
		}
	}
	return nil
}

func (c *MonitoringCollector) Start(ctx context.Context) {
	sample := time.NewTicker(monitoringInterval)
	prune := time.NewTicker(time.Hour)
	defer sample.Stop()
	defer prune.Stop()
	c.prune(ctx, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-sample.C:
			if err := c.collect(ctx, now); err != nil {
				logger.Warn("Monitoring sample could not be saved", "error", err)
			}
		case now := <-prune.C:
			c.prune(ctx, now)
		}
	}
}

func (c *MonitoringCollector) prune(ctx context.Context, now time.Time) {
	if err := c.repo.ApplyMonitoringRetention(ctx, now); err != nil {
		logger.Warn("Monitoring history retention failed", "error", err)
	}
}
