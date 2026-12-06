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

var monitoringTargets = []struct {
	Key  string `json:"key"`
	Host string `json:"host"`
	Port int    `json:"port"`
}{
	{Key: "cloudflare", Host: "1.1.1.1", Port: 443},
	{Key: "alidns", Host: "223.5.5.5", Port: 443},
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
	targets, _ := json.Marshal(monitoringTargets)
	updates["probe_collect_ping"] = "1"
	updates["probe_ping_targets"] = string(targets)
	updates["probe_ping_interval_ms"] = "60000"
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

type MonitoringCollector struct {
	repo    *storage.TrafficRepository
	store   *ProbeMetricsStore
	mu      sync.Mutex
	enabled bool
	pending map[monitoringSampleKey]storage.MonitoringPoint
}

func NewMonitoringCollector(repo *storage.TrafficRepository, store *ProbeMetricsStore) *MonitoringCollector {
	c := &MonitoringCollector{repo: repo, store: store, pending: make(map[monitoringSampleKey]storage.MonitoringPoint)}
	c.Refresh(context.Background())
	return c
}

func (c *MonitoringCollector) Refresh(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	enabled, _, err := c.repo.MonitoringSettings(ctx)
	c.enabled = enabled && err == nil
	if !c.enabled {
		clear(c.pending)
	}
}
func monitoringValue[T ~int64 | ~float64](v T) *float64 {
	value := float64(v)
	return &value
}

func (c *MonitoringCollector) recordLatency(id int64, samples []monitoringLatency, now time.Time) {
	if c == nil || id <= 0 || len(samples) == 0 || len(samples) > len(monitoringTargets) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled {
		return
	}
	for _, sample := range samples {
		if (sample.Key != "cloudflare" && sample.Key != "alidns") ||
			(sample.Success && (sample.LatencyMs < 0 || sample.LatencyMs > 5000)) {
			continue
		}
		at := now
		if sample.At != 0 {
			at = time.Unix(sample.At, 0)
			if at.Before(now.Add(-2*monitoringInterval)) || at.After(now.Add(15*time.Second)) {
				continue
			}
			if at.After(now) {
				at = now
			}
		}
		key := monitoringSampleKey{serverID: id, at: at.Truncate(monitoringInterval).Unix()}
		point := c.pending[key]
		point.ServerID, point.At = id, key.at
		var latency *float64
		failed := 1.0
		if sample.Success {
			latency, failed = monitoringValue(sample.LatencyMs), 0
		}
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
	servers, err := c.repo.ListRemoteServers(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	pending := c.pending
	c.pending = make(map[monitoringSampleKey]storage.MonitoringPoint)
	c.mu.Unlock()
	at := now.Truncate(monitoringInterval).Unix()
	points := make([]storage.MonitoringPoint, 0, len(servers)+len(pending))
	for _, node := range servers {
		if node.IsFederated {
			continue
		}
		key := monitoringSampleKey{serverID: node.ID, at: at}
		point := pending[key]
		delete(pending, key)
		point.ServerID, point.At = node.ID, at
		if s, ok := c.store.Snapshot(node.ID); ok && now.Sub(s.At) < monitoringInterval {
			if s.HasCPU {
				point.CPU = monitoringValue(s.CPUPct)
				point.Load1, point.Processes = parseLoadAvgMetrics(s.LoadAvg)
			}
			if s.HasMem {
				point.Memory = monitoringValue(100 * float64(s.MemUsed) / float64(s.MemTotal))
			}
			if s.HasDisk {
				point.Disk = monitoringValue(100 * float64(s.DiskUsed) / float64(s.DiskTotal))
			}
		}
		if node.SpeedUpdatedAt != nil && now.Sub(*node.SpeedUpdatedAt) < monitoringInterval &&
			node.CurrentUploadSpeed >= 0 && node.CurrentDownloadSpeed >= 0 {
			point.Upload, point.Download = monitoringValue(node.CurrentUploadSpeed), monitoringValue(node.CurrentDownloadSpeed)
		}
		if point.CPU != nil || point.Memory != nil || point.Disk != nil || point.Upload != nil ||
			point.Load1 != nil || point.Processes != nil ||
			point.CloudflareFailure != nil || point.AliDNSFailure != nil {
			points = append(points, point)
		}
	}
	for _, point := range pending {
		points = append(points, point)
	}
	return c.repo.SaveMonitoringPoints(ctx, points)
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
	if err := c.repo.PruneMonitoringHistory(ctx, now.Add(-monitoringRetention).Unix()); err != nil {
		logger.Warn("Monitoring history could not be pruned", "error", err)
	}
}
