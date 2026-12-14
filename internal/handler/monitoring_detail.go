package handler

import (
	"context"
	"net/url"
	"strconv"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

func monitoringWindow(query url.Values, now time.Time) (from, to, step int64, valid bool) {
	return monitoringWindowWithMax(query, now, monitoringRetention)
}

func monitoringWindowWithMax(query url.Values, now time.Time, maxRetention time.Duration) (from, to, step int64, valid bool) {
	if maxRetention < monitoringRetention {
		maxRetention = monitoringRetention
	}
	duration := time.Hour
	step = 60
	switch query.Get("range") {
	case "15m":
		duration = 15 * time.Minute
	case "", "1h":
	case "4h":
		duration = 4 * time.Hour
	case "24h":
		duration, step = 24*time.Hour, 300
	case "7d":
		duration, step = 7*24*time.Hour, 900
	case "14d":
		duration, step = 14*24*time.Hour, 1800
	case "30d":
		duration, step = 30*24*time.Hour, 3600
	case "365d":
		duration, step = 365*24*time.Hour, 86400
	case "custom":
		start, startErr := strconv.ParseInt(query.Get("from"), 10, 64)
		end, endErr := strconv.ParseInt(query.Get("to"), 10, 64)
		if startErr != nil || endErr != nil || start < now.Add(-maxRetention).Unix()-60 ||
			end > now.Unix()+60 || end <= start || end-start > int64(maxRetention.Seconds()) {
			return 0, 0, 0, false
		}
		switch {
		case end-start > 30*24*3600:
			step = 86400
		case end-start > 7*24*3600:
			step = 3600
		case end-start > 24*3600:
			step = 900
		case end-start > 4*3600:
			step = 300
		}
		return start, end, step, true
	default:
		return 0, 0, 0, false
	}
	from = now.Add(-duration).Unix() / step * step
	to = (now.Unix()/step + 1) * step
	return from, to, step, true
}

type monitoringDetail struct {
	probeServer
	LastReport   *time.Time `json:"last_report,omitempty"`
	AgentStarted *time.Time `json:"agent_started,omitempty"`
}

func (m *PluginMarket) monitoringNodeDetail(ctx context.Context, node monitoringNode, public bool, visible map[string]bool) (monitoringDetail, error) {
	server := node.server
	online := server.Status == storage.RemoteServerStatusConnected
	detail := monitoringDetail{probeServer: probeServer{
		Name: node.Name, Online: online, CountryCode: resolveServerCountryCode(ctx, m.repo, server),
	}}
	detail.LastReport = server.LastHeartbeat
	detail.AgentStarted = server.BootTime
	var store *ProbeMetricsStore
	if m.monitoring != nil {
		store = m.monitoring.store
	}
	fillProbeMetrics(ctx, m.repo, store, &detail.probeServer, server.ID, visible["cpu"], visible["memory"], visible["disk"], true)
	var dbHost *storage.RemoteServerHostInfo
	if info, ok, err := m.repo.GetRemoteServerHostInfo(ctx, server.ID); err == nil && ok {
		dbHost = &info
	}
	applyProbeHostInfoFallback(&detail.probeServer, store, dbHost, server.ID, visible["cpu"])
	if visible["speed"] && server.SpeedUpdatedAt != nil && (!online || time.Since(*server.SpeedUpdatedAt) < probeMetricsMaxAge) {
		detail.UploadSpeed, detail.DownloadSpeed = &server.CurrentUploadSpeed, &server.CurrentDownloadSpeed
	}
	showTraffic := true
	if public {
		flag, err := m.repo.GetSystemSetting(ctx, probeDisguiseMetricTrafficKey)
		if err != nil {
			return detail, err
		}
		showTraffic = flag != "0"
	}
	if showTraffic {
		if used, err := m.repo.GetServerTrafficUsed(ctx, server.ID); err == nil {
			used += server.TrafficUsedOffset
			detail.TrafficUsed, detail.TrafficLimit = &used, &server.TrafficLimit
		}
	}
	return detail, nil
}
