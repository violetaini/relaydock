package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/logger"
	"github.com/violetaini/relaydock/internal/storage"
)

type monitoringMetricDescriptor struct {
	Key         string `json:"key"`
	MetricKey   string `json:"metric_key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Type        string `json:"type"`
	Unit        string `json:"unit"`
}

var monitoringMetricsCatalog = []monitoringMetricDescriptor{
	{Key: "cpu", MetricKey: "cpu.usage", Name: "CPU 使用率", Description: "CPU 使用率百分比", Type: "gauge", Unit: "%"},
	{Key: "memory", MetricKey: "memory.usage", Name: "内存使用率", Description: "已用内存占总内存百分比", Type: "gauge", Unit: "%"},
	{Key: "disk", MetricKey: "disk.usage", Name: "磁盘使用率", Description: "已用磁盘占总空间百分比", Type: "gauge", Unit: "%"},
	{Key: "network", MetricKey: "network.speed", Name: "网络速率", Description: "实时上行与下行网络吞吐速率", Type: "gauge", Unit: "bytes/s"},
	{Key: "load", MetricKey: "system.load1", Name: "系统负载", Description: "1 分钟平均系统负载", Type: "gauge", Unit: "load"},
	{Key: "processes", MetricKey: "system.processes", Name: "进程数", Description: "系统总任务/进程数量", Type: "gauge", Unit: "count"},
	{Key: "ping", MetricKey: "ping.latency", Name: "延迟监测", Description: "ICMP / TCP / HTTP 延迟与丢包采样", Type: "gauge", Unit: "ms"},
}

type monitoringServerSummary struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Online      bool   `json:"online"`
	CountryCode string `json:"country_code,omitempty"`
}

func (m *PluginMarket) requireMonitoringAdmin(w http.ResponseWriter, r *http.Request, mutate bool) (string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	token := auth.BearerToken(r)
	user, ok := m.webSSH.admin(r.Context(), token)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", false
	}
	if mutate && !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", false
	}
	enabled, _, err := m.repo.MonitoringSettings(r.Context())
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
		http.NotFound(w, r)
		return "", false
	}
	if err != nil {
		http.Error(w, "monitoring unavailable", http.StatusServiceUnavailable)
		return "", false
	}
	return user.Username, true
}

func (m *PluginMarket) AdminListMonitoringTasks(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.requireMonitoringAdmin(w, r, false); !ok {
		return
	}
	ctx := r.Context()
	tasks, err := m.repo.ListMonitoringPingTasks(ctx)
	if err != nil {
		http.Error(w, "failed to load ping tasks", http.StatusServiceUnavailable)
		return
	}
	servers, err := m.repo.ListRemoteServers(ctx)
	if err != nil {
		http.Error(w, "failed to load servers", http.StatusServiceUnavailable)
		return
	}
	serverList := make([]monitoringServerSummary, 0, len(servers))
	for _, s := range servers {
		if s.IsFederated {
			continue
		}
		serverList = append(serverList, monitoringServerSummary{
			ID:          s.ID,
			Name:        s.Name,
			Online:      s.Status == storage.RemoteServerStatusConnected,
			CountryCode: resolveServerCountryCode(ctx, m.repo, s),
		})
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"tasks":   tasks,
		"servers": serverList,
	})
}

func (m *PluginMarket) AdminCreateMonitoringTask(w http.ResponseWriter, r *http.Request) {
	operator, ok := m.requireMonitoringAdmin(w, r, true)
	if !ok {
		return
	}
	var req storage.MonitoringPingTask
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid ping task payload", http.StatusBadRequest)
		return
	}
	created, err := m.repo.CreateMonitoringPingTask(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.monitoringLifecycleChanged()
	logger.Info("Monitoring ping task created", "operator", operator, "task_id", created.ID, "name", created.Name, "type", created.Type, "target", created.Target)
	respondJSON(w, http.StatusCreated, created)
}

func (m *PluginMarket) AdminUpdateMonitoringTask(w http.ResponseWriter, r *http.Request) {
	operator, ok := m.requireMonitoringAdmin(w, r, true)
	if !ok {
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		http.NotFound(w, r)
		return
	}
	var req storage.MonitoringPingTask
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid ping task payload", http.StatusBadRequest)
		return
	}
	req.ID = taskID
	updated, err := m.repo.UpdateMonitoringPingTask(r.Context(), req)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.monitoringLifecycleChanged()
	logger.Info("Monitoring ping task updated", "operator", operator, "task_id", updated.ID, "name", updated.Name, "type", updated.Type, "target", updated.Target)
	respondJSON(w, http.StatusOK, updated)
}

func (m *PluginMarket) AdminDeleteMonitoringTask(w http.ResponseWriter, r *http.Request) {
	operator, ok := m.requireMonitoringAdmin(w, r, true)
	if !ok {
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		http.NotFound(w, r)
		return
	}
	deleted, err := m.repo.DeleteMonitoringPingTask(r.Context(), taskID)
	if err != nil {
		http.Error(w, "failed to delete ping task", http.StatusServiceUnavailable)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	m.monitoringLifecycleChanged()
	logger.Info("Monitoring ping task deleted", "operator", operator, "task_id", taskID)
	w.WriteHeader(http.StatusNoContent)
}

func (m *PluginMarket) AdminSetServerMonitoringTasks(w http.ResponseWriter, r *http.Request) {
	operator, ok := m.requireMonitoringAdmin(w, r, true)
	if !ok {
		return
	}
	serverID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || serverID <= 0 {
		http.NotFound(w, r)
		return
	}
	var req struct {
		TaskIDs []int64 `json:"task_ids"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid server tasks payload", http.StatusBadRequest)
		return
	}
	if err := m.repo.SetServerMonitoringPingTasks(r.Context(), serverID, req.TaskIDs); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to update server ping tasks", http.StatusServiceUnavailable)
		return
	}
	m.monitoringLifecycleChanged()
	logger.Info("Server monitoring ping tasks updated", "operator", operator, "server_id", serverID, "count", len(req.TaskIDs))
	respondJSON(w, http.StatusOK, map[string]any{"server_id": serverID, "task_ids": req.TaskIDs})
}

func (m *PluginMarket) AdminGetMonitoringRetention(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.requireMonitoringAdmin(w, r, false); !ok {
		return
	}
	ctx := r.Context()
	cfg, err := m.repo.GetMonitoringRetentionConfig(ctx)
	if err != nil {
		http.Error(w, "failed to load retention config", http.StatusServiceUnavailable)
		return
	}
	stats, err := m.repo.MonitoringDBStats(ctx)
	if err != nil {
		http.Error(w, "failed to load monitoring stats", http.StatusServiceUnavailable)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"config":  cfg,
		"metrics": monitoringMetricsCatalog,
		"stats":   stats,
	})
}

func (m *PluginMarket) AdminUpdateMonitoringRetention(w http.ResponseWriter, r *http.Request) {
	operator, ok := m.requireMonitoringAdmin(w, r, true)
	if !ok {
		return
	}
	var req storage.MonitoringRetentionConfig
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid retention payload", http.StatusBadRequest)
		return
	}
	saved, err := m.repo.SaveMonitoringRetentionConfig(r.Context(), req)
	if err != nil {
		http.Error(w, "failed to save retention config", http.StatusServiceUnavailable)
		return
	}
	m.monitoringLifecycleChanged()
	if err := m.repo.ApplyMonitoringRetention(r.Context(), time.Now()); err != nil {
		logger.Warn("Apply monitoring retention after update failed", "error", err)
	}
	stats, _ := m.repo.MonitoringDBStats(r.Context())
	logger.Info("Monitoring retention settings updated", "operator", operator)
	respondJSON(w, http.StatusOK, map[string]any{
		"config":  saved,
		"metrics": monitoringMetricsCatalog,
		"stats":   stats,
	})
}

func (m *PluginMarket) AdminCompactMonitoringDB(w http.ResponseWriter, r *http.Request) {
	operator, ok := m.requireMonitoringAdmin(w, r, true)
	if !ok {
		return
	}
	stats, err := m.repo.CompactMonitoringDB(r.Context(), time.Now())
	if err != nil {
		http.Error(w, "failed to compact monitoring database", http.StatusServiceUnavailable)
		return
	}
	logger.Info("Monitoring database compacted", "operator", operator, "history_rows", stats.HistoryRows, "ping_rows", stats.PingRows, "db_size_bytes", stats.DBSizeBytes)
	respondJSON(w, http.StatusOK, map[string]any{"stats": stats})
}
