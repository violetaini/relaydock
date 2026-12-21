package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/violetaini/relaydock/internal/logger"
	"github.com/violetaini/relaydock/internal/storage"
)

// streamingAgentUpdates adds streaming-check config to the agent config push.
func streamingAgentUpdates(ctx context.Context, repo *storage.TrafficRepository, serverID int64, updates map[string]string) {
	if repo == nil || serverID <= 0 {
		return
	}
	cfg, on := repo.StreamingEnabledForServer(ctx, serverID)
	if !on {
		updates["streaming_enabled"] = "0"
		return
	}
	services, _ := json.Marshal(cfg.Services)
	updates["streaming_enabled"] = "1"
	updates["streaming_interval_sec"] = strconv.Itoa(cfg.IntervalSec)
	updates["streaming_stack_mode"] = storage.NormalizeStreamingStackMode(cfg.StackMode)
	updates["streaming_services"] = string(services)
}

type streamingWire struct {
	Service string `json:"service"`
	Stack   string `json:"stack"`
	Status  string `json:"status"`
	Region  string `json:"region,omitempty"`
	Detail  string `json:"detail,omitempty"`
	At      int64  `json:"at,omitempty"`
}

func ingestStreamingResults(repo *storage.TrafficRepository, serverID int64, samples []streamingWire) {
	if repo == nil || serverID <= 0 || len(samples) == 0 {
		return
	}
	now := time.Now().Unix()
	results := make([]storage.StreamingResult, 0, len(samples))
	for _, s := range samples {
		at := s.At
		if at <= 0 || at > now+300 {
			at = now
		}
		results = append(results, storage.StreamingResult{
			ServerID: serverID, Service: s.Service, Stack: s.Stack,
			Status: s.Status, Region: s.Region, Detail: s.Detail, At: at,
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := repo.InsertStreamingResults(ctx, results); err != nil {
		logger.Warn("Streaming results insert failed", "server_id", serverID, "error", err.Error())
	}
}

// AdminStreaming returns config + latest matrix + server names.
func (p *PluginMarket) AdminStreaming(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.requireMonitoringAdmin(w, r, false); !ok {
		return
	}
	ctx := r.Context()
	cfg := p.repo.StreamingConfig(ctx)
	latest, err := p.repo.LatestStreamingResults(ctx)
	if err != nil {
		http.Error(w, "failed to load streaming results", http.StatusServiceUnavailable)
		return
	}
	servers, err := p.repo.ListRemoteServers(ctx)
	if err != nil {
		http.Error(w, "failed to load servers", http.StatusServiceUnavailable)
		return
	}
	type serverInfo struct {
		ID          int64  `json:"id"`
		Name        string `json:"name"`
		CountryCode string `json:"country_code,omitempty"`
	}
	infos := make([]serverInfo, 0, len(servers))
	for _, s := range servers {
		infos = append(infos, serverInfo{ID: s.ID, Name: s.Name, CountryCode: resolveServerCountryCode(ctx, p.repo, s)})
	}
	if latest == nil {
		latest = []storage.StreamingResult{}
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"config": cfg, "services": storage.StreamingServices,
		"servers": infos, "latest": latest,
	})
}

func (p *PluginMarket) AdminConfigureStreaming(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.requireMonitoringAdmin(w, r, true); !ok {
		return
	}
	var cfg storage.StreamingConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&cfg); err != nil {
		http.Error(w, "invalid streaming config", http.StatusBadRequest)
		return
	}
	if err := p.repo.SetStreamingConfig(r.Context(), cfg); err != nil {
		http.Error(w, "failed to save streaming config", http.StatusServiceUnavailable)
		return
	}
	if p.pushMonitoringConfig != nil {
		p.pushMonitoringConfig(r.Context())
	}
	respondJSON(w, http.StatusOK, map[string]any{"config": p.repo.StreamingConfig(r.Context())})
}

func (p *PluginMarket) AdminStreamingHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.requireMonitoringAdmin(w, r, false); !ok {
		return
	}
	serverID, _ := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
	service := r.URL.Query().Get("service")
	stack := r.URL.Query().Get("stack")
	if serverID <= 0 || !storage.ValidStreamingService(service) || (stack != "ipv4" && stack != "ipv6") {
		http.Error(w, "invalid parameters", http.StatusBadRequest)
		return
	}
	history, err := p.repo.StreamingHistory(r.Context(), serverID, service, stack, 200)
	if err != nil {
		http.Error(w, "failed to load history", http.StatusServiceUnavailable)
		return
	}
	if history == nil {
		history = []storage.StreamingResult{}
	}
	respondJSON(w, http.StatusOK, map[string]any{"history": history})
}
