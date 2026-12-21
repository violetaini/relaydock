package handler

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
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

func (m *PluginMarket) streamingLifecycleChanged() {
	if m.pushMonitoringConfig != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			m.pushMonitoringConfig(ctx)
		}()
	}
}

func (m *PluginMarket) requireStreamingAdmin(w http.ResponseWriter, r *http.Request, mutate bool) (string, bool) {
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
	enabled, _, err := m.repo.StreamingSettings(r.Context())
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
		http.NotFound(w, r)
		return "", false
	}
	if err != nil {
		http.Error(w, "streaming unavailable", http.StatusServiceUnavailable)
		return "", false
	}
	return user.Username, true
}

func (m *PluginMarket) ConfigureStreamingPlugin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, ok := m.webSSH.identity(r.Context(), auth.BearerToken(r))
	if !ok || !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
		Public  *bool `json:"public"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || (body.Enabled == nil) == (body.Public == nil) {
		http.Error(w, "invalid streaming setting", http.StatusBadRequest)
		return
	}
	m.webSSH.lifecycle.Lock()
	defer m.webSSH.lifecycle.Unlock()
	isPublic := body.Public != nil
	value := body.Public
	if !isPublic {
		value = body.Enabled
	}
	changed, err := m.repo.SetStreamingSetting(r.Context(), user.Username, isPublic, *value)
	if err != nil {
		http.Error(w, "streaming settings unavailable", http.StatusServiceUnavailable)
		return
	}
	if !changed {
		http.NotFound(w, r)
		return
	}
	if !isPublic {
		m.streamingLifecycleChanged()
	}
	enabled, public, err := m.repo.StreamingSettings(r.Context())
	if err != nil {
		http.Error(w, "streaming settings unavailable", http.StatusServiceUnavailable)
		return
	}
	logger.Info("Streaming plugin setting updated", "operator", user.Username, "enabled", enabled, "public", public)
	respondJSON(w, http.StatusOK, map[string]bool{"enabled": enabled, "public": public})
}

func (m *PluginMarket) StreamingRenderer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	enabled, _, err := m.repo.StreamingSettings(ctx)
	if err != nil || !enabled {
		http.NotFound(w, r)
		return
	}
	id := storage.StreamingPluginID
	version, _, raw, err := m.repo.InstalledPluginArchive(ctx, id)
	if err != nil || m.approvedDigest == nil {
		http.NotFound(w, r)
		return
	}
	archive, err := verifyPluginArchive(id, version, m.approvedDigest(id, version), raw)
	if err != nil {
		http.Error(w, "plugin verification failed", http.StatusServiceUnavailable)
		return
	}
	sum := sha256.Sum256([]byte(archive.Script))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "sandbox allow-scripts; default-src 'none'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+
		"'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	const fontOverrideCSS = `@font-face{font-family:PanelLatin;src:local("Times New Roman"),local("TimesNewRomanPSMT"),local("Times");unicode-range:U+0000-024F}@font-face{font-family:PanelHan;src:local("STKaiti"),local("华文楷体"),local("KaiTi"),local("楷体"),local("Kaiti SC"),local("BiauKai"),local("DFKai-SB");unicode-range:U+2E80-9FFF,U+F900-FAFF,U+FF00-FFEF,U+20000-3134F}:root[data-font=serif]{--font-stack:PanelLatin,PanelHan,"Times New Roman","STKaiti","华文楷体","KaiTi","楷体",serif}`
	_, _ = io.WriteString(w, `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>流媒体解锁矩阵</title><style>`+
		archive.Style+fontOverrideCSS+`</style></head><body><main id="streaming"></main><script>`+archive.Script+`</script></body></html>`)
}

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
	if _, ok := p.requireStreamingAdmin(w, r, false); !ok {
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
	if _, ok := p.requireStreamingAdmin(w, r, true); !ok {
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
	p.streamingLifecycleChanged()
	respondJSON(w, http.StatusOK, map[string]any{"config": p.repo.StreamingConfig(r.Context())})
}

func (p *PluginMarket) AdminStreamingHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.requireStreamingAdmin(w, r, false); !ok {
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
