package handler

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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

func monitoringNodeKey(secret string, id int64) string {
	hash := hmac.New(sha256.New, []byte(secret))
	_, _ = io.WriteString(hash, strconv.FormatInt(id, 10))
	return hex.EncodeToString(hash.Sum(nil)[:16])
}

func monitoringPublicEnabled(ctx context.Context, repo *storage.TrafficRepository) bool {
	enabled, _, err := repo.MonitoringSettings(ctx)
	return err == nil && enabled && probeDisguiseEnabled(ctx, repo)
}

func (m *PluginMarket) monitoringLifecycleChanged() {
	if m.monitoring != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		m.monitoring.Refresh(ctx)
	}
	if m.pushMonitoringConfig != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			m.pushMonitoringConfig(ctx)
		}()
	}
}

func (m *PluginMarket) SetMonitoringCollector(collector *MonitoringCollector, ws *RemoteWSHandler) {
	m.monitoring = collector
	m.pushMonitoringConfig = ws.PushProbeConfigToAll
}

func (m *PluginMarket) ConfigureMonitoring(w http.ResponseWriter, r *http.Request) {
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
		http.Error(w, "invalid monitoring setting", http.StatusBadRequest)
		return
	}

	m.webSSH.lifecycle.Lock()
	defer m.webSSH.lifecycle.Unlock()
	isPublic := body.Public != nil
	value := body.Public
	if !isPublic {
		value = body.Enabled
	}
	changed, err := m.repo.SetMonitoringSetting(r.Context(), user.Username, isPublic, *value)
	if err != nil {
		http.Error(w, "monitoring settings unavailable", http.StatusServiceUnavailable)
		return
	}
	if !changed {
		http.NotFound(w, r)
		return
	}
	if !isPublic {
		m.monitoringLifecycleChanged()
	}
	enabled, public, err := m.repo.MonitoringSettings(r.Context())
	if err != nil {
		http.Error(w, "monitoring settings unavailable", http.StatusServiceUnavailable)
		return
	}
	logger.Info("Monitoring setting updated", "operator", user.Username, "enabled", enabled, "public", public)
	respondJSON(w, http.StatusOK, map[string]bool{"enabled": enabled, "public": public})
}

type monitoringNode struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	server storage.RemoteServer
}

func (m *PluginMarket) monitoringNodes(ctx context.Context, public bool) ([]monitoringNode, error) {
	servers, err := m.repo.ListRemoteServers(ctx)
	if err != nil {
		return nil, err
	}
	var selected map[int64]struct{}
	var filtered, named bool
	var publicKey string
	if public {
		selected, filtered = probeDisguiseServerSelection(ctx, m.repo)
		publicKey, err = m.repo.MonitoringPublicKey(ctx)
		if err != nil || publicKey == "" {
			return nil, errors.New("monitoring public key unavailable")
		}
		showName, err := m.repo.GetSystemSetting(ctx, probeDisguiseShowNameKey)
		if err != nil {
			return nil, err
		}
		named = showName == "1"
	}
	nodes := []monitoringNode{}
	for _, server := range servers {
		if server.IsFederated {
			continue
		}
		if _, ok := selected[server.ID]; filtered && !ok {
			continue
		}
		key, name := strconv.FormatInt(server.ID, 10), server.Name
		if public {
			key = monitoringNodeKey(publicKey, server.ID)
			if !named {
				name = "节点 " + strconv.Itoa(len(nodes)+1)
			}
		}
		nodes = append(nodes, monitoringNode{Key: key, Name: name, server: server})
	}
	return nodes, nil
}

func (m *PluginMarket) AdminMonitoring(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.webSSH.admin(r.Context(), auth.BearerToken(r)); !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	m.serveMonitoring(w, r, false)
}

func (m *PluginMarket) PublicMonitoring(w http.ResponseWriter, r *http.Request) {
	m.serveMonitoring(w, r, true)
}

func (m *PluginMarket) serveMonitoring(w http.ResponseWriter, r *http.Request, public bool) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	active, _, err := m.repo.MonitoringSettings(ctx)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!active || (public && !probeDisguiseEnabled(ctx, m.repo)))) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "monitoring unavailable", http.StatusServiceUnavailable)
		return
	}

	query := r.URL.Query()
	key := query.Get("node")
	if key != "" {
		if public {
			if b, err := hex.DecodeString(key); err != nil || len(b) != 16 {
				http.NotFound(w, r)
				return
			}
		} else if id, err := strconv.ParseInt(key, 10, 64); err != nil || id <= 0 {
			http.NotFound(w, r)
			return
		}
	}
	nodes, err := m.monitoringNodes(ctx, public)
	if err != nil {
		http.Error(w, "monitoring unavailable", http.StatusServiceUnavailable)
		return
	}
	if key == "" {
		respondJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
		return
	}
	var match *monitoringNode
	for i := range nodes {
		if nodes[i].Key == key {
			match = &nodes[i]
			break
		}
	}
	if match == nil {
		http.NotFound(w, r)
		return
	}
	retentionCfg, _ := m.repo.GetMonitoringRetentionConfig(ctx)
	from, to, step, valid := monitoringWindowWithMax(query, time.Now(), retentionCfg.MaxRetentionDuration())
	if !valid {
		http.Error(w, "invalid monitoring range", http.StatusBadRequest)
		return
	}
	points, err := m.repo.MonitoringHistory(ctx, match.server.ID, from, to, step)
	if err != nil {
		http.Error(w, "monitoring history unavailable", http.StatusServiceUnavailable)
		return
	}
	pingTasks, err := m.repo.ListMonitoringPingTasksForServer(ctx, match.server.ID)
	if err != nil {
		http.Error(w, "monitoring ping tasks unavailable", http.StatusServiceUnavailable)
		return
	}
	pingPoints, err := m.repo.MonitoringPingHistory(ctx, match.server.ID, from, to, step)
	if err != nil {
		http.Error(w, "monitoring ping history unavailable", http.StatusServiceUnavailable)
		return
	}
	type pingTaskPublic struct {
		Key         string `json:"key"`
		Name        string `json:"name"`
		Type        string `json:"type"`
		Target      string `json:"target,omitempty"`
		IntervalSec int    `json:"interval_sec"`
	}
	taskList := make([]pingTaskPublic, 0, len(pingTasks))
	taskKeyByID := make(map[int64]string, len(pingTasks))
	for _, t := range pingTasks {
		k := monitoringTaskKey(t.ID)
		taskKeyByID[t.ID] = k
		item := pingTaskPublic{
			Key:         k,
			Name:        t.Name,
			Type:        t.Type,
			IntervalSec: t.IntervalSec,
		}
		if !public {
			item.Target = t.Target
		}
		taskList = append(taskList, item)
	}
	type pingBucketPoint struct {
		At      int64              `json:"at"`
		Latency map[string]float64 `json:"latency,omitempty"`
		Failed  map[string]float64 `json:"failed,omitempty"`
	}
	pingByAt := make(map[int64]*pingBucketPoint)
	pingAtOrder := make([]int64, 0)
	for _, pp := range pingPoints {
		k, ok := taskKeyByID[pp.TaskID]
		if !ok {
			continue
		}
		bucket, exists := pingByAt[pp.At]
		if !exists {
			bucket = &pingBucketPoint{At: pp.At}
			pingByAt[pp.At] = bucket
			pingAtOrder = append(pingAtOrder, pp.At)
		}
		if pp.LatencyMs != nil {
			if bucket.Latency == nil {
				bucket.Latency = map[string]float64{}
			}
			bucket.Latency[k] = *pp.LatencyMs
		}
		if bucket.Failed == nil {
			bucket.Failed = map[string]float64{}
		}
		bucket.Failed[k] = pp.Failed
	}
	pingSeries := make([]pingBucketPoint, 0, len(pingAtOrder))
	for _, ts := range pingAtOrder {
		pingSeries = append(pingSeries, *pingByAt[ts])
	}
	visible := map[string]bool{"cpu": true, "memory": true, "disk": true, "speed": true, "load": true, "processes": true}
	if public {
		settings := map[string]string{"cpu": probeDisguiseMetricCPUKey, "memory": probeDisguiseMetricMemKey,
			"disk": probeDisguiseMetricDiskKey, "speed": probeDisguiseMetricSpeedKey}
		for field, setting := range settings {
			value, err := m.repo.GetSystemSetting(ctx, setting)
			if err != nil {
				http.Error(w, "monitoring visibility unavailable", http.StatusServiceUnavailable)
				return
			}
			visible[field] = value != "0"
		}
		visible["load"] = visible["cpu"]
		visible["processes"] = visible["cpu"]
		shown := points[:0]
		for i := range points {
			if !visible["cpu"] {
				points[i].CPU = nil
				points[i].Load1 = nil
				points[i].Processes = nil
			}
			if !visible["memory"] {
				points[i].Memory = nil
			}
			if !visible["disk"] {
				points[i].Disk = nil
			}
			if !visible["speed"] {
				points[i].Upload, points[i].Download = nil, nil
			}
			p := points[i]
			if p.CPU != nil || p.Memory != nil || p.Disk != nil || p.Upload != nil || p.Download != nil ||
				p.Load1 != nil || p.Processes != nil ||
				p.CloudflareFailure != nil || p.AliDNSFailure != nil {
				shown = append(shown, p)
			}
		}
		points = shown
	}
	payload := map[string]any{
		"points":      points,
		"ping_tasks":  taskList,
		"ping_points": pingSeries,
		"visible":     visible,
		"from":        from / step * step,
		"to":          to,
		"step":        step,
	}
	if query.Get("detail") == "1" {
		detail, err := m.monitoringNodeDetail(ctx, *match, public, visible)
		if err != nil {
			http.Error(w, "monitoring details unavailable", http.StatusServiceUnavailable)
			return
		}
		payload["node"] = detail
	}
	respondJSON(w, http.StatusOK, payload)
}

func (m *PluginMarket) MonitoringRenderer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	enabled, _, err := m.repo.MonitoringSettings(ctx)
	if err != nil || !enabled {
		http.NotFound(w, r)
		return
	}
	id := storage.MonitoringPluginID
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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+
		"'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	const fontOverrideCSS = `@font-face{font-family:PanelLatin;src:local("Times New Roman"),local("TimesNewRomanPSMT"),local("Times");unicode-range:U+0000-024F}@font-face{font-family:PanelHan;src:local("STKaiti"),local("华文楷体"),local("KaiTi"),local("楷体"),local("Kaiti SC"),local("BiauKai"),local("DFKai-SB");unicode-range:U+2E80-9FFF,U+F900-FAFF,U+FF00-FFEF,U+20000-3134F}:root[data-font=serif]{--font-stack:PanelLatin,PanelHan,"Times New Roman","STKaiti","华文楷体","KaiTi","楷体",serif}`
	const mobileLayoutOverrideCSS = `@media(max-width:900px){.latency-targets-bar{flex-direction:row;align-items:center;gap:8px;padding:8px 10px}.latency-pills-row{width:auto;min-width:0;justify-content:center;gap:6px}.latency-target-pill{flex:0 1 auto;min-width:80px;padding:5px 8px}.latency-target-name{font-size:12px}.latency-target-meta{font-size:10.5px}.latency-controls{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:6px 8px}.latency-toggles,.latency-actions{display:inline-flex;width:auto;flex:0 0 auto;flex-wrap:nowrap;align-items:center;justify-content:center;gap:5px;margin-left:0}.komari-switch{gap:4px;font-size:11px;white-space:nowrap}.komari-switch-track{width:24px;height:14px}.komari-switch-track:after{top:2px;left:2px;width:8px;height:8px}.komari-switch[aria-pressed=true] .komari-switch-track:after{transform:translate(10px)}.komari-info-badge{width:13px;height:13px;font-size:9px}.latency-toggles .komari-switch-wrap{min-height:24px;gap:3px}.latency-action-btn{height:24px;min-height:24px;padding:0 6px;gap:3px;font-size:11px;white-space:nowrap}.latency-action-btn .btn-icon{width:12px;height:12px;flex-basis:12px}}@media(max-width:520px){.latency-controls{justify-content:center;gap:6px 8px}}`
	_, _ = io.WriteString(w, `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>监控图表</title><style>`+
		archive.Style+fontOverrideCSS+mobileLayoutOverrideCSS+`</style></head><body><main id="charts"></main><script>`+archive.Script+`</script></body></html>`)
}
