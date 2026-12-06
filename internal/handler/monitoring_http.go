package handler

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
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

var publicMonitoringKey = rand.Text()

func monitoringPublicEnabled(ctx context.Context, repo *storage.TrafficRepository) bool {
	enabled, public, err := repo.MonitoringSettings(ctx)
	return err == nil && enabled && public && probeDisguiseEnabled(ctx, repo)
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
	Key  string `json:"key"`
	Name string `json:"name"`
	id   int64
}

func (m *PluginMarket) monitoringNodes(ctx context.Context, public bool) ([]monitoringNode, error) {
	servers, err := m.repo.ListRemoteServers(ctx)
	if err != nil {
		return nil, err
	}
	var selected map[int64]struct{}
	var filtered, named bool
	if public {
		selected, filtered = probeDisguiseServerSelection(ctx, m.repo)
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
			keyHash := hmac.New(sha256.New, []byte(publicMonitoringKey))
			_, _ = io.WriteString(keyHash, key)
			key = hex.EncodeToString(keyHash.Sum(nil)[:16])
			if !named {
				name = "节点 " + strconv.Itoa(len(nodes)+1)
			}
		}
		nodes = append(nodes, monitoringNode{Key: key, Name: name, id: server.ID})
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
	active, shared, err := m.repo.MonitoringSettings(ctx)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!active || (public && (!shared || !probeDisguiseEnabled(ctx, m.repo))))) {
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
	var id int64
	for _, node := range nodes {
		if node.Key == key {
			id = node.id
			break
		}
	}
	if id == 0 {
		http.NotFound(w, r)
		return
	}
	duration, step := time.Hour, int64(60)
	switch query.Get("range") {
	case "", "1h":
	case "24h":
		duration, step = 24*time.Hour, 300
	case "7d":
		duration, step = monitoringRetention, 900
	default:
		http.Error(w, "invalid monitoring range", http.StatusBadRequest)
		return
	}
	now := time.Now().Unix()
	from := (now - int64(duration.Seconds())) / step * step
	to := (now/step + 1) * step
	points, err := m.repo.MonitoringHistory(ctx, id, from, to, step)
	if err != nil {
		http.Error(w, "monitoring history unavailable", http.StatusServiceUnavailable)
		return
	}
	visible := map[string]bool{"cpu": true, "memory": true, "disk": true, "speed": true}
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
		shown := points[:0]
		for i := range points {
			if !visible["cpu"] {
				points[i].CPU = nil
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
				p.CloudflareFailure != nil || p.AliDNSFailure != nil {
				shown = append(shown, p)
			}
		}
		points = shown
	}
	respondJSON(w, http.StatusOK, map[string]any{"points": points, "visible": visible, "from": from, "to": to, "step": step})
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
	w.Header().Set("Content-Security-Policy", "sandbox allow-scripts; default-src 'none'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+
		"'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	_, _ = io.WriteString(w, `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>监控图表</title><style>`+
		archive.Style+`</style></head><body><main id="charts"></main><script>`+archive.Script+`</script></body></html>`)
}
