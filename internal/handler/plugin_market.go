package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/logger"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

const (
	pluginRepositoryURL   = "https://raw.githubusercontent.com/violetaini/relaydock-plugins/main/"
	maxPluginArchive      = 4 << 20
	monitoringArchiveV100 = "74e5ba2e2fbde54f975f0ce75f707a4fc85e4afa5974ab108f95a1973564b5e8"
	monitoringArchiveV110 = "6eb7afc81f2acca0444ffde619d0380f79dde3c66f139879449405fb5029c387"
	monitoringArchiveV120 = "16d386c14a4ad02c56be4e0a52053c6f1137ca1fca444099547e8453e5b13fe9"
	monitoringArchiveV130 = "802d809041ebec233eeb0be22dce16509fa46801bdadf486d257342be6e76f78"
	monitoringArchiveV140 = "ddf37557909432645ad091ab4afb8886b43c15bd870bfeb3d5cad327a3f3f87a"
	monitoringArchiveV141 = "d5cbda8d9eb6a03f175edb54cdf0d6992eb3d4654829aa5aaf1567f291fb527c"
	monitoringArchiveV142 = "388dc00cd5ebb04764553d961bd450fa0feb66089b37d645279899dfa0c1bfe8"
	monitoringArchiveV143 = "50511ec1aab93a1ec01c48f9e7aeb9bb86442607c4a2539d6e097a32012b5d13"
	monitoringArchiveV144 = "0c06eb73b8b549110cd03fe15f4084b33dc62ea6e2b3e185eeb692c6bc88f2c7"
	streamingArchiveV100  = "cd67a12df4f427bfea51f6ce3a8708f491a9c98f14b2975703c9e3145faa7efe"
	streamingArchiveV101  = "146baba4290f4605b8a3d7f19c347336d633b44bc2e7f463144850d60144de8b"
	webSSHArchiveV100     = "59ee7dfb3ac87f8c7432bfdbc50b73394d192d0ecfe6d7f135aa35116ec0cac9"
	webSSHArchiveV101     = "fc6775c6c1087bbd0fa49f321ea54cef3be0bef2c8d16757c38594921ce2bf13"
	webSSHArchiveV102     = "3e2ce329e9d6f1835bcf6f3f395cfdafcab0b74b3e6f62e99a7be001de2e1cc8"
	webSSHArchiveV103     = "2c47f1f56a9a2aec06aa5c75f246ec92d77b4fbd95daf6f39490648bb3a8f551"
	webSSHArchiveV200     = "091fbe77c17de216c0a5fc1a676ef487f2237a072185d1c5fc77828d4bac6659"
	webSSHArchiveV201     = "7dc87156d7dcfb8c8e0968706b793ac5fc581310d52755a3b23baf290d0af7f6"
	webSSHArchiveV202     = "0f6c6cca3eb2b22898299f3944bb4afa8d1856bdb6e9a4f1f41e818240f4027b"
	webSSHArchiveV203     = "1acf80a708c36ad7c4cacafea5c054d69594e8de3b7879c9d4af13e23db09cf3"
	webSSHArchiveV204     = "65f5df20f3c8538becc90e79f15d30f5fcc70f9718868aebd33908a468642898"
	webSSHArchiveV205     = "fb1f32ad386d38b8451734f9caf91c34f764f4e167d81ae1bccbb3780c4fb9a1"
	webSSHArchiveV206     = "f6ae217c8cbbd47a443bf36e43a32c41cb02245719fde79a41fa4d7b553d4631"
	webSSHArchiveV207     = "3377ab0ee1e0dc8233985ae213edbf89297eb2eade29ccea0a851f80c0e48700"
	webSSHArchiveV208     = "ffa807fc5d6d76332a91110b8eacca1c07633e573a596e5ec9a309db505c04d2"
	webSSHArchiveV209     = "361d2bc8a7d73837a48ff50da28d3c6350dfc9b906daaab707465eef97df14fb"
)

var pluginName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
var pluginVersion = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)

type pluginCatalogEntry struct {
	storage.InstalledPlugin
	MinPanelVersion string `json:"min_panel_version,omitempty"`
	SHA256          string `json:"sha256"`
}

type pluginArchive struct {
	ID              string `json:"id"`
	Version         string `json:"version"`
	Capability      string `json:"capability"`
	MinPanelVersion string `json:"min_panel_version,omitempty"`
	Script          string `json:"script"`
	Style           string `json:"style"`
	Notices         string `json:"notices"`
}

type pluginMarketCard struct {
	storage.InstalledPlugin
	Installed             bool   `json:"installed"`
	Enabled               bool   `json:"enabled"`
	Public                bool   `json:"public,omitempty"`
	CanManage             bool   `json:"can_manage"`
	CanInstall            bool   `json:"can_install"`
	Compatible            bool   `json:"compatible"`
	MinPanelVersion       string `json:"min_panel_version,omitempty"`
	IncompatibleReason    string `json:"incompatible_reason,omitempty"`
	LatestVersion         string `json:"latest_version,omitempty"`
	LatestMinPanelVersion string `json:"latest_min_panel_version,omitempty"`
	UpdateAvailable       bool   `json:"update_available,omitempty"`
	UpdateBlockedReason   string `json:"update_blocked_reason,omitempty"`
}

type verifiedRenderer struct {
	version string
	csp     string
	html    string
}

type PluginMarket struct {
	repo                 *storage.TrafficRepository
	webSSH               *WebSSHHandler
	fetch                func(context.Context, string, int64) ([]byte, error)
	approvedDigest       func(id, version string) string
	panelVersion         func() string
	monitoring           *MonitoringCollector
	pushMonitoringConfig func(context.Context)

	mu       sync.Mutex
	catalog  []pluginCatalogEntry
	stale    bool
	nextRead time.Time

	installMu           sync.Mutex
	renderMu            sync.Mutex
	renderer            *verifiedRenderer
	nextRendererUpgrade time.Time
}

func NewPluginMarket(repo *storage.TrafficRepository, webSSH *WebSSHHandler) *PluginMarket {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &PluginMarket{repo: repo, webSSH: webSSH, approvedDigest: func(id, version string) string {
		if id == storage.MonitoringPluginID {
			switch version {
			case "1.0.0":
				return monitoringArchiveV100
			case "1.1.0":
				return monitoringArchiveV110
			case "1.2.0":
				return monitoringArchiveV120
			case "1.3.0":
				return monitoringArchiveV130
			case "1.4.0":
				return monitoringArchiveV140
			case "1.4.1":
				return monitoringArchiveV141
			case "1.4.2":
				return monitoringArchiveV142
			case "1.4.3":
				return monitoringArchiveV143
			case "1.4.4":
				return monitoringArchiveV144
			}
		}
		if id == storage.StreamingPluginID {
			switch version {
			case "1.0.0":
				return streamingArchiveV100
			case "1.0.1":
				return streamingArchiveV101
			}
		}
		if id == "webssh" {
			switch version {
			case "1.0.0":
				return webSSHArchiveV100
			case "1.0.1":
				return webSSHArchiveV101
			case "1.0.2":
				return webSSHArchiveV102
			case "1.0.3":
				return webSSHArchiveV103
			case "2.0.0":
				return webSSHArchiveV200
			case "2.0.1":
				return webSSHArchiveV201
			case "2.0.2":
				return webSSHArchiveV202
			case "2.0.3":
				return webSSHArchiveV203
			case "2.0.4":
				return webSSHArchiveV204
			case "2.0.5":
				return webSSHArchiveV205
			case "2.0.6":
				return webSSHArchiveV206
			case "2.0.7":
				return webSSHArchiveV207
			case "2.0.8":
				return webSSHArchiveV208
			case "2.0.9":
				return webSSHArchiveV209
			}
		}
		return ""
	}, fetch: func(ctx context.Context, path string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pluginRepositoryURL+path, nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || res.ContentLength > limit {
			return nil, fmt.Errorf("unexpected plugin repository response (%d)", res.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if err != nil || int64(len(data)) > limit {
			return nil, errors.New("could not read plugin repository response")
		}
		return data, nil
	}}
}

func supportedWebSSHCapability(capability string) bool {
	return capability == "webssh.v1" || capability == "webssh.v2"
}

func decodePluginJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing plugin JSON")
	}
	return nil
}

func parsePluginCatalog(raw []byte) ([]pluginCatalogEntry, error) {
	var file struct {
		Schema  int                  `json:"schema"`
		Plugins []pluginCatalogEntry `json:"plugins"`
	}
	if err := decodePluginJSON(raw, &file); err != nil || (file.Schema != 1 && file.Schema != 2) || len(file.Plugins) > 100 || file.Plugins == nil {
		return nil, errors.New("invalid plugin catalog")
	}
	seen := make(map[string]bool, len(file.Plugins))
	for _, entry := range file.Plugins {
		checksum, err := hex.DecodeString(entry.SHA256)
		if !pluginName.MatchString(entry.ID) || !pluginVersion.MatchString(entry.Version) || seen[entry.ID] ||
			err != nil || len(checksum) != sha256.Size || len(entry.Capability) > 64 ||
			(entry.MinPanelVersion != "" && !pluginVersion.MatchString(entry.MinPanelVersion)) ||
			strings.TrimSpace(entry.Name) == "" || len(entry.Name) > 160 ||
			strings.TrimSpace(entry.Publisher) == "" || len(entry.Publisher) > 160 || len(entry.Description) > 640 {
			return nil, errors.New("invalid plugin entry")
		}
		seen[entry.ID] = true
	}
	return file.Plugins, nil
}

func (m *PluginMarket) currentPanelVersion() string {
	if m != nil && m.panelVersion != nil {
		if v := strings.TrimPrefix(strings.TrimSpace(m.panelVersion()), "v"); v != "" {
			return v
		}
	}
	return strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
}

func meetsMinPanelVersion(current, required string) bool {
	req := strings.TrimPrefix(strings.TrimSpace(required), "v")
	if req == "" {
		return true
	}
	if !pluginVersion.MatchString(req) {
		return false
	}
	cur := strings.TrimPrefix(strings.TrimSpace(current), "v")
	if cur == "" {
		return false
	}
	return compareSemver(cur, req) >= 0
}

func minPanelVersionMessage(required, current string) string {
	req := strings.TrimPrefix(strings.TrimSpace(required), "v")
	cur := strings.TrimPrefix(strings.TrimSpace(current), "v")
	return fmt.Sprintf("需要主控 v%s 或更高版本（当前 v%s）", req, cur)
}

func supportedPluginCapability(id, capability string) bool {
	return (id == "webssh" && supportedWebSSHCapability(capability)) ||
		(id == storage.MonitoringPluginID && capability == "monitoring.v1") ||
		(id == storage.StreamingPluginID && capability == "streaming.v1")
}

func (m *PluginMarket) installable(entry pluginCatalogEntry) bool {
	if !supportedPluginCapability(entry.ID, entry.Capability) || len(entry.SHA256) != sha256.Size*2 {
		return false
	}
	if !meetsMinPanelVersion(m.currentPanelVersion(), entry.MinPanelVersion) {
		return false
	}
	pinned := ""
	if m.approvedDigest != nil {
		pinned = m.approvedDigest(entry.ID, entry.Version)
	}
	if pinned == "" {
		return false
	}
	return strings.EqualFold(entry.SHA256, pinned)
}

func (m *PluginMarket) pluginSettings(ctx context.Context, id string) (enabled, public bool, err error) {
	if id == storage.MonitoringPluginID {
		return m.repo.MonitoringSettings(ctx)
	}
	if id == storage.StreamingPluginID {
		return m.repo.StreamingSettings(ctx)
	}
	enabled, _, err = m.repo.WebSSHEnabled(ctx, 0)
	return
}

func verifyPluginArchive(id, version, digest string, raw []byte) (pluginArchive, error) {
	var archive pluginArchive
	sum := sha256.Sum256(raw)
	if len(raw) > maxPluginArchive || !strings.EqualFold(digest, hex.EncodeToString(sum[:])) {
		return archive, errors.New("untrusted plugin archive")
	}
	if err := decodePluginJSON(raw, &archive); err != nil || archive.ID != id || archive.Version != version ||
		!supportedPluginCapability(id, archive.Capability) ||
		(archive.MinPanelVersion != "" && !pluginVersion.MatchString(archive.MinPanelVersion)) ||
		archive.Script == "" || archive.Style == "" ||
		strings.Contains(strings.ToLower(archive.Script), "</script") || strings.Contains(strings.ToLower(archive.Style), "</style") {
		return archive, errors.New("invalid plugin renderer")
	}
	return archive, nil
}

func (m *PluginMarket) verifyArchiveForPanel(id, version, digest string, raw []byte) (pluginArchive, error) {
	archive, err := verifyPluginArchive(id, version, digest, raw)
	if err != nil {
		return archive, err
	}
	if !meetsMinPanelVersion(m.currentPanelVersion(), archive.MinPanelVersion) {
		return archive, errors.New(minPanelVersionMessage(archive.MinPanelVersion, m.currentPanelVersion()))
	}
	return archive, nil
}

func (m *PluginMarket) entries(ctx context.Context, force bool) ([]pluginCatalogEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !force && time.Now().Before(m.nextRead) {
		return m.catalog, m.stale
	}
	for _, catalogPath := range []string{"catalog-v2.json", "catalog.json"} {
		if raw, err := m.fetch(ctx, catalogPath, 128<<10); err == nil {
			if entries, err := parsePluginCatalog(raw); err == nil {
				m.catalog, m.stale = entries, false
				m.nextRead = time.Now().Add(5 * time.Minute)
				return m.catalog, false
			}
		}
	}
	m.stale = true
	m.nextRead = time.Now().Add(20 * time.Second)
	return m.catalog, true
}

func (m *PluginMarket) Catalog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := auth.BearerToken(r)
	if _, ok := m.webSSH.admin(r.Context(), token); !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	_, founder := m.webSSH.identity(r.Context(), token)
	var entries []pluginCatalogEntry
	var stale bool
	if r.URL.Query().Get("installed") != "1" {
		entries, stale = m.entries(r.Context(), r.URL.Query().Get("refresh") == "1")
	}
	catalogByID := make(map[string]pluginCatalogEntry, len(entries))
	for _, entry := range entries {
		catalogByID[entry.ID] = entry
	}
	installed, err := m.repo.InstalledPlugins(r.Context())
	if err != nil {
		http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
		return
	}
	currentPanelVer := m.currentPanelVersion()
	cards := make([]pluginMarketCard, 0, len(installed)+len(entries))
	seen := make(map[string]bool, len(installed))
	for _, plugin := range installed {
		enabled, public, err := m.pluginSettings(r.Context(), plugin.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
			return
		}
		if err == nil {
			card := pluginMarketCard{
				InstalledPlugin: plugin,
				Installed:       true,
				Enabled:         enabled,
				Public:          public,
				CanManage:       founder,
				Compatible:      true,
			}
			if latest, ok := catalogByID[plugin.ID]; ok && !stale {
				card.LatestVersion = latest.Version
				card.LatestMinPanelVersion = latest.MinPanelVersion
				if compareSemver(latest.Version, plugin.Version) > 0 {
					if !meetsMinPanelVersion(currentPanelVer, latest.MinPanelVersion) {
						card.UpdateBlockedReason = minPanelVersionMessage(latest.MinPanelVersion, currentPanelVer)
					} else if m.installable(latest) {
						card.UpdateAvailable = true
					}
				}
			}
			cards = append(cards, card)
			seen[plugin.ID] = true
		}
	}
	for _, entry := range entries {
		if !seen[entry.ID] {
			compatible := meetsMinPanelVersion(currentPanelVer, entry.MinPanelVersion)
			card := pluginMarketCard{
				InstalledPlugin: entry.InstalledPlugin,
				CanManage:       founder,
				Compatible:      compatible,
				MinPanelVersion: entry.MinPanelVersion,
				CanInstall:      founder && !stale && compatible && m.installable(entry),
			}
			if !compatible {
				card.IncompatibleReason = minPanelVersionMessage(entry.MinPanelVersion, currentPanelVer)
			}
			cards = append(cards, card)
		}
	}
	autoUpdateEnabled, err := m.repo.GetPluginsAutoUpdateEnabled(r.Context())
	if err != nil {
		http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"plugins":             cards,
		"catalog_unavailable": stale,
		"auto_update_enabled": autoUpdateEnabled,
		"panel_version":       currentPanelVer,
	})
}

func (m *PluginMarket) ConfigureAutoUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := auth.BearerToken(r)
	user, ok := m.webSSH.identity(r.Context(), token)
	if !ok || !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Enabled == nil {
		http.Error(w, "invalid auto-update payload", http.StatusBadRequest)
		return
	}
	if err := m.repo.SetPluginsAutoUpdateEnabled(r.Context(), *req.Enabled); err != nil {
		http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
		return
	}
	logger.Info("Plugin auto-update setting updated", "operator", user.Username, "enabled", *req.Enabled)
	if *req.Enabled {
		go m.AutoUpgradeInstalled(context.Background())
	}
	respondJSON(w, http.StatusOK, map[string]any{"enabled": *req.Enabled})
}

func (m *PluginMarket) Install(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := auth.BearerToken(r)
	user, ok := m.webSSH.identity(r.Context(), token)
	if !ok || !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := r.PathValue("plugin")
	entries, stale := m.entries(r.Context(), false)
	if stale {
		http.Error(w, "plugin catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, entry := range entries {
		if entry.ID != id {
			continue
		}
		if !meetsMinPanelVersion(m.currentPanelVersion(), entry.MinPanelVersion) {
			http.Error(w, minPanelVersionMessage(entry.MinPanelVersion, m.currentPanelVersion()), http.StatusConflict)
			return
		}
		if !m.installable(entry) {
			continue
		}
		m.installMu.Lock()
		defer m.installMu.Unlock()
		if _, err := m.repo.InstalledPluginVersion(r.Context(), id); !errors.Is(err, sql.ErrNoRows) {
			if err == nil {
				http.Error(w, "plugin is already installed", http.StatusConflict)
			} else {
				http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		raw, err := m.fetch(r.Context(), "packages/"+entry.ID+"-"+entry.Version+".json", maxPluginArchive)
		if err != nil {
			http.Error(w, "plugin download failed", http.StatusBadGateway)
			return
		}
		if _, err := m.verifyArchiveForPanel(entry.ID, entry.Version, entry.SHA256, raw); err != nil {
			if strings.Contains(err.Error(), "需要主控") {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			http.Error(w, "plugin verification failed", http.StatusBadGateway)
			return
		}
		m.webSSH.lifecycle.Lock()
		defer m.webSSH.lifecycle.Unlock()
		if active, ok := m.webSSH.identity(r.Context(), token); !ok || active.Username != user.Username {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		created, err := m.repo.InstallPlugin(r.Context(), user.Username, entry.InstalledPlugin, raw)
		if err != nil {
			http.Error(w, "plugin installation failed", http.StatusServiceUnavailable)
			return
		}
		if !created {
			http.Error(w, "plugin is already installed", http.StatusConflict)
			return
		}
		if id == storage.MonitoringPluginID {
			m.monitoringLifecycleChanged()
		}
		if id == storage.StreamingPluginID {
			m.streamingLifecycleChanged()
		}
		enabled, public, err := m.pluginSettings(r.Context(), id)
		if err != nil {
			http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
			return
		}
		logger.Info("Plugin installed", "operator", user.Username, "plugin", id, "version", entry.Version, "capability", entry.Capability)
		respondJSON(w, http.StatusCreated, pluginMarketCard{
			InstalledPlugin: entry.InstalledPlugin,
			Installed:       true,
			Enabled:         enabled,
			Public:          public,
			CanManage:       true,
			Compatible:      true,
			MinPanelVersion: entry.MinPanelVersion,
		})
		return
	}
	http.Error(w, "plugin unavailable or incompatible", http.StatusNotFound)
}

func (m *PluginMarket) applyPluginUpgrade(ctx context.Context, installedVersion string, entry pluginCatalogEntry, operator, token string) (upgraded bool, status int, message string) {
	if !meetsMinPanelVersion(m.currentPanelVersion(), entry.MinPanelVersion) {
		return false, http.StatusConflict, minPanelVersionMessage(entry.MinPanelVersion, m.currentPanelVersion())
	}
	raw, err := m.fetch(ctx, "packages/"+entry.ID+"-"+entry.Version+".json", maxPluginArchive)
	if err != nil {
		return false, http.StatusBadGateway, "plugin download failed"
	}
	if _, err := m.verifyArchiveForPanel(entry.ID, entry.Version, entry.SHA256, raw); err != nil {
		if strings.Contains(err.Error(), "需要主控") {
			return false, http.StatusConflict, err.Error()
		}
		return false, http.StatusBadGateway, "plugin verification failed"
	}
	m.installMu.Lock()
	defer m.installMu.Unlock()
	if m.webSSH != nil {
		m.webSSH.lifecycle.Lock()
		defer m.webSSH.lifecycle.Unlock()
	}
	if operator != "" {
		if m.webSSH == nil {
			return false, http.StatusForbidden, "forbidden"
		}
		if active, ok := m.webSSH.identity(ctx, token); !ok || active.Username != operator {
			return false, http.StatusForbidden, "forbidden"
		}
	}
	changed, err := m.repo.ReplaceInstalledPlugin(ctx, installedVersion, entry.InstalledPlugin, raw)
	if err != nil {
		return false, http.StatusServiceUnavailable, "plugin upgrade failed"
	}
	if changed {
		if entry.ID == "webssh" {
			m.renderMu.Lock()
			m.renderer = nil
			m.renderMu.Unlock()
		}
		if operator != "" {
			logger.Info("Plugin upgraded", "operator", operator, "plugin", entry.ID, "from", installedVersion, "version", entry.Version, "capability", entry.Capability)
		} else {
			logger.Info("Plugin auto-upgraded", "plugin", entry.ID, "from", installedVersion, "version", entry.Version, "capability", entry.Capability)
		}
	}
	return changed, http.StatusOK, ""
}

func (m *PluginMarket) Upgrade(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := auth.BearerToken(r)
	user, ok := m.webSSH.identity(r.Context(), token)
	if !ok || !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := r.PathValue("plugin")
	if !pluginName.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	installed, err := m.repo.InstalledPluginVersion(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
		return
	}
	entries, stale := m.entries(r.Context(), true)
	if stale {
		http.Error(w, "plugin catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, entry := range entries {
		if entry.ID != id {
			continue
		}
		if compareSemver(entry.Version, installed) > 0 && !meetsMinPanelVersion(m.currentPanelVersion(), entry.MinPanelVersion) {
			http.Error(w, minPanelVersionMessage(entry.MinPanelVersion, m.currentPanelVersion()), http.StatusConflict)
			return
		}
		if !m.installable(entry) {
			continue
		}
		if compareSemver(entry.Version, installed) <= 0 {
			enabled, public, err := m.pluginSettings(r.Context(), id)
			if err != nil {
				http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
				return
			}
			respondJSON(w, http.StatusOK, pluginMarketCard{
				InstalledPlugin: entry.InstalledPlugin, Installed: true, Enabled: enabled, Public: public, CanManage: true, Compatible: true, MinPanelVersion: entry.MinPanelVersion, LatestVersion: entry.Version, LatestMinPanelVersion: entry.MinPanelVersion,
			})
			return
		}
		_, errStatus, errMsg := m.applyPluginUpgrade(r.Context(), installed, entry, user.Username, token)
		if errStatus != http.StatusOK {
			http.Error(w, errMsg, errStatus)
			return
		}
		enabled, public, err := m.pluginSettings(r.Context(), id)
		if err != nil {
			http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
			return
		}
		respondJSON(w, http.StatusOK, pluginMarketCard{
			InstalledPlugin: entry.InstalledPlugin, Installed: true, Enabled: enabled, Public: public, CanManage: true, Compatible: true, MinPanelVersion: entry.MinPanelVersion, LatestVersion: entry.Version, LatestMinPanelVersion: entry.MinPanelVersion,
		})
		return
	}
	http.Error(w, "plugin unavailable or incompatible", http.StatusNotFound)
}

func (m *PluginMarket) Uninstall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := auth.BearerToken(r)
	user, ok := m.webSSH.identity(r.Context(), token)
	if !ok || !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := r.PathValue("plugin")
	if !pluginName.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	m.webSSH.lifecycle.Lock()
	defer m.webSSH.lifecycle.Unlock()
	if active, ok := m.webSSH.identity(r.Context(), token); !ok || active.Username != user.Username {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	removed, err := m.repo.RemovePlugin(r.Context(), user.Username, id)
	if err != nil {
		http.Error(w, "plugin removal failed", http.StatusServiceUnavailable)
		return
	}
	if removed {
		if id == storage.MonitoringPluginID {
			m.monitoringLifecycleChanged()
		}
		if id == storage.StreamingPluginID {
			m.streamingLifecycleChanged()
		}
		if id == "webssh" {
			m.webSSH.revokeSessions(0)
			m.renderMu.Lock()
			m.renderer = nil
			m.renderMu.Unlock()
		}
		logger.Info("Plugin uninstalled", "operator", user.Username, "plugin", id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// AutoUpgradeInstalled 检查所有已安装插件并在启用了自动更新时后台升级到最新兼容版本。
func (m *PluginMarket) AutoUpgradeInstalled(ctx context.Context) int {
	if ctx == nil || ctx.Err() != nil || m == nil || m.repo == nil {
		return 0
	}
	enabled, err := m.repo.GetPluginsAutoUpdateEnabled(ctx)
	if err != nil || !enabled {
		return 0
	}
	installed, err := m.repo.InstalledPlugins(ctx)
	if err != nil || len(installed) == 0 {
		return 0
	}
	entries, stale := m.entries(ctx, true)
	if stale {
		return 0
	}
	catalogByID := make(map[string]pluginCatalogEntry, len(entries))
	for _, entry := range entries {
		catalogByID[entry.ID] = entry
	}
	upgraded := 0
	for _, plugin := range installed {
		if ctx.Err() != nil {
			break
		}
		entry, ok := catalogByID[plugin.ID]
		if !ok || compareSemver(entry.Version, plugin.Version) <= 0 {
			continue
		}
		if !meetsMinPanelVersion(m.currentPanelVersion(), entry.MinPanelVersion) {
			logger.Info("Plugin auto-upgrade skipped: panel version too old", "plugin", plugin.ID, "from", plugin.Version, "target", entry.Version, "min_panel_version", entry.MinPanelVersion, "panel_version", m.currentPanelVersion())
			continue
		}
		if !m.installable(entry) {
			continue
		}
		download, cancel := context.WithTimeout(ctx, 15*time.Second)
		changed, errStatus, errMsg := m.applyPluginUpgrade(download, plugin.Version, entry, "", "")
		cancel()
		if errStatus != http.StatusOK {
			logger.Warn("Plugin auto-upgrade failed", "plugin", plugin.ID, "from", plugin.Version, "target", entry.Version, "status", errStatus, "reason", errMsg)
			continue
		}
		if changed {
			upgraded++
		}
	}
	return upgraded
}

// StartAutoUpdater 启动已安装插件的后台自动更新调度器。
func (m *PluginMarket) StartAutoUpdater(ctx context.Context) {
	if m == nil || m.repo == nil {
		return
	}
	initialTimer := time.NewTimer(10 * time.Second)
	defer initialTimer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-initialTimer.C:
		m.AutoUpgradeInstalled(ctx)
	}

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.AutoUpgradeInstalled(ctx)
		}
	}
}

func (m *PluginMarket) webSSHRenderer(ctx context.Context) (*verifiedRenderer, error) {
	m.renderMu.Lock()
	defer m.renderMu.Unlock()
	version, err := m.repo.InstalledPluginVersion(ctx, "webssh")
	if err != nil {
		return nil, err
	}
	if m.renderer != nil && m.renderer.version == version {
		return m.renderer, nil
	}
	version, storedDigest, raw, err := m.repo.InstalledPluginArchive(ctx, "webssh")
	if err != nil {
		return nil, err
	}
	expectedDigest := ""
	if m.approvedDigest != nil {
		expectedDigest = m.approvedDigest("webssh", version)
	}
	if expectedDigest == "" {
		expectedDigest = storedDigest
	}
	archive, err := verifyPluginArchive("webssh", version, expectedDigest, raw)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(archive.Script))
	m.renderer = &verifiedRenderer{
		version: version,
		csp: "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) +
			"'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'",
		html: "<!doctype html><html><head><meta charset=utf-8><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Agent WebSSH</title><style>" + archive.Style +
			"</style></head><body><div id=terminal></div><script>" + archive.Script + "</script></body></html>",
	}
	return m.renderer, nil
}

// The renderer contains public resources only. Authorization and credentials
// stay in the parent page and in the separate, founder-only session endpoints.
func (m *PluginMarket) WebSSHRenderer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	renderer, err := m.webSSHRenderer(r.Context())
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "plugin verification failed", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", renderer.csp)
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	_, _ = io.WriteString(w, renderer.html)
}
