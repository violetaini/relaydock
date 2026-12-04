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
)

const (
	pluginRepositoryURL = "https://raw.githubusercontent.com/violetaini/relaydock-plugins/main/"
	maxPluginArchive    = 2 << 20
	webSSHArchiveV100   = "59ee7dfb3ac87f8c7432bfdbc50b73394d192d0ecfe6d7f135aa35116ec0cac9"
	webSSHArchiveV101   = "fc6775c6c1087bbd0fa49f321ea54cef3be0bef2c8d16757c38594921ce2bf13"
	webSSHArchiveV102   = "3e2ce329e9d6f1835bcf6f3f395cfdafcab0b74b3e6f62e99a7be001de2e1cc8"
	webSSHArchiveV103   = "2c47f1f56a9a2aec06aa5c75f246ec92d77b4fbd95daf6f39490648bb3a8f551"
	webSSHVersion       = "1.0.3"
)

var pluginName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
var pluginVersion = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)

type pluginCatalogEntry struct {
	storage.InstalledPlugin
	SHA256 string `json:"sha256"`
}

type pluginArchive struct {
	ID         string `json:"id"`
	Version    string `json:"version"`
	Capability string `json:"capability"`
	Script     string `json:"script"`
	Style      string `json:"style"`
	Notices    string `json:"notices"`
}

type pluginMarketCard struct {
	storage.InstalledPlugin
	Installed  bool `json:"installed"`
	Enabled    bool `json:"enabled"`
	CanManage  bool `json:"can_manage"`
	CanInstall bool `json:"can_install"`
}

type verifiedRenderer struct {
	version string
	csp     string
	html    string
}

type PluginMarket struct {
	repo           *storage.TrafficRepository
	webSSH         *WebSSHHandler
	fetch          func(context.Context, string, int64) ([]byte, error)
	approvedDigest func(id, version string) string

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
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &PluginMarket{repo: repo, webSSH: webSSH, approvedDigest: func(id, version string) string {
		if id == "webssh" {
			switch version {
			case "1.0.0":
				return webSSHArchiveV100
			case "1.0.1":
				return webSSHArchiveV101
			case "1.0.2":
				return webSSHArchiveV102
			case webSSHVersion:
				return webSSHArchiveV103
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
	if err := decodePluginJSON(raw, &file); err != nil || file.Schema != 1 || len(file.Plugins) > 100 || file.Plugins == nil {
		return nil, errors.New("invalid plugin catalog")
	}
	seen := make(map[string]bool, len(file.Plugins))
	for _, entry := range file.Plugins {
		checksum, err := hex.DecodeString(entry.SHA256)
		if !pluginName.MatchString(entry.ID) || !pluginVersion.MatchString(entry.Version) || seen[entry.ID] ||
			err != nil || len(checksum) != sha256.Size || len(entry.Capability) > 64 ||
			strings.TrimSpace(entry.Name) == "" || len(entry.Name) > 160 ||
			strings.TrimSpace(entry.Publisher) == "" || len(entry.Publisher) > 160 || len(entry.Description) > 640 {
			return nil, errors.New("invalid plugin entry")
		}
		seen[entry.ID] = true
	}
	return file.Plugins, nil
}

func (m *PluginMarket) installable(entry pluginCatalogEntry) bool {
	return entry.ID == "webssh" && entry.Capability == "webssh.v1" && entry.SHA256 == m.approvedDigest(entry.ID, entry.Version)
}

func verifyPluginArchive(id, version, digest string, raw []byte) (pluginArchive, error) {
	var archive pluginArchive
	sum := sha256.Sum256(raw)
	if id != "webssh" || len(raw) > maxPluginArchive || digest != hex.EncodeToString(sum[:]) {
		return archive, errors.New("untrusted plugin archive")
	}
	if err := decodePluginJSON(raw, &archive); err != nil || archive.ID != id || archive.Version != version ||
		archive.Capability != "webssh.v1" || archive.Script == "" || archive.Style == "" ||
		strings.Contains(strings.ToLower(archive.Script), "</script") || strings.Contains(strings.ToLower(archive.Style), "</style") {
		return archive, errors.New("invalid plugin renderer")
	}
	return archive, nil
}

func (m *PluginMarket) entries(ctx context.Context) ([]pluginCatalogEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Now().Before(m.nextRead) {
		return m.catalog, m.stale
	}
	if raw, err := m.fetch(ctx, "catalog.json", 128<<10); err == nil {
		if entries, err := parsePluginCatalog(raw); err == nil {
			m.catalog, m.stale = entries, false
			m.nextRead = time.Now().Add(5 * time.Minute)
			return m.catalog, false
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
		entries, stale = m.entries(r.Context())
	}
	installed, err := m.repo.InstalledPlugins(r.Context())
	if err != nil {
		http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
		return
	}
	cards := make([]pluginMarketCard, 0, len(installed)+len(entries))
	seen := make(map[string]bool, len(installed))
	for _, plugin := range installed {
		enabled, _, err := m.repo.WebSSHEnabled(r.Context(), 0)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
			return
		}
		if err == nil {
			cards = append(cards, pluginMarketCard{InstalledPlugin: plugin, Installed: true, Enabled: enabled, CanManage: founder})
			seen[plugin.ID] = true
		}
	}
	for _, entry := range entries {
		if !seen[entry.ID] {
			cards = append(cards, pluginMarketCard{InstalledPlugin: entry.InstalledPlugin, CanManage: founder, CanInstall: founder && !stale && m.installable(entry)})
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"plugins": cards, "catalog_unavailable": stale})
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
	entries, stale := m.entries(r.Context())
	if stale {
		http.Error(w, "plugin catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, entry := range entries {
		if entry.ID != id || !m.installable(entry) {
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
		if _, err := verifyPluginArchive(entry.ID, entry.Version, entry.SHA256, raw); err != nil {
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
		enabled, _, err := m.repo.WebSSHEnabled(r.Context(), 0)
		if err != nil {
			http.Error(w, "plugin settings unavailable", http.StatusServiceUnavailable)
			return
		}
		logger.Info("Plugin installed", "operator", user.Username, "plugin", id, "version", entry.Version)
		respondJSON(w, http.StatusCreated, pluginMarketCard{InstalledPlugin: entry.InstalledPlugin, Installed: true, Enabled: enabled, CanManage: true})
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

func (m *PluginMarket) upgradeWebSSHRenderer(ctx context.Context, installed string) (string, error) {
	digest := m.approvedDigest("webssh", webSSHVersion)
	if (installed == "" || installed == webSSHVersion) || digest == "" || time.Now().Before(m.nextRendererUpgrade) {
		return installed, nil
	}
	m.nextRendererUpgrade = time.Now().Add(time.Minute)
	download, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := m.fetch(download, "packages/webssh-"+webSSHVersion+".json", maxPluginArchive)
	if err != nil {
		return installed, nil
	}
	if _, err := verifyPluginArchive("webssh", webSSHVersion, digest, raw); err != nil {
		return installed, nil
	}
	upgraded, err := m.repo.ReplaceInstalledPluginArchive(ctx, "webssh", installed, webSSHVersion, raw)
	if err != nil {
		return installed, nil
	}
	if upgraded {
		logger.Info("Plugin upgraded", "plugin", "webssh", "version", webSSHVersion)
		return webSSHVersion, nil
	}
	return m.repo.InstalledPluginVersion(ctx, "webssh")
}

func (m *PluginMarket) webSSHRenderer(ctx context.Context) (*verifiedRenderer, error) {
	m.renderMu.Lock()
	defer m.renderMu.Unlock()
	version, err := m.repo.InstalledPluginVersion(ctx, "webssh")
	if err != nil {
		return nil, err
	}
	version, err = m.upgradeWebSSHRenderer(ctx, version)
	if err != nil {
		return nil, err
	}
	if m.renderer != nil && m.renderer.version == version {
		return m.renderer, nil
	}
	version, raw, err := m.repo.InstalledPluginArchive(ctx, "webssh")
	if err != nil {
		return nil, err
	}
	archive, err := verifyPluginArchive("webssh", version, m.approvedDigest("webssh", version), raw)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(archive.Script))
	m.renderer = &verifiedRenderer{
		version: version,
		csp: "sandbox allow-scripts; default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) +
			"'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'",
		html: "<!doctype html><html><head><meta charset=utf-8><title>Agent WebSSH</title><style>" + archive.Style +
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
	_, _ = io.WriteString(w, renderer.html)
}
