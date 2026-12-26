package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestStreamingPluginLifecycleDecoupledFromMonitoring(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "streaming-plugin.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	if err := repo.CreateUser(ctx, "founder", "", "", "unused", storage.RoleAdmin, ""); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	tokens := auth.NewTokenStore(time.Hour)
	token, _, err := tokens.Issue("founder")
	if err != nil {
		t.Fatalf("Issue token: %v", err)
	}

	bundle := []byte(`{"id":"streaming","version":"1.0.0","capability":"streaming.v1","script":"void 0","style":"body{}","notices":""}`)
	sum := sha256.Sum256(bundle)
	digest := hex.EncodeToString(sum[:])

	market := NewPluginMarket(repo, NewWebSSHHandler(tokens, repo, &RemoteWSHandler{}))
	market.approvedDigest = func(id, version string) string {
		if id == storage.StreamingPluginID && version == "1.0.0" {
			return digest
		}
		return ""
	}
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		switch path {
		case "catalog.json":
			return []byte(fmt.Sprintf(`{"schema":1,"plugins":[{"id":"streaming","version":"1.0.0","capability":"streaming.v1","name":"Streaming","publisher":"RelayDock","description":"Unlock check","sha256":"%s"}]}`, digest)), nil
		case "packages/streaming-1.0.0.json":
			return bundle, nil
		default:
			return nil, fmt.Errorf("unexpected fetch %q", path)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/admin/plugins/{plugin}/install", market.Install)
	mux.HandleFunc("DELETE /api/admin/plugins/{plugin}/installation", market.Uninstall)
	mux.HandleFunc("PUT /api/admin/plugins/streaming", market.ConfigureStreamingPlugin)
	mux.HandleFunc("GET /api/admin/streaming", market.AdminStreaming)
	mux.HandleFunc("PUT /api/admin/streaming", market.AdminConfigureStreaming)
	mux.HandleFunc("GET /api/plugins/streaming/renderer", market.StreamingRenderer)

	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", "https://panel.example")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Before installation: API and renderer are 404, agent updates disabled.
	if rec := call("GET", "/api/admin/streaming", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 before install, got %d", rec.Code)
	}
	if rec := call("GET", "/api/plugins/streaming/renderer", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected renderer 404 before install, got %d", rec.Code)
	}
	updates := map[string]string{}
	streamingAgentUpdates(ctx, repo, 1, updates)
	if updates["streaming_enabled"] != "0" {
		t.Fatalf("expected streaming_enabled=0 before install, got %#v", updates)
	}

	// Install streaming plugin WITHOUT monitoring plugin installed.
	if rec := call("POST", "/api/admin/plugins/streaming/install", ""); rec.Code != http.StatusCreated {
		t.Fatalf("install failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/api/plugins/streaming/renderer", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `id="streaming"`) {
		t.Fatalf("expected renderer 200 after install, got %d", rec.Code)
	}
	rec := call("GET", "/api/admin/streaming", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected admin streaming 200 without monitoring, got %d %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Config storage.StreamingConfig `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || !payload.Config.Enabled || !payload.Config.Public {
		t.Fatalf("expected newly installed streaming plugin enabled+public, got %+v err=%v", payload.Config, err)
	}
	updates = map[string]string{}
	streamingAgentUpdates(ctx, repo, 1, updates)
	if updates["streaming_enabled"] != "1" {
		t.Fatalf("expected streaming_enabled=1 after install, got %#v", updates)
	}

	// Disable plugin via marketplace switch.
	if rec := call("PUT", "/api/admin/plugins/streaming", `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("disable failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/api/admin/streaming", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when disabled, got %d", rec.Code)
	}
	updates = map[string]string{}
	streamingAgentUpdates(ctx, repo, 1, updates)
	if updates["streaming_enabled"] != "0" {
		t.Fatalf("expected streaming_enabled=0 when disabled, got %#v", updates)
	}

	// Uninstall cleans up flags and keeps endpoints closed.
	if rec := call("DELETE", "/api/admin/plugins/streaming/installation", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("uninstall failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, _, err := repo.StreamingSettings(ctx); err == nil {
		t.Fatal("expected StreamingSettings error after uninstall")
	}
}

func TestPluginMinPanelVersionEnforcement(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "plugin-min-version.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	if err := repo.CreateUser(ctx, "founder", "", "", "unused", storage.RoleAdmin, ""); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	tokens := auth.NewTokenStore(time.Hour)
	token, _, err := tokens.Issue("founder")
	if err != nil {
		t.Fatalf("Issue token: %v", err)
	}

	streamingBundle := []byte(`{"id":"streaming","version":"1.0.0","capability":"streaming.v1","min_panel_version":"0.6.164","script":"void 0","style":"body{}","notices":""}`)
	streamingSum := sha256.Sum256(streamingBundle)
	streamingDigest := hex.EncodeToString(streamingSum[:])

	websshV1 := []byte(`{"id":"webssh","version":"2.0.0","capability":"webssh.v2","script":"void 0","style":"body{}","notices":""}`)
	websshV1Sum := sha256.Sum256(websshV1)
	websshV1Digest := hex.EncodeToString(websshV1Sum[:])

	websshV2 := []byte(`{"id":"webssh","version":"2.1.0","capability":"webssh.v2","min_panel_version":"0.6.164","script":"void 0","style":"body{}","notices":""}`)
	websshV2Sum := sha256.Sum256(websshV2)
	websshV2Digest := hex.EncodeToString(websshV2Sum[:])

	// Pre-install webssh v2.0.0 to test upgrade gating too.
	if ok, err := repo.InstallPlugin(ctx, "founder", storage.InstalledPlugin{
		ID: "webssh", Version: "2.0.0", Name: "Agent WebSSH", Publisher: "RelayDock", Description: "Term", Capability: "webssh.v2",
	}, websshV1); err != nil || !ok {
		t.Fatalf("seed webssh: ok=%v err=%v", ok, err)
	}

	currentPanel := "0.6.163"
	market := NewPluginMarket(repo, NewWebSSHHandler(tokens, repo, &RemoteWSHandler{}))
	market.panelVersion = func() string { return currentPanel }
	market.approvedDigest = func(id, version string) string {
		if id == storage.StreamingPluginID && version == "1.0.0" {
			return streamingDigest
		}
		if id == "webssh" && version == "2.1.0" {
			return websshV2Digest
		}
		return ""
	}
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		switch path {
		case "catalog-v2.json":
			return []byte(fmt.Sprintf(`{"schema":2,"plugins":[
				{"id":"webssh","version":"2.1.0","capability":"webssh.v2","min_panel_version":"0.6.164","name":"Agent WebSSH","publisher":"RelayDock","description":"Term","sha256":"%s"},
				{"id":"streaming","version":"1.0.0","capability":"streaming.v1","min_panel_version":"0.6.164","name":"Streaming","publisher":"RelayDock","description":"Unlock check","sha256":"%s"}
			]}`, websshV2Digest, streamingDigest)), nil
		case "packages/streaming-1.0.0.json":
			return streamingBundle, nil
		case "packages/webssh-2.1.0.json":
			return websshV2, nil
		default:
			return nil, fmt.Errorf("unexpected fetch %q", path)
		}
	}
	_ = websshV1Digest

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/plugins", market.Catalog)
	mux.HandleFunc("POST /api/admin/plugins/{plugin}/install", market.Install)
	mux.HandleFunc("POST /api/admin/plugins/{plugin}/upgrade", market.Upgrade)

	call := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://panel.example"+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", "https://panel.example")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Old panel (0.6.163): catalog flags incompatible / update blocked, install & upgrade return 409, auto-upgrade skips.
	rec := call("GET", "/api/admin/plugins?refresh=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("catalog failed: %d %s", rec.Code, rec.Body.String())
	}
	var cat struct {
		PanelVersion string             `json:"panel_version"`
		Plugins      []pluginMarketCard `json:"plugins"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("unmarshal catalog: %v", err)
	}
	if cat.PanelVersion != "0.6.163" {
		t.Fatalf("expected panel_version=0.6.163, got %q", cat.PanelVersion)
	}
	for _, p := range cat.Plugins {
		if p.ID == "streaming" && (p.Compatible || p.CanInstall || p.MinPanelVersion != "0.6.164" || p.IncompatibleReason == "") {
			t.Fatalf("expected streaming incompatible on 0.6.163, got %+v", p)
		}
		if p.ID == "webssh" && (p.UpdateAvailable || p.LatestMinPanelVersion != "0.6.164" || p.UpdateBlockedReason == "") {
			t.Fatalf("expected webssh upgrade blocked on 0.6.163, got %+v", p)
		}
	}
	if rec := call("POST", "/api/admin/plugins/streaming/install"); rec.Code != http.StatusConflict {
		t.Fatalf("expected install 409 on 0.6.163, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("POST", "/api/admin/plugins/webssh/upgrade"); rec.Code != http.StatusConflict {
		t.Fatalf("expected upgrade 409 on 0.6.163, got %d %s", rec.Code, rec.Body.String())
	}
	if upgraded := market.AutoUpgradeInstalled(ctx); upgraded != 0 {
		t.Fatalf("expected 0 auto-upgrades on 0.6.163, got %d", upgraded)
	}

	// Archive-level verification rejects even if catalog omitted min_panel_version.
	if _, err := market.verifyArchiveForPanel("streaming", "1.0.0", streamingDigest, streamingBundle); err == nil {
		t.Fatal("expected verifyArchiveForPanel to reject archive requiring 0.6.164 on 0.6.163")
	}

	// Upgraded panel (0.6.164): both streaming install and webssh upgrade succeed.
	currentPanel = "0.6.164"
	if rec := call("POST", "/api/admin/plugins/streaming/install"); rec.Code != http.StatusCreated {
		t.Fatalf("expected install 201 on 0.6.164, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("POST", "/api/admin/plugins/webssh/upgrade"); rec.Code != http.StatusOK {
		t.Fatalf("expected upgrade 200 on 0.6.164, got %d %s", rec.Code, rec.Body.String())
	}
}
