package handler

import (
	"context"
	"crypto/sha256"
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

func TestPluginAutoUpdateSettingAndBackgroundUpgrade(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "plugin-auto-update.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	for _, user := range []string{"founder-admin", "other-admin"} {
		if err := repo.CreateUser(ctx, user, "", "", "unused", storage.RoleAdmin, ""); err != nil {
			t.Fatalf("CreateUser %s: %v", user, err)
		}
	}
	tokens := auth.NewTokenStore(time.Hour)
	founderToken, _, err := tokens.Issue("founder-admin")
	if err != nil {
		t.Fatalf("token founder: %v", err)
	}
	adminToken, _, err := tokens.Issue("other-admin")
	if err != nil {
		t.Fatalf("token admin: %v", err)
	}

	h := NewWebSSHHandler(tokens, repo, &RemoteWSHandler{})
	market := NewPluginMarket(repo, h)

	v2Bundle := []byte(`{"id":"webssh","version":"2.0.0","capability":"webssh.v2","script":"console.log('v2.0.0')","style":"body{}","notices":"v2"}`)
	v2Digest := fmt.Sprintf("%x", sha256.Sum256(v2Bundle))
	v21Bundle := []byte(`{"id":"webssh","version":"2.0.1","capability":"webssh.v2","script":"console.log('v2.0.1')","style":"body{font-family:serif}","notices":"v2.0.1"}`)
	v21Digest := fmt.Sprintf("%x", sha256.Sum256(v21Bundle))

	serveVersion := "2.0.0"
	market.approvedDigest = func(id, version string) string {
		if id == "webssh" && version == "2.0.0" {
			return v2Digest
		}
		if id == "webssh" && version == "2.0.1" {
			return v21Digest
		}
		return ""
	}
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		switch path {
		case "catalog.json":
			digest := v2Digest
			if serveVersion == "2.0.1" {
				digest = v21Digest
			}
			return []byte(fmt.Sprintf(`{"schema":1,"plugins":[{"id":"webssh","version":"%s","capability":"webssh.v2","name":"Agent WebSSH","publisher":"RelayDock","description":"Terminal","sha256":"%s"}]}`, serveVersion, digest)), nil
		case "packages/webssh-2.0.0.json":
			return v2Bundle, nil
		case "packages/webssh-2.0.1.json":
			return v21Bundle, nil
		default:
			return nil, fmt.Errorf("unexpected fetch path %q", path)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/plugins", market.Catalog)
	mux.HandleFunc("POST /api/admin/plugins/{plugin}/install", market.Install)
	mux.HandleFunc("PUT /api/admin/plugins/auto-update", market.ConfigureAutoUpdate)
	mux.HandleFunc("GET /api/plugins/webssh/renderer", market.WebSSHRenderer)

	call := func(method, path, token, origin, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Catalog defaults auto_update_enabled to true, and installs v2.0.0
	origin := "https://panel.example"
	if rec := call("POST", "/api/admin/plugins/webssh/install", founderToken, origin, ""); rec.Code != http.StatusCreated {
		t.Fatalf("install failed: %d %s", rec.Code, rec.Body.String())
	}
	rec := call("GET", "/api/admin/plugins?installed=1", founderToken, "", "")
	var cat struct {
		AutoUpdateEnabled bool `json:"auto_update_enabled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil || !cat.AutoUpdateEnabled {
		t.Fatalf("expected auto_update_enabled=true, got %d %s err=%v", rec.Code, rec.Body.String(), err)
	}

	// 2. Non-founder admin and cross-origin cannot change auto-update setting
	if rec := call("PUT", "/api/admin/plugins/auto-update", adminToken, origin, `{"enabled":false}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-founder, got %d", rec.Code)
	}
	if rec := call("PUT", "/api/admin/plugins/auto-update", founderToken, "https://evil.example", `{"enabled":false}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin, got %d", rec.Code)
	}

	// 3. Disabling stops both AutoUpgradeInstalled and WebSSHRenderer silent upgrades
	if rec := call("PUT", "/api/admin/plugins/auto-update", founderToken, origin, `{"enabled":false}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("disable failed: %d %s", rec.Code, rec.Body.String())
	}
	serveVersion = "2.0.1"
	market.nextRead = time.Time{}
	market.nextRendererUpgrade = time.Time{}
	if count := market.AutoUpgradeInstalled(context.Background()); count != 0 {
		t.Fatalf("expected 0 auto-upgrades when disabled, got %d", count)
	}
	if rec := call("GET", "/api/plugins/webssh/renderer", "", "", ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "v2.0.1") {
		t.Fatalf("expected renderer to stay at 2.0.0 when auto-update disabled, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Re-enabling updates installed plugin to 2.0.1 and invalidates cached renderer
	if rec := call("PUT", "/api/admin/plugins/auto-update", founderToken, origin, `{"enabled":true}`); rec.Code != http.StatusOK {
		t.Fatalf("re-enable failed: %d %s", rec.Code, rec.Body.String())
	}
	// ConfigureAutoUpdate may already trigger AutoUpgradeInstalled in the background;
	// calling it synchronously guarantees completion before inspecting DB state.
	_ = market.AutoUpgradeInstalled(context.Background())
	ver, err := repo.InstalledPluginVersion(context.Background(), "webssh")
	if err != nil || ver != "2.0.1" {
		t.Fatalf("expected installed version 2.0.1, got %q err=%v", ver, err)
	}
	if rec := call("GET", "/api/plugins/webssh/renderer", "", "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "v2.0.1") {
		t.Fatalf("expected refreshed renderer containing v2.0.1, got %d %s", rec.Code, rec.Body.String())
	}
}
