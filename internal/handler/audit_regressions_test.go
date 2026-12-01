package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestWriteErrorHandlesNilErrorWithoutPanic(t *testing.T) {
	rec := httptest.NewRecorder()
	writeError(rec, http.StatusInternalServerError, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want 500", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Internal Server Error") {
		t.Fatalf("body=%q want default status text", rec.Body.String())
	}
}

func TestMaskNotifySecretHidesShortSecrets(t *testing.T) {
	if got := maskNotifySecret(""); got != "" {
		t.Fatalf("empty secret masked as %q", got)
	}
	for _, s := range []string{"a", "ab", "1234"} {
		masked := maskNotifySecret(s)
		if strings.Contains(masked, s) || masked != strings.Repeat("*", len(s)) {
			t.Fatalf("short secret %q leaked or improperly masked as %q", s, masked)
		}
	}
	if got := maskNotifySecret("abcdefgh"); got != "****efgh" {
		t.Fatalf("long secret masked as %q want ****efgh", got)
	}
}

func TestUserConfigNonAdminCannotMutateSystemConfig(t *testing.T) {
	repo, err := storage.NewTrafficRepository(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	ctx := context.Background()

	if err := repo.CreateUser(ctx, "alice", "alice@example.com", "Alice", "hash", storage.RoleUser, ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateUser(ctx, "root", "root@example.com", "Root", "hash", storage.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}

	origURL := "https://trusted.example.com/groups.json"
	sysCfg, err := repo.GetSystemConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sysCfg.ProxyGroupsSourceURL = origURL
	sysCfg.ClientCompatibilityMode = true
	if err := repo.UpdateSystemConfig(ctx, sysCfg); err != nil {
		t.Fatal(err)
	}

	h := NewUserConfigHandler(repo)

	// Normal user updating preferences + trying to inject proxy_groups_source_url / client_compatibility_mode.
	userReq := httptest.NewRequest(http.MethodPut, "/api/user/config", strings.NewReader(`{
		"keep_node_name": false,
		"node_order": [3, 1],
		"proxy_groups_source_url": "https://evil.example.com/groups.json",
		"client_compatibility_mode": false
	}`))
	userReq = userReq.WithContext(auth.ContextWithUsername(userReq.Context(), "alice"))
	userRec := httptest.NewRecorder()
	h.ServeHTTP(userRec, userReq)
	if userRec.Code != http.StatusOK {
		t.Fatalf("non-admin PUT /api/user/config status=%d body=%s", userRec.Code, userRec.Body.String())
	}

	afterUserSys, err := repo.GetSystemConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterUserSys.ProxyGroupsSourceURL != origURL || !afterUserSys.ClientCompatibilityMode {
		t.Fatalf("non-admin mutated global systemConfig: %+v", afterUserSys)
	}
	settings, err := repo.GetUserSettings(ctx, "alice")
	if err != nil || len(settings.NodeOrder) != 2 || settings.NodeOrder[0] != 3 {
		t.Fatalf("user settings not saved: %+v err=%v", settings, err)
	}

	// Admin CAN update those global fields.
	adminReq := httptest.NewRequest(http.MethodPut, "/api/user/config", strings.NewReader(`{
		"keep_node_name": true,
		"proxy_groups_source_url": "https://admin.example.com/groups.json",
		"client_compatibility_mode": false
	}`))
	adminReq = adminReq.WithContext(auth.ContextWithUsername(adminReq.Context(), "root"))
	adminRec := httptest.NewRecorder()
	h.ServeHTTP(adminRec, adminReq)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("admin PUT /api/user/config status=%d body=%s", adminRec.Code, adminRec.Body.String())
	}
	afterAdminSys, err := repo.GetSystemConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterAdminSys.ProxyGroupsSourceURL != "https://admin.example.com/groups.json" || afterAdminSys.ClientCompatibilityMode {
		t.Fatalf("admin update did not persist systemConfig: %+v", afterAdminSys)
	}
}

func TestTrafficCycleResetTriggersRestoreCallbackAndClearsOverLimit(t *testing.T) {
	repo, server, remote := newPackageLeaseFixture(t, &packageLeaseAgent{})
	ctx := context.Background()

	pkgID, err := repo.CreatePackage(ctx, storage.Package{
		Name:              "reset-restore-pkg",
		TrafficLimitBytes: 1000,
		CycleDays:         30,
		IsReset:           false,
		Nodes:             []int64{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AssignPackageBundleToUser(ctx, "alice", pkgID, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), false, 1); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertUserTraffic(ctx, server.ID, "alice", 1500, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateUserOverLimit(ctx, "alice", true); err != nil {
		t.Fatal(err)
	}

	enforcer := NewTrafficLimitEnforcer(repo, remote, nil)
	h := NewTrafficHandler(repo, nil)
	var wg sync.WaitGroup
	wg.Add(1)
	h.SetOnUserCycleReset(func(cbCtx context.Context, username string) {
		defer wg.Done()
		enforcer.RestoreUserAfterReset(cbCtx, username)
	})

	req := httptest.NewRequest(http.MethodDelete, "/api/admin/traffic/users/alice", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	wg.Wait()

	over, err := repo.IsUserOverLimit(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if over {
		t.Fatal("expected user over-limit flag to be cleared immediately after manual cycle reset")
	}
}
