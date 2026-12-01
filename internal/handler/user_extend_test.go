package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

func TestUserExtendPreservesDisabledMonthlyReset(t *testing.T) {
	repo, _, remote := newPackageLeaseFixture(t, &packageLeaseAgent{})
	ctx := context.Background()
	packageID, err := repo.CreatePackage(ctx, storage.Package{
		Name:              "extend-reset-policy",
		TrafficLimitBytes: 1024,
		CycleDays:         30,
		IsReset:           true,
		ResetDay:          8,
		Nodes:             []int64{},
	})
	if err != nil {
		t.Fatal(err)
	}

	pusher := NewLimiterConfigPusher(repo, nil)
	assign := NewPackageAssignHandler(repo, remote, pusher)
	if _, err := assign.AssignAndProvision(ctx, "alice", packageID, time.Now(), time.Now().AddDate(0, 0, 30), false, 1); err != nil {
		t.Fatalf("assign package with reset disabled: %v", err)
	}

	handler := NewUserExtendHandler(assign)
	req := httptest.NewRequest(http.MethodPost, "/api/admin/users/extend", strings.NewReader(`{"username":"alice","days":30}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("extend status=%d body=%s", rec.Code, rec.Body.String())
	}

	user, err := repo.GetUser(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if user.IsReset {
		t.Fatal("quick renewal unexpectedly re-enabled monthly traffic reset")
	}
}

func TestUserExtendPreservesStartDateAndUsedTraffic(t *testing.T) {
	baseAgent := &packageLeaseAgent{}
	agentMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/child/system/info" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"capabilities":{"limiter_denied_v1":true}}`))
			return
		}
		baseAgent.ServeHTTP(w, r)
	})
	repo, server, remote := newPackageLeaseFixture(t, agentMux)
	ctx := context.Background()
	createdNode, err := repo.CreateNode(ctx, storage.Node{
		Username:       "alice",
		RawURL:         "vless://11111111-1111-1111-1111-111111111111@example.com:443#n1",
		NodeName:       "n1",
		Protocol:       "vless",
		Enabled:        true,
		OriginalServer: server.Name,
		InboundTag:     "in-443",
	})
	if err != nil {
		t.Fatal(err)
	}
	packageID, err := repo.CreatePackage(ctx, storage.Package{
		Name:              "extend-preserve-cycle",
		TrafficLimitBytes: 10 << 30,
		CycleDays:         30,
		IsReset:           false,
		ResetDay:          1,
		Nodes:             []int64{createdNode.ID},
		NodeTrafficLimits: map[int64]float64{createdNode.ID: 10},
	})
	if err != nil {
		t.Fatal(err)
	}

	pusher := NewLimiterConfigPusher(repo, nil)
	assign := NewPackageAssignHandler(repo, remote, pusher)
	start := time.Now().Add(-10 * 24 * time.Hour).UTC().Truncate(time.Second)
	end := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Second)
	if _, err := assign.AssignAndProvision(ctx, "alice", packageID, start, end, false, 1); err != nil {
		t.Fatalf("assign package: %v", err)
	}
	if err := repo.UpsertUserTraffic(ctx, server.ID, "alice", 0, 0, false); err != nil {
		t.Fatalf("seed baseline traffic: %v", err)
	}
	if err := repo.UpsertUserTraffic(ctx, server.ID, "alice", 1000, 2000, false); err != nil {
		t.Fatalf("seed user traffic: %v", err)
	}

	handler := NewUserExtendHandler(assign)
	req := httptest.NewRequest(http.MethodPost, "/api/admin/users/extend", strings.NewReader(`{"username":"alice","days":30}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("extend status=%d body=%s", rec.Code, rec.Body.String())
	}

	user, err := repo.GetUser(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if user.PackageStartDate == nil || !user.PackageStartDate.UTC().Equal(start) {
		t.Fatalf("PackageStartDate = %v, want preserved %v", user.PackageStartDate, start)
	}
	allTraffic, err := repo.GetAllUserTraffic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var gotTotal int64
	for _, row := range allTraffic {
		if row.Username == "alice" {
			gotTotal += row.Uplink + row.Downlink
		}
	}
	if gotTotal != 3000 {
		t.Fatalf("user cycle traffic = %d after quick extend, want preserved 3000", gotTotal)
	}
}

func TestResolveTGResetPolicyPreservesOverridesAndPackageDefaults(t *testing.T) {
	now := time.Date(2026, time.July, 22, 0, 0, 0, 0, time.UTC)
	pkg := &storage.Package{ID: 9, IsReset: true, ResetDay: 8}

	if enabled, day := resolveTGResetPolicy(pkg, nil, now); !enabled || day != 8 {
		t.Fatalf("new binding enabled=%v day=%d, want package default true/8", enabled, day)
	}
	current := &storage.User{PackageID: 9, IsReset: false, ResetDay: 17}
	if enabled, day := resolveTGResetPolicy(pkg, current, now); enabled || day != 17 {
		t.Fatalf("same-package renewal enabled=%v day=%d, want user override false/17", enabled, day)
	}
	current.PackageID = 7
	if enabled, day := resolveTGResetPolicy(pkg, current, now); !enabled || day != 8 {
		t.Fatalf("package switch enabled=%v day=%d, want target default true/8", enabled, day)
	}
}
