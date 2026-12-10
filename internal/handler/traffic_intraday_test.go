package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestIntradayTrafficUsesServerModeAndIsolatesUserBilling(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "intraday.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for username, role := range map[string]string{"admin": storage.RoleAdmin, "alice": storage.RoleUser, "bob": storage.RoleUser} {
		check(repo.CreateUser(ctx, username, username+"@example.test", username, "hash", role, ""))
	}
	system := &storage.RemoteServer{Name: "system", Token: "system-token", TrafficSource: "system", TrafficStatsMode: "download"}
	xray := &storage.RemoteServer{Name: "xray", Token: "xray-token", TrafficSource: "xray"}
	check(repo.CreateRemoteServer(ctx, system))
	check(repo.CreateRemoteServer(ctx, xray))
	check(repo.UpdateRemoteServer(ctx, xray.ID, xray.Name, "", nil, 0, "", "", "max", "xray", nil))
	check(repo.UpsertRemoteServerSystemTraffic(ctx, system.ID, 100, 100, 1))
	check(repo.UpsertRemoteServerSystemTraffic(ctx, system.ID, 140, 180, 1))
	check(repo.UpsertRemoteServerSystemTraffic(ctx, system.ID, 10, 20, 2))
	check(repo.UpsertRemoteServerSystemTraffic(ctx, xray.ID, 0, 0, 1))
	check(repo.UpsertRemoteServerSystemTraffic(ctx, xray.ID, 150, 150, 1))
	check(repo.UpsertNodeTraffic(ctx, xray.ID, "A", "inbound", 50, 50, false))
	check(repo.UpsertNodeTraffic(ctx, xray.ID, "B", "inbound", 50, 50, false))
	check(repo.UpsertNodeTraffic(ctx, xray.ID, "A", "inbound", 95, 60, false))
	check(repo.UpsertNodeTraffic(ctx, xray.ID, "B", "inbound", 65, 100, false))
	check(repo.UpsertNodeTraffic(ctx, system.ID, "A", "inbound", 50, 50, false))
	check(repo.UpsertNodeTraffic(ctx, system.ID, "A", "inbound", 100, 100, false))
	for _, uplink := range []int64{100, 130, 130} {
		check(repo.UpsertUserTrafficBatch(ctx, xray.ID, []storage.UserTrafficSample{
			{Email: "alice__edge", Username: "alice", Uplink: uplink, BillingMultiplier: 2},
		}, false))
	}
	check(repo.ResetUserTrafficCycle(ctx, "alice"))
	check(repo.ResetRemoteServerSystemCycle(ctx, system.ID))

	handler := NewTrafficSummaryHandler(repo)
	for username, want := range map[string]int64{"admin": 100, "alice": 60, "bob": 0} {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/traffic/intraday?since=%d&username=alice", time.Now().Add(-time.Hour).Unix()), nil)
		rec := httptest.NewRecorder()
		handler.ServeIntraday(rec, req.WithContext(auth.ContextWithUsername(ctx, username)))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d %s", username, rec.Code, rec.Body.String())
		}
		var response struct {
			Points []storage.IntradayTrafficPoint `json:"points"`
		}
		check(json.Unmarshal(rec.Body.Bytes(), &response))
		var total int64
		for _, point := range response.Points {
			if point.At%300 != 0 {
				t.Fatalf("unexpected bucket: %+v", point)
			}
			total += point.UsedBytes
		}
		if total != want {
			t.Errorf("%s: collected %d bytes, want %d", username, total, want)
		}
	}
}
