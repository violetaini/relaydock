package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestHomeOverviewScopesMemberAndAdminData(t *testing.T) {
	f := newServiceAuthorizationFixture(t)
	ctx := context.Background()
	server := f.addServer(t)
	now := time.Now()
	expires := now.Add(24 * time.Hour)
	_, err := f.repo.CreateUserServerGrant(ctx, storage.UserServerGrant{Username: "alice", ServerID: server.ID, Enabled: true, StartsAt: now.Add(-time.Hour), ExpiresAt: &expires, TrafficLimitBytes: 100, BillingMode: storage.ManagedBillingDownload, ResetPolicy: storage.ManagedResetNone, ResetDay: 1, CreatedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.repo.CreateUser(ctx, "bob", "bob@example.test", "Bob", "hash", storage.RoleUser, ""); err != nil {
		t.Fatal(err)
	}

	const freshID, staleID = int64(780001), int64(780002)
	recordManagementConnections(freshID, map[string]int64{"alice|1": 2, "alice|2": 1, "admin|1": 9}, now)
	recordManagementConnections(staleID, map[string]int64{"bob|1": 2}, now.Add(-2*time.Minute))
	t.Cleanup(func() {
		managementConnectionReports.Delete(freshID)
		managementConnectionReports.Delete(staleID)
	})

	admin := httptest.NewRecorder()
	NewUserManagementListHandler(f.repo).ServeHTTP(admin, httptest.NewRequest(http.MethodGet, "/api/admin/users/management?home=1", nil))
	var dashboard struct {
		Home adminHomeUsers `json:"home"`
	}
	if admin.Code != http.StatusOK || json.Unmarshal(admin.Body.Bytes(), &dashboard) != nil || dashboard.Home.Online == nil || *dashboard.Home.Online != 1 {
		t.Fatalf("unexpected admin overview: %d %s", admin.Code, admin.Body.String())
	}
	if due := dashboard.Home.Attention["renewal"]; len(due) != 1 || due[0].Username != "alice" {
		t.Fatalf("unexpected renewal preview: %+v", due)
	}

	for username, wantStatus := range map[string]string{"alice": "active", "bob": "unassigned"} {
		request := httptest.NewRequest(http.MethodGet, "/api/user/portal-overview?username=alice", nil)
		response := httptest.NewRecorder()
		NewPortalOverviewHandler(f.repo).ServeHTTP(response, request.WithContext(auth.ContextWithUsername(ctx, username)))
		var overview struct {
			Status string                 `json:"status"`
			Layers []managementQuotaLayer `json:"quota_layers"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &overview) != nil || overview.Status != wantStatus {
			t.Fatalf("%s: unexpected portal overview: %d %s", username, response.Code, response.Body.String())
		}
		if username == "alice" && (len(overview.Layers) != 1 || overview.Layers[0].Items[0].Limit != 100) {
			t.Fatalf("missing independent quota: %s", response.Body.String())
		}
		if username == "bob" && (len(overview.Layers) != 0 || strings.Contains(response.Body.String(), server.Name)) {
			t.Fatalf("other member's service leaked: %s", response.Body.String())
		}
	}
}
