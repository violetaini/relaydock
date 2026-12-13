package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/traffic"
	"github.com/violetaini/relaydock/internal/version"
)

func TestBuildLimiterConfigIncludesAdminOwnerDesiredImportedAndRoutedAdmin(t *testing.T) {
	ctx := context.Background()
	repo := newManagedSecurityTestRepo(t)
	createManagedSecurityTestUser(t, repo, "admin", storage.RoleAdmin)
	createManagedSecurityTestUser(t, repo, "alice", storage.RoleUser)

	server := &storage.RemoteServer{
		Name: "edge-owner", Token: "tok-owner", IPAddress: "127.0.0.1",
		ListenPort: 19101, XrayMode: "embedded", ConnectionMode: storage.ConnectionModePush,
		Status: storage.RemoteServerStatusConnected,
	}
	if err := repo.CreateRemoteServer(ctx, server); err != nil {
		t.Fatalf("create server: %v", err)
	}

	// Node 1: active desired inbound with owner defaults ("admin", "pg3jj3ph") and another user's email ("alice__vless-main").
	nodeDesired, err := repo.CreateNode(ctx, storage.Node{
		Username: "admin", NodeName: "owner-desired", Protocol: "vless", Enabled: true,
		OriginalServer: server.Name, InboundTag: "vless-main", NodeType: "physical",
		ClashConfig: `{"name":"owner-desired","type":"vless","server":"127.0.0.1","port":443,"uuid":"u-admin"}`,
	})
	if err != nil {
		t.Fatalf("create desired node: %v", err)
	}
	desiredJSON := json.RawMessage(`{
		"tag":"vless-main","protocol":"vless","port":443,"listen":"0.0.0.0",
		"settings":{"decryption":"none","clients":[
			{"id":"id-admin","email":"admin"},
			{"id":"id-pg","email":"pg3jj3ph"},
			{"id":"id-alice","email":"alice__vless-main"}
		]}
	}`)
	if _, err := repo.UpsertActiveDesiredInbound(ctx, server.ID, "vless-main", "mut-1", desiredJSON); err != nil {
		t.Fatalf("UpsertActiveDesiredInbound: %v", err)
	}

	// Also simulate an EnsureAdminInboundClient imported row on the same server/tag.
	if _, err := repo.EnsureAdminInboundClient(ctx, "admin", server.ID, "vless-main", "vless", `{"id":"id-imported","email":"imported-admin"}`); err != nil {
		t.Fatalf("EnsureAdminInboundClient: %v", err)
	}

	// Node 2: legacy physical inbound without remote_inbound_desired row, backed by server_xray_config_snapshots.
	nodeSnap, err := repo.CreateNode(ctx, storage.Node{
		Username: "admin", NodeName: "owner-snap", Protocol: "trojan", Enabled: true,
		OriginalServer: server.Name, InboundTag: "trojan-snap", NodeType: "physical",
		ClashConfig: `{"name":"owner-snap","type":"trojan","server":"127.0.0.1","port":8443,"password":"p"}`,
	})
	if err != nil {
		t.Fatalf("create snapshot node: %v", err)
	}
	if _, err := repo.UpsertCurrentXraySnapshot(ctx, server.ID, `{"inbounds":[{"tag":"trojan-snap","protocol":"trojan","settings":{"clients":[{"password":"p","email":"owner-legacy"}]}}]}`, "test"); err != nil {
		t.Fatalf("UpsertCurrentXraySnapshot: %v", err)
	}

	// Node 3: routed node owned by admin with routed_admin_email on parent vless-main.
	parentID := nodeDesired.ID
	routedNode, err := repo.CreateRoutedNode(ctx, storage.RoutedNodeDetail{
		Node: storage.Node{
			Username:       "admin",
			NodeName:       "tokyo-routed",
			Protocol:       "vless",
			Enabled:        true,
			OriginalServer: server.Name,
			InboundTag:     "vless-main",
			NodeType:       "routed",
			ParentNodeID:   &parentID,
			ClashConfig:    `{"name":"tokyo-routed","type":"vless","server":"127.0.0.1","port":443,"uuid":"r-admin"}`,
		},
		RoutedOutboundTag: "out-tokyo",
		RoutedRuleMarktag: "mark-tokyo",
		RoutedAdminEmail:  "_admin__tokyo_routed",
	})
	if err != nil {
		t.Fatalf("CreateRoutedNode: %v", err)
	}

	payloads, err := NewLimiterConfigPusher(repo, nil).BuildLimiterConfigForServer(ctx, server.ID)
	if err != nil {
		t.Fatalf("BuildLimiterConfigForServer: %v", err)
	}

	vlessPayload, ok := findForwardingLimiterPayload(payloads, "vless-main")
	if !ok {
		t.Fatalf("missing payload for vless-main: %+v", payloads)
	}
	vlessByEmail := make(map[string]WSUserLimitInfo, len(vlessPayload.Users))
	for _, u := range vlessPayload.Users {
		vlessByEmail[u.Email] = u
	}

	wantPhysicalGroup := connGroupKey("admin", nodeDesired.ID)
	for _, ownerEmail := range []string{"admin", "pg3jj3ph", "imported-admin"} {
		info, found := vlessByEmail[ownerEmail]
		if !found {
			t.Fatalf("expected owner email %q in vless-main limiter users, got %+v", ownerEmail, vlessPayload.Users)
		}
		if info.ConnGroup != wantPhysicalGroup || info.SpeedLimit != 0 || info.DeviceLimit != 0 || info.Denied {
			t.Fatalf("owner %q limiter entry=%+v want ConnGroup=%q unlimited", ownerEmail, info, wantPhysicalGroup)
		}
	}
	if _, leaked := vlessByEmail["alice__vless-main"]; leaked {
		t.Fatalf("unauthorized non-owner email alice__vless-main must not be emitted from desired inbound: %+v", vlessByEmail["alice__vless-main"])
	}

	routedInfo, found := vlessByEmail["_admin__tokyo_routed"]
	if !found || routedInfo.ConnGroup != connGroupKey("admin", routedNode.ID) {
		t.Fatalf("routed admin entry=%+v found=%v want ConnGroup=%q", routedInfo, found, connGroupKey("admin", routedNode.ID))
	}

	snapPayload, ok := findForwardingLimiterPayload(payloads, "trojan-snap")
	if !ok {
		t.Fatalf("missing payload for trojan-snap: %+v", payloads)
	}
	if len(snapPayload.Users) != 1 || snapPayload.Users[0].Email != "owner-legacy" ||
		snapPayload.Users[0].ConnGroup != connGroupKey("admin", nodeSnap.ID) {
		t.Fatalf("snapshot fallback owner users=%+v", snapPayload.Users)
	}
}

func TestRemoteTrafficHTTPAndFallbackAndCleanupConnCounts(t *testing.T) {
	ctx := context.Background()
	repo := newManagedSecurityTestRepo(t)
	createManagedSecurityTestUser(t, repo, "admin", storage.RoleAdmin)
	createManagedSecurityTestUser(t, repo, "alice", storage.RoleUser)

	server := &storage.RemoteServer{
		Name: "http-edge", Token: "http-edge-token", IPAddress: "127.0.0.1",
		ListenPort: 19102, XrayMode: "embedded", ConnectionMode: storage.ConnectionModePush,
		Status: storage.RemoteServerStatusConnected,
	}
	if err := repo.CreateRemoteServer(ctx, server); err != nil {
		t.Fatalf("create server: %v", err)
	}
	t.Cleanup(func() {
		clearServerConnCounts(server.ID)
	})

	if _, err := repo.CreateNode(ctx, storage.Node{
		Username: "admin", NodeName: "http-vless", Protocol: "vless", Enabled: true,
		OriginalServer: server.Name, InboundTag: "vless-http", NodeType: "physical",
		ClashConfig: `{"name":"http-vless","type":"vless","server":"127.0.0.1","port":443,"uuid":"u1"}`,
	}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, err := repo.UpsertActiveDesiredInbound(ctx, server.ID, "vless-http", "mut-http", json.RawMessage(`{
		"tag":"vless-http","protocol":"vless","port":443,"listen":"0.0.0.0",
		"settings":{"clients":[{"id":"u1","email":"pg3jj3ph"}]}
	}`)); err != nil {
		t.Fatalf("UpsertActiveDesiredInbound: %v", err)
	}

	collector := traffic.NewCollector(repo)
	remoteTraffic := NewRemoteTrafficHandler(repo, collector, &CryptoConfig{})
	trafficAPI := NewTrafficHandler(repo, collector)

	body, err := json.Marshal(RemoteTrafficRequest{
		Stats: &traffic.XrayStats{},
		ConnCounts: map[string]int64{
			"pg3jj3ph":          2,
			"alice|10":          3,
			"wireguard-probe|1": 1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/remote/traffic", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+server.Token)
	req.Header.Set("User-Agent", version.AgentUserAgent)
	rec := httptest.NewRecorder()
	remoteTraffic.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("RemoteTrafficHandler status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify /api/admin/traffic/user-connections aggregates both grouped and raw-email owner keys, excluding probe.
	connReq := httptest.NewRequest(http.MethodGet, "/api/admin/traffic/user-connections", nil)
	connRec := httptest.NewRecorder()
	trafficAPI.ServeHTTP(connRec, connReq)
	if connRec.Code != http.StatusOK {
		t.Fatalf("user-connections status=%d body=%s", connRec.Code, connRec.Body.String())
	}
	var connResp struct {
		Success     bool             `json:"success"`
		Connections map[string]int64 `json:"connections"`
	}
	if err := json.Unmarshal(connRec.Body.Bytes(), &connResp); err != nil {
		t.Fatalf("decode user-connections: %v", err)
	}
	if !connResp.Success || connResp.Connections["admin"] != 2 || connResp.Connections["alice"] != 3 {
		t.Fatalf("connections=%+v want admin=2 alice=3", connResp.Connections)
	}
	if _, hasProbe := connResp.Connections["wireguard-probe"]; hasProbe {
		t.Fatalf("wireguard-probe leaked into user connections: %+v", connResp.Connections)
	}

	// Expired snapshot (>90s) should not count as active connections.
	stale := aggregateUserConnCountsAt(ctx, repo, time.Now().UTC().Add(managementConnectionMaxAge+time.Second))
	if len(stale) != 0 {
		t.Fatalf("expected stale connections to expire, got %+v", stale)
	}

	// Server disconnect / offline cleanup clears both connCountsByServer and managementConnectionReports.
	clearServerConnCounts(server.ID)
	if _, exists := managementConnectionReports.Load(server.ID); exists {
		t.Fatal("managementConnectionReports should be cleared on server offline")
	}
	if got := AggregateUserConnCountsWithRepo(ctx, repo); len(got) != 0 {
		t.Fatalf("expected cleared connections to be empty, got %+v", got)
	}
}
