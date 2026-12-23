package handler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

func TestEvaluatePackageQuotaStateThreeTiersAndPartialTiers(t *testing.T) {
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "quota.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	ctx := context.Background()

	if err := repo.CreateUser(ctx, "owner", "owner@example.test", "Owner", "hash", storage.RoleAdmin, ""); err != nil {
		t.Fatalf("CreateUser owner: %v", err)
	}
	if err := repo.CreateUser(ctx, "alice", "alice@example.test", "Alice", "hash", storage.RoleUser, ""); err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	server := &storage.RemoteServer{
		Name: "edge-hk", Token: "edge-hk-token", IPAddress: "127.0.0.1",
		ListenPort: 2222, XrayMode: "embedded",
		ConnectionMode: storage.ConnectionModePush, Status: storage.RemoteServerStatusConnected,
		TrafficLimit: 5000, TrafficResetDay: 7, TrafficUsedOffset: 42,
	}
	if err := repo.CreateRemoteServer(ctx, server); err != nil {
		t.Fatalf("CreateRemoteServer: %v", err)
	}
	if _, err := repo.UpdateRemoteServerXrayStatus(ctx, server.ID, true, "test"); err != nil {
		t.Fatalf("UpdateRemoteServerXrayStatus: %v", err)
	}
	server2 := &storage.RemoteServer{
		Name: "edge-jp", Token: "edge-jp-token", IPAddress: "127.0.0.2",
		ListenPort: 2223, XrayMode: "embedded",
		ConnectionMode: storage.ConnectionModePush, Status: storage.RemoteServerStatusConnected,
	}
	if err := repo.CreateRemoteServer(ctx, server2); err != nil {
		t.Fatalf("CreateRemoteServer2: %v", err)
	}
	if _, err := repo.UpdateRemoteServerXrayStatus(ctx, server2.ID, true, "test"); err != nil {
		t.Fatalf("UpdateRemoteServerXrayStatus2: %v", err)
	}
	node, err := repo.CreateNode(ctx, storage.Node{
		Username: "owner", NodeName: "hk-node", Protocol: "vless",
		OriginalServer: server.Name, InboundTag: "in-hk", NodeType: "physical", Enabled: true,
		ClashConfig: `{"name":"hk-node","type":"vless","server":"127.0.0.1","port":443,"uuid":"owner"}`,
	})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	tunnel, err := repo.CreateTunnelTemplate(ctx, storage.TunnelTemplate{
		Name: "hk-fwd", State: storage.TunnelStateActive,
		BillingMode: storage.ManagedBillingDownload, TrafficMultiplierMilli: 1000,
		CreatedBy: "owner",
		Hops:      []storage.TunnelTemplateHop{{ServerID: server.ID}, {ServerID: server2.ID}},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate: %v", err)
	}

	const gb = float64(1024 * 1024 * 1024)
	both := storage.ManagedBillingBoth
	pkgID, err := repo.CreatePackage(ctx, storage.Package{
		Name:                           "tiered",
		TrafficLimitGB:                 1000.0 / gb, // 1000 bytes total
		NodeModuleTrafficLimitGB:       600.0 / gb,  // 600 bytes node module
		ServerModuleTrafficLimitGB:     500.0 / gb,  // 500 bytes server module
		ForwardingModuleTrafficLimitGB: 500.0 / gb,  // 500 bytes forwarding module
		CycleDays:                      30,
		ResetDay:                       1,
		Nodes:                          []int64{node.ID},
		ServerGrants:                   []storage.PackageServerGrant{{ServerID: server.ID, TrafficLimitBytes: 128, BillingMode: storage.ManagedBillingDownload, ResetPolicy: storage.ManagedResetNone}},
		ForwardingGrants:               []storage.PackageForwardingGrant{{TunnelID: tunnel.ID, MaxActiveForwards: 2, BillingModeOverride: &both}},
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}
	now := time.Now().UTC()
	if err := repo.AssignPackageToUser(ctx, "alice", pkgID, now.Add(-time.Hour), now.Add(24*time.Hour), false, 1); err != nil {
		t.Fatalf("AssignPackageToUser: %v", err)
	}
	user, err := repo.GetUser(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	pkg, err := repo.GetPackage(ctx, pkgID)
	if err != nil {
		t.Fatalf("GetPackage: %v", err)
	}

	// Case 1: Node module exceeds 600 bytes (650 bytes), package total 650 < 1000.
	// Only NodeModuleOver should be true; ServerModuleOver and ForwardingModuleOver remain false.
	for _, sample := range []storage.UserTrafficSample{
		{Email: "alice__in-hk", Username: "alice", Uplink: 0, Downlink: 0, BillingMultiplier: 1},
		{Email: "alice__in-hk", Username: "alice", Uplink: 300, Downlink: 350, BillingMultiplier: 1},
	} {
		if err := repo.UpsertUserTrafficBatch(ctx, server.ID, []storage.UserTrafficSample{sample}, false); err != nil {
			t.Fatalf("UpsertUserTrafficBatch: %v", err)
		}
	}
	state, err := evaluatePackageQuotaState(ctx, repo, &user, pkg)
	if err != nil {
		t.Fatalf("evaluatePackageQuotaState: %v", err)
	}
	if !state.NodeModuleOver || state.PackageOver || state.ServerModuleOver || state.ForwardingModuleOver {
		t.Fatalf("unexpected state when only node module exceeded: %+v", state)
	}

	updateDisplay := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPatch, "/api/admin/remote-servers/update", strings.NewReader(fmt.Sprintf(`{"id":%d,"traffic_limit":1,"traffic_stats_mode":"max"}`, server.ID)))
	NewXrayServerHandler(repo, nil, nil).UpdateRemoteServer(updateDisplay, request)
	if updateDisplay.Code != http.StatusOK {
		t.Fatalf("update server display allowance: status %d, body %s", updateDisplay.Code, updateDisplay.Body)
	}
	storedServer, err := repo.GetRemoteServer(ctx, server.ID)
	if err != nil || storedServer.TrafficLimit != 1 || storedServer.TrafficStatsMode != "max" || storedServer.TrafficResetDay != 7 || storedServer.TrafficUsedOffset != 42 {
		t.Fatalf("only display allowance should change: server=%+v err=%v", storedServer, err)
	}

	badMode := httptest.NewRecorder()
	badRequest := httptest.NewRequest(http.MethodPatch, "/api/admin/remote-servers/update", strings.NewReader(fmt.Sprintf(`{"id":%d,"traffic_limit":1,"traffic_stats_mode":"bogus"}`, server.ID)))
	NewXrayServerHandler(repo, nil, nil).UpdateRemoteServer(badMode, badRequest)
	if badMode.Code != http.StatusBadRequest {
		t.Fatalf("invalid traffic stats mode: status %d, body %s", badMode.Code, badMode.Body)
	}

	serverGrants, err := repo.ListUserServerGrants(ctx, "alice")
	if err != nil || len(serverGrants) != 1 {
		t.Fatalf("ListUserServerGrants: %v len=%d", err, len(serverGrants))
	}
	if got := effectiveManagedGrantState(ctx, repo, user, serverGrants[0], 127, now, nil, nil); got != storage.ManagedGrantActive {
		t.Fatalf("display allowance must not block the server grant: %s", got)
	}
	if got := effectiveManagedGrantState(ctx, repo, user, serverGrants[0], 128, now, nil, nil); got != storage.ManagedGrantOverLimit {
		t.Fatalf("resource quota must still block the server grant: %s", got)
	}

	// Case 2: Add forwarding usage 400 bytes -> total 650 + 400 = 1050 >= 1000 (PackageOver = true).
	// All modules must now be blocked globally!
	grants, err := repo.ListUserTunnelGrants(ctx, "alice")
	if err != nil || len(grants) != 1 {
		t.Fatalf("ListUserTunnelGrants: %v len=%d", err, len(grants))
	}
	expires := now.Add(time.Hour)
	fwd, err := repo.CreateUserForward(ctx, storage.CreateUserForwardInput{
		Username: "alice", Name: "f1", GrantPublicID: grants[0].PublicID,
		TargetNodeID: node.ID, TargetHost: "1.1.1.1", TargetPort: 443,
		EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUserForward: %v", err)
	}
	entry := fwd.Hops[0]
	if err := repo.UpsertNodeTraffic(ctx, entry.ServerID, entry.ResourceTag, "inbound", 0, 0, false); err != nil {
		t.Fatalf("UpsertNodeTraffic baseline: %v", err)
	}
	if err := repo.UpsertNodeTraffic(ctx, entry.ServerID, entry.ResourceTag, "inbound", 200, 200, false); err != nil {
		t.Fatalf("UpsertNodeTraffic delta: %v", err)
	}
	if err := repo.SyncUserForwardUsage(ctx); err != nil {
		t.Fatalf("SyncUserForwardUsage: %v", err)
	}
	state, err = evaluatePackageQuotaState(ctx, repo, &user, pkg)
	if err != nil {
		t.Fatalf("evaluatePackageQuotaState: %v", err)
	}
	if !state.PackageOver || !state.NodeModuleOver || !state.ServerModuleOver || !state.ForwardingModuleOver {
		t.Fatalf("expected all modules over when package total exceeded: %+v", state)
	}
	view, layers, err := managementPackageQuota(ctx, repo, user, []managementResourceUsage{{Kind: "package", ID: pkg.ID}, {Kind: "node", ID: node.ID, Used: 650, Source: "package"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(layers) != 3 || layers[0].Items[0].Used != 1050 {
		t.Fatalf("package view must include forwarding once: %+v", layers)
	}
	foundForward := false
	for _, v := range view {
		if v.Kind == "forwarding" {
			foundForward = true
			if v.Used != 400 || v.LimitNote == "" {
				t.Fatalf("forwarding view: %+v", v)
			}
		}
	}
	if !foundForward {
		t.Fatal("forwarding usage omitted from user view")
	}

	// Verify effectiveManagedGrantState & effectiveTunnelGrantState both report over_limit
	if got := effectiveManagedGrantState(ctx, repo, user, serverGrants[0], 0, now, nil, nil); got != storage.ManagedGrantOverLimit {
		t.Fatalf("effectiveManagedGrantState=%s want=%s", got, storage.ManagedGrantOverLimit)
	}
	tunnelGrants, err := repo.ListUserTunnelGrants(ctx, "alice")
	if err != nil || len(tunnelGrants) != 1 {
		t.Fatalf("ListUserTunnelGrants: %v", err)
	}
	if got := effectiveTunnelGrantState(ctx, repo, user, tunnelGrants[0], storage.TunnelStateActive, now, nil, nil); got != "over_limit" {
		t.Fatalf("effectiveTunnelGrantState=%s want=over_limit", got)
	}

	// An unlimited module or individual resource never bypasses its package cap.
	pkg.NodeModuleTrafficLimitGB, pkg.NodeModuleTrafficLimitBytes = 0, 0
	pkg.ServerModuleTrafficLimitGB, pkg.ServerModuleTrafficLimitBytes = 0, 0
	pkg.ForwardingModuleTrafficLimitGB, pkg.ForwardingModuleTrafficLimitBytes = 0, 0
	pkg.TrafficLimitGB, pkg.TrafficLimitBytes = 2000.0/gb, 2000
	if err := repo.UpdatePackage(ctx, *pkg); err != nil {
		t.Fatal(err)
	}
	if got := effectiveManagedGrantState(ctx, repo, user, serverGrants[0], 0, now, nil, nil); got != storage.ManagedGrantActive {
		t.Fatalf("server baseline=%s", got)
	}
	if got := effectiveTunnelGrantState(ctx, repo, user, tunnelGrants[0], storage.TunnelStateActive, now, nil, nil); got != "active" {
		t.Fatalf("forwarding baseline=%s", got)
	}
	forwarding := &ForwardingHandler{repo: repo}
	if !forwarding.activeGrantForForward(ctx, *fwd) {
		t.Fatal("forwarding baseline must be usable")
	}
	pkg.TrafficLimitGB, pkg.TrafficLimitBytes = 1050.0/gb, 1050
	if err := repo.UpdatePackage(ctx, *pkg); err != nil {
		t.Fatal(err)
	}
	quota, err := evaluatePackageQuotaState(ctx, repo, &user, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !quota.PackageOver || !quota.NodeModuleOver || !quota.ServerModuleOver || !quota.ForwardingModuleOver {
		t.Fatalf("exact package boundary did not cascade: %+v", quota)
	}
	if got := effectiveManagedGrantState(ctx, repo, user, serverGrants[0], 0, now, nil, nil); got != storage.ManagedGrantOverLimit {
		t.Fatalf("unlimited server bypassed package: %s", got)
	}
	if got := effectiveTunnelGrantState(ctx, repo, user, tunnelGrants[0], storage.TunnelStateActive, now, nil, nil); got != "over_limit" {
		t.Fatalf("unlimited forwarding bypassed package: %s", got)
	}
	if forwarding.activeGrantForForward(ctx, *fwd) {
		t.Fatal("forwarding must reject an exhausted ancestor")
	}
	latest, err := repo.GetUser(ctx, user.Username)
	if err != nil || !latest.IsActive || latest.PackageID != pkg.ID {
		t.Fatal("quota policy must not delete assignment or disable the account")
	}
}

func TestEvaluatePackageQuotaStateSubscriptionModuleAndPerSubLimits(t *testing.T) {
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "subquota.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	ctx := context.Background()

	srv := &storage.RemoteServer{
		Name: "sub-edge", Token: "tok-sub", IPAddress: "10.0.0.10",
		ListenPort: 2222, XrayMode: "embedded",
		ConnectionMode: storage.ConnectionModePush, Status: storage.RemoteServerStatusConnected,
	}
	if err := repo.CreateRemoteServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	srvID := srv.ID
	node1, err := repo.CreateNode(ctx, storage.Node{
		Username: "admin", NodeName: "sub-node-1", Protocol: "vless",
		OriginalServer: "sub-edge", InboundTag: "sub-in-1", Enabled: true,
		ClashConfig: `{"name":"sub-node-1","type":"vless","server":"10.0.0.10","port":443,"uuid":"u1"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	node2, err := repo.CreateNode(ctx, storage.Node{
		Username: "admin", NodeName: "sub-node-2", Protocol: "vless",
		OriginalServer: "sub-edge", InboundTag: "sub-in-2", Enabled: true,
		ClashConfig: `{"name":"sub-node-2","type":"vless","server":"10.0.0.10","port":444,"uuid":"u2"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	sub1, err := repo.CreateSubscribeFile(ctx, storage.SubscribeFile{
		Name: "Sub-A", Type: storage.SubscribeTypeCreate, Filename: "sub_a.yaml",
		CreatedBy: "admin", SelectedNodeIDs: []int64{node1.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	sub2, err := repo.CreateSubscribeFile(ctx, storage.SubscribeFile{
		Name: "Sub-B", Type: storage.SubscribeTypeCreate, Filename: "sub_b.yaml",
		CreatedBy: "admin", SelectedNodeIDs: []int64{node2.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateUser(ctx, "bob", "bob@example.test", "Bob", "hash", storage.RoleUser, ""); err != nil {
		t.Fatal(err)
	}

	const gb = float64(1024 * 1024 * 1024)
	pkgID, err := repo.CreatePackage(ctx, storage.Package{
		Name:                          "SubQuotaPkg",
		CycleDays:                     30,
		ResetDay:                      1,
		TrafficLimitGB:                1000.0 / gb,
		SubscribeModuleTrafficLimitGB: 500.0 / gb,
		SubscribeFileIDs:              []int64{sub1.ID, sub2.ID},
		SubscribeTrafficLimits:        map[int64]float64{sub1.ID: 200.0 / gb, sub2.ID: 400.0 / gb},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := repo.AssignPackageToUser(ctx, "bob", pkgID, now.Add(-time.Hour), now.Add(24*time.Hour), false, 1); err != nil {
		t.Fatal(err)
	}
	pkg, err := repo.GetPackage(ctx, pkgID)
	if err != nil {
		t.Fatal(err)
	}
	user, err := repo.GetUser(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}

	// Sub-A uses 250 bytes (> 200), Sub-B uses 100 bytes (< 400). Module total = 350 (< 500).
	for _, sample := range []storage.UserTrafficSample{
		{Email: "bob__sub-in-1", Username: "bob", Downlink: 0, BillingMultiplier: 1},
		{Email: "bob__sub-in-1", Username: "bob", Downlink: 250, BillingMultiplier: 1},
		{Email: "bob__sub-in-2", Username: "bob", Downlink: 0, BillingMultiplier: 1},
		{Email: "bob__sub-in-2", Username: "bob", Downlink: 100, BillingMultiplier: 1},
	} {
		if err := repo.UpsertUserTrafficBatch(ctx, srvID, []storage.UserTrafficSample{sample}, false); err != nil {
			t.Fatal(err)
		}
	}

	state, err := evaluatePackageQuotaState(ctx, repo, &user, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if state.SubscribeModuleOver {
		t.Fatalf("expected SubscribeModuleOver=false at 350/500, got true")
	}
	if !state.SubscribeOver[sub1.ID] || state.SubscribeOver[sub2.ID] {
		t.Fatalf("expected only sub1 over limit, got: %+v", state.SubscribeOver)
	}
	if !state.SubscribeNodeDenied[node1.ID] || state.SubscribeNodeDenied[node2.ID] {
		t.Fatalf("expected only node1 denied, got: %+v", state.SubscribeNodeDenied)
	}

	// Push Sub-B to 300 bytes -> module total 550 (> 500), both nodes must be denied!
	if err := repo.UpsertUserTrafficBatch(ctx, srvID, []storage.UserTrafficSample{
		{Email: "bob__sub-in-2", Username: "bob", Downlink: 300, BillingMultiplier: 1},
	}, false); err != nil {
		t.Fatal(err)
	}
	state, err = evaluatePackageQuotaState(ctx, repo, &user, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !state.SubscribeModuleOver || !state.SubscribeNodeDenied[node1.ID] || !state.SubscribeNodeDenied[node2.ID] {
		t.Fatalf("expected SubscribeModuleOver and all sub nodes denied, got: %+v", state)
	}
}
