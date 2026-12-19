package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	stdhttp "net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestServerRecycleBinRetentionSettingsAndBundle(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "recycle-settings.db")
	repo, err := storage.NewTrafficRepository(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	sh := NewSystemSettingsHandler(repo, nil)
	bundle := NewSystemSettingsBundleHandler([]SettingsBundleEntry{
		{Key: "server_recycle_bin", Path: "/api/admin/system-settings/server-recycle-bin", Handler: stdhttp.HandlerFunc(sh.GetServerRecycleBin)},
	})

	// Default 7 days
	rec := httptest.NewRecorder()
	sh.GetServerRecycleBin(rec, httptest.NewRequest(stdhttp.MethodGet, "/api/admin/system-settings/server-recycle-bin", nil))
	if rec.Code != stdhttp.StatusOK {
		t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Success bool `json:"success"`
		Days    int  `json:"server_recycle_retention_days"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.Days != 7 {
		t.Fatalf("default retention = %+v, want 7", got)
	}

	// Reject out-of-range
	badReq := httptest.NewRequest(stdhttp.MethodPut, "/api/admin/system-settings/server-recycle-bin", strings.NewReader(`{"server_recycle_retention_days":999}`))
	badRec := httptest.NewRecorder()
	sh.SetServerRecycleBin(badRec, badReq)
	if badRec.Code != stdhttp.StatusBadRequest {
		t.Fatalf("out-of-range PUT status=%d, want 400", badRec.Code)
	}

	// Persist 14 days
	putReq := httptest.NewRequest(stdhttp.MethodPut, "/api/admin/system-settings/server-recycle-bin", strings.NewReader(`{"server_recycle_retention_days":14}`))
	putRec := httptest.NewRecorder()
	sh.SetServerRecycleBin(putRec, putReq)
	if putRec.Code != stdhttp.StatusOK {
		t.Fatalf("PUT status=%d body=%s", putRec.Code, putRec.Body.String())
	}
	if repo.GetServerRecycleRetentionDays(context.Background()) != 14 {
		t.Fatalf("repo days = %d, want 14", repo.GetServerRecycleRetentionDays(context.Background()))
	}

	// Check bundle exposes server_recycle_bin
	bundleRec := httptest.NewRecorder()
	bundle.ServeHTTP(bundleRec, httptest.NewRequest(stdhttp.MethodGet, "/api/admin/system-settings/bundle", nil))
	if bundleRec.Code != stdhttp.StatusOK {
		t.Fatalf("bundle status=%d", bundleRec.Code)
	}
	var bundleBody struct {
		Success bool                       `json:"success"`
		Data    map[string]json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(bundleRec.Body).Decode(&bundleBody); err != nil {
		t.Fatal(err)
	}
	raw, ok := bundleBody.Data["server_recycle_bin"]
	if !ok || !strings.Contains(string(raw), `"server_recycle_retention_days":14`) {
		t.Fatalf("bundle server_recycle_bin = %s", string(raw))
	}
}

func TestServerRecycleBinSoftDeleteRestoreAdoptAndPurge(t *testing.T) {
	// Creation validates the panel egress address before checking for duplicate names.
	t.Setenv("RELAYDOCK_"+panelSourceIPsEnv, "203.0.113.10")
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "recycle-bin.db")
	repo, err := storage.NewTrafficRepository(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	archived := &storage.RemoteServer{
		Name:           "Edge-SGP",
		Token:          "old-agent-token",
		Status:         storage.RemoteServerStatusConnected,
		IPAddress:      "198.51.100.10",
		ConnectionMode: storage.ConnectionModeWebSocket,
		XrayMode:       "embedded",
		TrafficLimit:   100 << 30,
	}
	if err := repo.CreateRemoteServer(ctx, archived); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateUser(ctx, "admin", "admin@example.test", "Admin", "hash", storage.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateUser(ctx, "alice", "alice@example.test", "Alice", "hash", storage.RoleUser, ""); err != nil {
		t.Fatal(err)
	}
	node, err := repo.CreateNode(ctx, storage.Node{
		Username:       "admin",
		NodeName:       "SGP VLESS",
		Protocol:       "vless",
		Enabled:        true,
		OriginalServer: archived.Name,
		InboundTag:     "vless-in",
		NodeType:       "physical",
		ClashConfig:    `{"name":"SGP VLESS","type":"vless","server":"198.51.100.10","port":443}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUserInboundConfig(ctx, storage.UserInboundConfig{
		Username:       "alice",
		ServerID:       archived.ID,
		InboundTag:     "vless-in",
		Protocol:       "vless",
		CredentialJSON: `{"id":"11111111-1111-1111-1111-111111111111","email":"alice__vless-in"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertNodeTraffic(ctx, archived.ID, "vless-in", "inbound", 0, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertNodeTraffic(ctx, archived.ID, "vless-in", "inbound", 1024, 2048, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertUserEmailTraffic(ctx, archived.ID, "alice__vless-in", 0, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertUserEmailTraffic(ctx, archived.ID, "alice__vless-in", 500, 1500, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertUserTraffic(ctx, archived.ID, "alice", 0, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertUserTraffic(ctx, archived.ID, "alice", 500, 1500, false); err != nil {
		t.Fatal(err)
	}
	pkgID, err := repo.CreatePackage(ctx, storage.Package{
		Name:            "Recycle Billing Pkg",
		TrafficLimitGB:  100,
		Nodes:           []int64{node.ID},
		NodeMultipliers: map[int64]float64{node.ID: 2.0},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Hour).UTC()
	end := time.Now().Add(24 * time.Hour).UTC()
	if err := repo.AssignPackageToUser(ctx, "alice", pkgID, start, end, false, 0); err != nil {
		t.Fatal(err)
	}
	// Clear pkg.Nodes temporarily to verify deletion flow without package reference conflict;
	// weighted billing test re-evaluates GetUserWeightedTraffic with a weighted pkg template.
	if err := repo.UpdatePackage(ctx, storage.Package{ID: pkgID, Name: "Recycle Billing Pkg", TrafficLimitGB: 100, Nodes: []int64{}}); err != nil {
		t.Fatal(err)
	}

	snapJSON := `{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443}]}`
	if _, err := repo.UpsertCurrentXraySnapshot(ctx, archived.ID, snapJSON, "admin"); err != nil {
		t.Fatal(err)
	}

	var restoredSnapshotCalled atomic.Bool
	agentSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/child/xray/test-config":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/child/xray/config":
			if r.Method == stdhttp.MethodPut || r.Method == stdhttp.MethodPost {
				restoredSnapshotCalled.Store(true)
				_, _ = w.Write([]byte(`{"success":true}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"config":` + snapJSON + `}`))
		case "/api/child/inbounds":
			_, _ = w.Write([]byte(`{"success":true,"inbounds":[]}`))
		case "/api/child/services/control":
			_, _ = w.Write([]byte(`{"success":true}`))
		case "/api/child/services/status":
			_, _ = w.Write([]byte(`{"success":true,"xray":{"running":true,"installed":true}}`))
		case "/api/child/xray/status":
			_, _ = w.Write([]byte(`{"success":true,"running":true,"version":"1.8.0"}`))
		default:
			w.WriteHeader(stdhttp.StatusNotFound)
		}
	}))
	defer agentSrv.Close()

	remoteMgr := NewRemoteManageHandler(repo, nil)
	wsHandler := NewRemoteWSHandler(repo, nil)
	srvHandler := NewXrayServerHandler(repo, nil, nil)
	srvHandler.SetRemoteManager(remoteMgr)
	srvHandler.SetWSHandler(wsHandler)

	// 1. Force delete with default 7-day retention -> moves to Recycle Bin
	delReq := httptest.NewRequest(stdhttp.MethodPost, "/api/admin/remote-servers/delete", strings.NewReader(`{"id":1,"force":true}`))
	delRec := httptest.NewRecorder()
	srvHandler.DeleteRemoteServer(delRec, delReq)
	if delRec.Code != stdhttp.StatusOK {
		t.Fatalf("force recycle status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	var delResp RemoteServerResponse
	if err := json.NewDecoder(delRec.Body).Decode(&delResp); err != nil {
		t.Fatal(err)
	}
	if !delResp.Success || !delResp.Recycled || delResp.PurgeAfter == nil {
		t.Fatalf("unexpected recycle response: %+v", delResp)
	}

	// Active getters/listings hide recycled server
	if _, err := repo.GetRemoteServer(ctx, archived.ID); !errors.Is(err, storage.ErrRemoteServerNotFound) {
		t.Fatalf("GetRemoteServer while recycled = %v", err)
	}
	if _, err := repo.GetRemoteServerByToken(ctx, "old-agent-token"); !errors.Is(err, storage.ErrRemoteServerNotFound) {
		t.Fatalf("GetRemoteServerByToken while recycled = %v", err)
	}
	listResp := srvHandler.BuildRemoteServersList(ctx)
	if len(listResp.Servers) != 0 || listResp.RecycleBinCount != 1 {
		t.Fatalf("BuildRemoteServersList while recycled = %+v", listResp)
	}

	// Same-name creation blocked while recycled copy exists
	dupReq := httptest.NewRequest(stdhttp.MethodPost, "/api/admin/remote-servers/create", strings.NewReader(`{"name":"Edge-SGP","connection_mode":"websocket"}`))
	dupRec := httptest.NewRecorder()
	srvHandler.CreateRemoteServer(dupRec, dupReq)
	if dupRec.Code != stdhttp.StatusConflict {
		t.Fatalf("duplicate name while recycled status=%d body=%s, want 409", dupRec.Code, dupRec.Body.String())
	}

	// Admin nodes list hides nodes belonging to recycled server while DB retains them
	nodeHandler := NewNodesHandler(repo, "", remoteMgr)
	adminListReq := httptest.NewRequest(stdhttp.MethodGet, "/api/nodes", nil)
	adminListReq = adminListReq.WithContext(auth.ContextWithUsername(adminListReq.Context(), "admin"))
	adminListRec := httptest.NewRecorder()
	nodeHandler.ServeHTTP(adminListRec, adminListReq)
	var adminNodes struct {
		Nodes []storage.Node `json:"nodes"`
	}
	_ = json.NewDecoder(adminListRec.Body).Decode(&adminNodes)
	if len(adminNodes.Nodes) != 0 {
		t.Fatalf("expected recycled server nodes hidden from active /api/nodes, got %d", len(adminNodes.Nodes))
	}

	// Recycle bin list returns preserved metrics
	binReq := httptest.NewRequest(stdhttp.MethodGet, "/api/admin/remote-servers/recycle-bin", nil)
	binRec := httptest.NewRecorder()
	srvHandler.ListRecycledRemoteServers(binRec, binReq)
	if binRec.Code != stdhttp.StatusOK {
		t.Fatalf("recycle-bin GET status=%d body=%s", binRec.Code, binRec.Body.String())
	}
	var binResp struct {
		Success bool                           `json:"success"`
		Servers []storage.RecycledRemoteServer `json:"servers"`
	}
	if err := json.NewDecoder(binRec.Body).Decode(&binResp); err != nil {
		t.Fatal(err)
	}
	if len(binResp.Servers) != 1 || binResp.Servers[0].NodesCount != 1 || !binResp.Servers[0].HasXraySnapshot || binResp.Servers[0].TrafficUsed != 3072 {
		t.Fatalf("unexpected recycle bin entry: %+v", binResp.Servers)
	}

	// Historical billing still retains cumulative usage and weighted resolution even while recycled
	usedBytes, err := repo.GetUserTotalTraffic(ctx, "alice")
	if err != nil || usedBytes != 2000 {
		t.Fatalf("preserved user total traffic = %d, err=%v, want 2000", usedBytes, err)
	}
	weightedBytes, err := repo.GetUserWeightedTraffic(ctx, "alice", &storage.Package{
		Nodes:           []int64{node.ID},
		NodeMultipliers: map[int64]float64{node.ID: 2.0},
		TrafficMode:     "twoway",
	})
	if err != nil || weightedBytes != 4000 {
		t.Fatalf("preserved weighted traffic while recycled = %d, err=%v, want 4000", weightedBytes, err)
	}

	// 2. Restore in-place
	_ = repo.SetSystemSetting(ctx, "master_url", "https://panel.example.test")
	restoreReq := httptest.NewRequest(stdhttp.MethodPost, "/api/admin/remote-servers/recycle-bin/restore", strings.NewReader(`{"id":1}`))
	restoreRec := httptest.NewRecorder()
	srvHandler.RestoreRecycledRemoteServer(restoreRec, restoreReq)
	if restoreRec.Code != stdhttp.StatusOK {
		t.Fatalf("restore status=%d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	restoredSrv, err := repo.GetRemoteServer(ctx, archived.ID)
	if err != nil || restoredSrv.Status != storage.RemoteServerStatusOffline {
		t.Fatalf("restored server = %+v, err=%v", restoredSrv, err)
	}
	if !remoteMgr.consumeExpectRecovery(archived.ID) {
		t.Fatal("expected expectRecovery flag armed after restore")
	}
	// Cumulative traffic stays 3072, incremental baseline reset allows fresh deltas from 0
	if err := repo.UpsertNodeTraffic(ctx, archived.ID, "vless-in", "inbound", 100, 200, false); err != nil {
		t.Fatal(err)
	}
	newTotal, _ := repo.GetServerTrafficUsed(ctx, archived.ID)
	if newTotal != 3372 {
		t.Fatalf("after fresh traffic after restore: total=%d, want 3372", newTotal)
	}

	// 3. Move back into recycle bin, create a fresh replacement server, and Adopt it
	if _, err := repo.RecycleRemoteServer(ctx, archived.ID, "reinstall test", 7); err != nil {
		t.Fatal(err)
	}
	agentPort := testServerPort(t, agentSrv.URL)
	replacement := &storage.RemoteServer{
		Name:           "Edge-SGP-New",
		Token:          "replacement-token",
		Status:         storage.RemoteServerStatusConnected,
		IPAddress:      "127.0.0.1",
		PullAddress:    "127.0.0.1",
		PullPort:       agentPort,
		ListenPort:     agentPort,
		ConnectionMode: storage.ConnectionModePull,
		XrayMode:       "embedded",
	}
	if err := repo.CreateRemoteServer(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	adoptBody, _ := json.Marshal(map[string]int64{
		"archived_id":      archived.ID,
		"target_server_id": replacement.ID,
	})
	adoptReq := httptest.NewRequest(stdhttp.MethodPost, "/api/admin/remote-servers/recycle-bin/adopt", bytes.NewReader(adoptBody))
	adoptRec := httptest.NewRecorder()
	srvHandler.AdoptReplacementIntoRecycledServer(adoptRec, adoptReq)
	if adoptRec.Code != stdhttp.StatusOK {
		t.Fatalf("adopt status=%d body=%s", adoptRec.Code, adoptRec.Body.String())
	}

	// Replacement shell should be gone; archived should have replacement's token & updated node host
	if _, err := repo.GetRemoteServer(ctx, replacement.ID); !errors.Is(err, storage.ErrRemoteServerNotFound) {
		t.Fatalf("replacement shell still exists: %v", err)
	}
	byNewTok, err := repo.GetRemoteServerByToken(ctx, "replacement-token")
	if err != nil || byNewTok.ID != archived.ID || byNewTok.Name != "Edge-SGP" {
		t.Fatalf("adopted server lookup by new token = %+v, err=%v", byNewTok, err)
	}
	updatedNode, err := repo.GetNodeByID(ctx, node.ID)
	if err != nil || !strings.Contains(updatedNode.ClashConfig, `"server":"127.0.0.1"`) {
		t.Fatalf("expected clash_config updated to adopted IP 127.0.0.1, got: %s (err=%v)", updatedNode.ClashConfig, err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !restoredSnapshotCalled.Load() {
		time.Sleep(25 * time.Millisecond)
	}
	if !restoredSnapshotCalled.Load() {
		t.Fatal("expected SyncXrayConfigOnReconnect to restore Xray snapshot onto adopted server")
	}

	// 4. Test PurgeExpiredRecycledServers & direct purge
	if _, err := repo.RecycleRemoteServer(ctx, archived.ID, "expire test", 7); err != nil {
		t.Fatal(err)
	}
	if purged, err := repo.PurgeExpiredRecycledServers(ctx, time.Now().UTC()); err != nil || len(purged) != 0 {
		t.Fatalf("unexpected premature purge: purged=%v err=%v", purged, err)
	}
	if purged, err := repo.PurgeExpiredRecycledServers(ctx, time.Now().UTC().Add(8*24*time.Hour)); err != nil || len(purged) != 1 || purged[0] != archived.ID {
		t.Fatalf("expected purge of %d, got %v err=%v", archived.ID, purged, err)
	}
	if _, err := repo.GetNodeByID(ctx, node.ID); !errors.Is(err, storage.ErrNodeNotFound) && !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected node deleted on purge, got err=%v", err)
	}

	// 5. Verify permanent: true bypasses recycle bin immediately
	direct := &storage.RemoteServer{
		Name:           "Edge-Direct-Purge",
		Token:          "direct-purge-tok",
		Status:         storage.RemoteServerStatusOffline,
		ConnectionMode: storage.ConnectionModeWebSocket,
		XrayMode:       "embedded",
	}
	if err := repo.CreateRemoteServer(ctx, direct); err != nil {
		t.Fatal(err)
	}
	permBody, _ := json.Marshal(RemoteServerDeleteRequest{ID: direct.ID, Force: true, Permanent: true})
	permReq := httptest.NewRequest(stdhttp.MethodPost, "/api/admin/remote-servers/delete", bytes.NewReader(permBody))
	permRec := httptest.NewRecorder()
	srvHandler.DeleteRemoteServer(permRec, permReq)
	if permRec.Code != stdhttp.StatusOK {
		t.Fatalf("permanent force delete status=%d body=%s", permRec.Code, permRec.Body.String())
	}
	recycledList, err := repo.ListRecycledRemoteServers(ctx)
	if err != nil || len(recycledList) != 0 {
		t.Fatalf("permanent delete left server in recycle bin: %+v, err=%v", recycledList, err)
	}
}
