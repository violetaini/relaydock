package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestMonitoringPluginLifecycleAndPublicScope(t *testing.T) {
	ctx := context.Background()
	repo, node := newProbePublicRepository(t)
	enableProbeForServer(t, repo, node.ID)
	for _, username := range []string{"founder", "admin"} {
		if err := repo.CreateUser(ctx, username, "", "", "unused", storage.RoleAdmin, ""); err != nil {
			t.Fatal(err)
		}
	}
	tokens := auth.NewTokenStore(time.Hour)
	founder, _, err := tokens.Issue("founder")
	if err != nil {
		t.Fatal(err)
	}
	admin, _, err := tokens.Issue("admin")
	if err != nil {
		t.Fatal(err)
	}
	store := NewProbeMetricsStore()
	collector := NewMonitoringCollector(repo, store)
	store.SetMonitoringCollector(collector)
	market := NewPluginMarket(repo, NewWebSSHHandler(tokens, repo, &RemoteWSHandler{}))
	market.monitoring = collector
	bundle := []byte(`{"id":"monitoring","version":"1.0.0","capability":"monitoring.v1","script":"void 0","style":"body{}","notices":""}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(bundle))
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		switch path {
		case "catalog.json":
			return []byte(fmt.Sprintf(`{"schema":1,"plugins":[{"id":"monitoring","version":"1.0.0","capability":"monitoring.v1","name":"Monitoring","publisher":"RelayDock","description":"Histories","sha256":"%s"}]}`, digest)), nil
		case "packages/monitoring-1.0.0.json":
			return bundle, nil
		}
		return nil, fmt.Errorf("unexpected repository path %s", path)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /plugins/{plugin}/install", market.Install)
	mux.HandleFunc("DELETE /plugins/{plugin}/installation", market.Uninstall)
	mux.HandleFunc("GET /admin", market.AdminMonitoring)
	mux.HandleFunc("PUT /admin", market.ConfigureMonitoring)
	mux.HandleFunc("GET /public", market.PublicMonitoring)
	mux.HandleFunc("GET /renderer", market.MonitoringRenderer)
	call := func(method, path, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(body))
		req.Header.Set("Origin", "https://panel.example")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, rec.Code, want, rec.Body)
		}
		return rec
	}
	assertPing := func(want string) {
		t.Helper()
		if got := agentRuntimeConfigUpdates(ctx, repo, node.ID, AgentCapabilities{})["probe_collect_ping"]; got != want {
			t.Fatalf("probe_collect_ping = %q, want %q", got, want)
		}
	}

	assertPing("0")
	call("GET", "/public", "", "", 404)
	call("GET", "/renderer", "", "", 404)
	call("POST", "/plugins/monitoring/install", founder, "", 404) // catalog hash is insufficient
	market.approvedDigest = func(id, version string) string {
		if id == "monitoring" && version == "1.0.0" {
			return digest
		}
		return ""
	}
	call("POST", "/plugins/monitoring/install", admin, "", 403)
	call("POST", "/plugins/monitoring/install", founder, "", 201)
	assertPing("1")
	call("GET", "/admin", "", "", 403)
	call("GET", "/public", "", "", 200)
	call("PUT", "/admin", admin, `{"enabled":false}`, 403)
	renderer := call("GET", "/renderer", "", "", 200)
	csp := renderer.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'sha256-") {
		t.Fatalf("unexpected renderer CSP: %s", csp)
	}
	if strings.Contains(csp, "sandbox") {
		t.Fatalf("renderer CSP must not force opaque sandbox origin (breaks mobile DPR layout): %s", csp)
	}

	now := time.Now()
	store.IngestSys(node.ID, ProbeSysWire{HasCPU: true, CPUPct: 0, LoadAvg: "0.07 0.05 0.02 3/334 58103", HasMem: true, MemUsed: 1, MemTotal: 4})
	store.ingestMonitoringLatency(node.ID, []monitoringLatency{
		{Key: "cloudflare", Success: true, LatencyMs: 31, At: now.Unix()},
		{Key: "alidns", Success: false, At: now.Unix()},
	})
	if err := collector.collect(ctx, now); err != nil {
		t.Fatal(err)
	}
	adminHistory := call("GET", "/admin?node="+strconv.FormatInt(node.ID, 10)+"&range=24h", admin, "", 200)
	var result struct{ Points []storage.MonitoringPoint }
	if err := json.Unmarshal(adminHistory.Body.Bytes(), &result); err != nil || len(result.Points) != 1 {
		t.Fatalf("unexpected history %s: %v", adminHistory.Body, err)
	}
	p := result.Points[0]
	if p.CPU == nil || *p.CPU != 0 || p.Memory == nil || *p.Memory != 25 || p.Load1 == nil || *p.Load1 != 0.07 ||
		p.Processes == nil || *p.Processes != 334 || p.Cloudflare == nil ||
		*p.Cloudflare != 31 || p.AliDNS != nil || p.AliDNSFailure == nil || *p.AliDNSFailure != 1 {
		t.Fatalf("unexpected history point %+v", p)
	}

	call("PUT", "/admin", founder, `{"public":true}`, 200)
	setProbePublicSetting(t, repo, probeDisguiseShowNameKey, "0")
	setProbePublicSetting(t, repo, probeDisguiseMetricCPUKey, "0")
	publicList := call("GET", "/public", "", "", 200)
	var published struct{ Nodes []monitoringNode }
	if err := json.Unmarshal(publicList.Body.Bytes(), &published); err != nil || len(published.Nodes) != 1 {
		t.Fatalf("unexpected public list %s: %v", publicList.Body, err)
	}
	key := published.Nodes[0].Key
	if len(key) != 32 || published.Nodes[0].Name == node.Name {
		t.Fatalf("unexpected public identity %s", publicList.Body)
	}
	payload, err := NewProbePublicHandler(repo, nil, store).buildPayloadUncached(ctx)
	if err != nil || len(payload["servers"].([]probeServer)) != 1 || payload["servers"].([]probeServer)[0].MonitoringKey != key {
		t.Fatalf("public cards and monitoring history use different node keys: %v", err)
	}
	call("GET", "/public?node="+strconv.FormatInt(node.ID, 10), "", "", 404)
	history := call("GET", "/public?node="+key+"&range=7d", "", "", 200)
	result.Points = nil
	if err := json.Unmarshal(history.Body.Bytes(), &result); err != nil || len(result.Points) != 1 ||
		result.Points[0].CPU != nil || result.Points[0].Memory == nil {
		t.Fatalf("unexpected public history %s: %v", history.Body, err)
	}
	setProbePublicSetting(t, repo, probeDisguiseMetricTrafficKey, "0")
	detail := call("GET", "/public?node="+key+"&detail=1", "", "", 200)
	var response struct{ Node monitoringDetail }
	if err := json.Unmarshal(detail.Body.Bytes(), &response); err != nil || response.Node.Name != "节点 1" ||
		response.Node.CPUPct != nil || response.Node.TrafficUsed != nil || response.Node.MemUsed == nil {
		t.Fatalf("public detail did not apply visibility settings: %s (%v)", detail.Body, err)
	}
	setProbePublicSetting(t, repo, probeDisguiseServerIDsKey, "[]")
	call("GET", "/public?node="+key, "", "", 404)

	call("PUT", "/admin", founder, `{"enabled":false}`, 200)
	assertPing("0")
	call("GET", "/admin", admin, "", 404)
	call("GET", "/renderer", "", "", 404)
	call("DELETE", "/plugins/monitoring/installation", founder, "", 204)
	call("POST", "/plugins/monitoring/install", founder, "", 201)
	assertPing("1")
	call("GET", "/public", "", "", 200)
	if err := repo.PruneMonitoringHistory(ctx, now.Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	after := call("GET", "/admin?node="+strconv.FormatInt(node.ID, 10), admin, "", 200)
	if err := json.Unmarshal(after.Body.Bytes(), &result); err != nil || len(result.Points) != 0 {
		t.Fatalf("prune left records %s: %v", after.Body, err)
	}
}

func TestMonitoringCustomWindowIsBounded(t *testing.T) {
	now := time.Unix(1790000000, 0)
	query := url.Values{"range": {"custom"}, "from": {strconv.FormatInt(now.Add(-3*time.Hour).Unix(), 10)}, "to": {strconv.FormatInt(now.Unix(), 10)}}
	from, to, step, ok := monitoringWindow(query, now)
	if !ok || from != now.Add(-3*time.Hour).Unix() || to != now.Unix() || step != 60 {
		t.Fatalf("unexpected custom interval: %d %d %d %v", from, to, step, ok)
	}
	query.Set("from", strconv.FormatInt(now.Add(-8*24*time.Hour).Unix(), 10))
	if _, _, _, ok := monitoringWindow(query, now); ok {
		t.Fatal("custom window exceeded the history retention")
	}
}

func TestMonitoringTasksAndRetentionPolicy(t *testing.T) {
	ctx := context.Background()
	repo, node := newProbePublicRepository(t)
	enableProbeForServer(t, repo, node.ID)
	if err := repo.CreateUser(ctx, "founder", "", "", "unused", storage.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	tokens := auth.NewTokenStore(time.Hour)
	founder, _, err := tokens.Issue("founder")
	if err != nil {
		t.Fatal(err)
	}

	store := NewProbeMetricsStore()
	collector := NewMonitoringCollector(repo, store)
	store.SetMonitoringCollector(collector)
	market := NewPluginMarket(repo, NewWebSSHHandler(tokens, repo, &RemoteWSHandler{}))
	market.monitoring = collector
	bundle := []byte(`{"id":"monitoring","version":"1.4.0","capability":"monitoring.v1","script":"void 0","style":"body{}","notices":""}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(bundle))
	market.approvedDigest = func(id, version string) string {
		if id == "monitoring" && version == "1.4.0" {
			return digest
		}
		return ""
	}
	if _, err := repo.InstallPlugin(ctx, "founder", storage.InstalledPlugin{
		ID: "monitoring", Version: "1.4.0", Capability: "monitoring.v1", Name: "Monitoring", Publisher: "RelayDock",
	}, bundle); err != nil {
		t.Fatal(err)
	}
	collector.Refresh(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/monitoring/tasks", market.AdminListMonitoringTasks)
	mux.HandleFunc("POST /api/admin/monitoring/tasks", market.AdminCreateMonitoringTask)
	mux.HandleFunc("PUT /api/admin/monitoring/tasks/{id}", market.AdminUpdateMonitoringTask)
	mux.HandleFunc("DELETE /api/admin/monitoring/tasks/{id}", market.AdminDeleteMonitoringTask)
	mux.HandleFunc("PUT /api/admin/monitoring/servers/{id}/tasks", market.AdminSetServerMonitoringTasks)
	mux.HandleFunc("GET /api/admin/monitoring/retention", market.AdminGetMonitoringRetention)
	mux.HandleFunc("PUT /api/admin/monitoring/retention", market.AdminUpdateMonitoringRetention)
	mux.HandleFunc("POST /api/admin/monitoring/retention/compact", market.AdminCompactMonitoringDB)
	mux.HandleFunc("GET /api/admin/plugins/monitoring", market.AdminMonitoring)
	mux.HandleFunc("GET /api/public/probe-monitoring", market.PublicMonitoring)

	call := func(method, path, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(body))
		req.Header.Set("Origin", "https://panel.example")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, rec.Code, want, rec.Body)
		}
		return rec
	}

	// 1. Default tasks should be seeded and attached to existing node
	listRec := call("GET", "/api/admin/monitoring/tasks", founder, "", 200)
	var listResp struct {
		Tasks   []storage.MonitoringPingTask `json:"tasks"`
		Servers []monitoringServerSummary    `json:"servers"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Tasks) != 2 || len(listResp.Servers) != 1 {
		t.Fatalf("expected 2 seeded tasks & 1 server, got tasks=%d servers=%d", len(listResp.Tasks), len(listResp.Servers))
	}

	// 2. Create a custom ICMP & HTTP task
	createBody := fmt.Sprintf(`{"name":"Google ICMP","type":"icmp","target":"8.8.8.8","interval_sec":10,"default_enabled":true,"server_ids":[%d]}`, node.ID)
	createRec := call("POST", "/api/admin/monitoring/tasks", founder, createBody, 201)
	var created storage.MonitoringPingTask
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil || created.ID <= 0 {
		t.Fatalf("create failed: %s (%v)", createRec.Body, err)
	}

	// Verify agent updates contain the new task key & interval
	updates := agentRuntimeConfigUpdates(ctx, repo, node.ID, AgentCapabilities{})
	if updates["probe_collect_ping"] != "1" || !strings.Contains(updates["probe_ping_targets"], monitoringTaskKey(created.ID)) {
		t.Fatalf("unexpected agent updates: %+v", updates)
	}
	if updates["probe_ping_interval_ms"] != "10000" {
		t.Fatalf("expected min interval 10000ms, got %q", updates["probe_ping_interval_ms"])
	}

	// 3. Ingest latency samples for custom task (1 ok + 1 drop) and verify public API strips target
	now := time.Now().Truncate(time.Minute)
	store.ingestMonitoringLatency(node.ID, []monitoringLatency{
		{Key: monitoringTaskKey(created.ID), Success: true, LatencyMs: 42, At: now.Unix()},
		{Key: monitoringTaskKey(created.ID), Success: false, At: now.Unix() + 10},
	})
	if err := collector.collect(ctx, now.Add(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	pubListRec := call("GET", "/api/public/probe-monitoring", "", "", 200)
	var pubList struct{ Nodes []monitoringNode }
	_ = json.Unmarshal(pubListRec.Body.Bytes(), &pubList)
	pubHistRec := call("GET", "/api/public/probe-monitoring?node="+pubList.Nodes[0].Key+"&range=1h", "", "", 200)
	if strings.Contains(pubHistRec.Body.String(), "8.8.8.8") {
		t.Fatalf("public monitoring leaked target host: %s", pubHistRec.Body)
	}
	if !strings.Contains(pubHistRec.Body.String(), "Google ICMP") || !strings.Contains(pubHistRec.Body.String(), monitoringTaskKey(created.ID)) {
		t.Fatalf("public monitoring missing custom ping task: %s", pubHistRec.Body)
	}

	// 4. Retention policy: disabling processes (0 days) prevents persisting processes and clears existing rows
	store.IngestSys(node.ID, ProbeSysWire{HasCPU: true, CPUPct: 20, LoadAvg: "0.50 0.40 0.30 2/128 999"})
	if err := collector.collect(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	retBody := `{"bucket_1m_minutes":600,"bucket_5m_minutes":3000,"bucket_1h_hours":600,"metrics":{"cpu":30,"memory":30,"disk":30,"network":30,"load":30,"processes":0,"ping":7}}`
	call("PUT", "/api/admin/monitoring/retention", founder, retBody, 200)
	adminHistRec := call("GET", "/api/admin/plugins/monitoring?node="+strconv.FormatInt(node.ID, 10)+"&range=1h", founder, "", 200)
	var histResp struct{ Points []storage.MonitoringPoint }
	if err := json.Unmarshal(adminHistRec.Body.Bytes(), &histResp); err != nil {
		t.Fatal(err)
	}
	for _, pt := range histResp.Points {
		if pt.Processes != nil {
			t.Fatalf("expected processes to be cleared when retention=0, got %+v", pt)
		}
	}

	// 5. Compact DB endpoint works cleanly
	compactRec := call("POST", "/api/admin/monitoring/retention/compact", founder, "", 200)
	if !strings.Contains(compactRec.Body.String(), "db_size_bytes") {
		t.Fatalf("unexpected compact response: %s", compactRec.Body)
	}

	// 6. Delete task works cleanly
	call("DELETE", "/api/admin/monitoring/tasks/"+strconv.FormatInt(created.ID, 10), founder, "", 204)
}
