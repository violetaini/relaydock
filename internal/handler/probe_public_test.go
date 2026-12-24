package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/violetaini/relaydock/internal/storage"
)

func newProbePublicRepository(t *testing.T) (*storage.TrafficRepository, *storage.RemoteServer) {
	t.Helper()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "probe-public.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	server := &storage.RemoteServer{
		Name:              "public-edge",
		Token:             "probe-private-token",
		Status:            storage.RemoteServerStatusConnected,
		IPAddress:         "198.51.100.93",
		IPAddressV6:       "2001:db8:1234::93",
		Domain:            "private.example.test",
		PullAddress:       "private-pull.example.test",
		PullToken:         "probe-private-pull-token",
		AgentToken:        "probe-private-agent-token",
		TrafficLimit:      2 << 30,
		TrafficUsedOffset: 4096,
	}
	if err := repo.CreateRemoteServer(context.Background(), server); err != nil {
		t.Fatalf("CreateRemoteServer: %v", err)
	}
	if err := repo.UpdateRemoteServerSpeed(context.Background(), server.ID, 1234, 5678); err != nil {
		t.Fatalf("UpdateRemoteServerSpeed: %v", err)
	}
	return repo, server
}

func setProbePublicSetting(t *testing.T, repo *storage.TrafficRepository, key, value string) {
	t.Helper()
	if err := repo.SetSystemSetting(context.Background(), key, value); err != nil {
		t.Fatalf("SetSystemSetting(%q): %v", key, err)
	}
}

func enableProbeForServer(t *testing.T, repo *storage.TrafficRepository, serverID int64) {
	t.Helper()
	setProbePublicSetting(t, repo, probeDisguiseEnabledKey, "1")
	setProbePublicSetting(t, repo, probeDisguiseTitleKey, "Status Monitor")
	setProbePublicSetting(t, repo, probeDisguiseServerIDsKey, "["+strconv.FormatInt(serverID, 10)+"]")
	setProbePublicSetting(t, repo, probeDisguiseShowNameKey, "1")
	setProbePublicSetting(t, repo, probeDisguiseMetricCPUKey, "1")
	setProbePublicSetting(t, repo, probeDisguiseMetricMemKey, "1")
	setProbePublicSetting(t, repo, probeDisguiseMetricDiskKey, "1")
	setProbePublicSetting(t, repo, probeDisguiseMetricTrafficKey, "1")
	setProbePublicSetting(t, repo, probeDisguiseMetricSpeedKey, "1")
}

func decodeProbePayload(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", response.Code, http.StatusOK, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	return payload
}

func TestProbePublicPayloadUsesAllowlistAndLiveMetrics(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	enableProbeForServer(t, repo, server.ID)
	geoIPCache.Store(server.IPAddress, "US")
	t.Cleanup(func() { geoIPCache.Delete(server.IPAddress) })

	metrics := NewProbeMetricsStore()
	if ok := metrics.IngestSys(server.ID, ProbeSysWire{
		CPUPct:  17.5,
		LoadAvg: "0.12 0.08 0.03",
		HasCPU:  true,
		MemUsed: 3 << 30, MemTotal: 8 << 30, HasMem: true,
		DiskUsed: 40 << 30, DiskTotal: 100 << 30, HasDisk: true,
	}); !ok {
		t.Fatal("IngestSys returned false for a valid report")
	}

	handler := NewProbePublicHandler(repo, nil, metrics)
	request := httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if cacheControl := response.Header().Get("Cache-Control"); !strings.Contains(cacheControl, "no-store") {
		t.Fatalf("Cache-Control=%q, want no-store", cacheControl)
	}
	payload := decodeProbePayload(t, response)
	if payload["enabled"] != true {
		t.Fatalf("enabled=%#v, want true", payload["enabled"])
	}
	if payload["title"] != "Status Monitor" {
		t.Fatalf("title=%#v", payload["title"])
	}

	servers, ok := payload["servers"].([]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("servers=%#v, want one selected server", payload["servers"])
	}
	probe, ok := servers[0].(map[string]any)
	if !ok {
		t.Fatalf("server payload=%T, want object", servers[0])
	}
	wantKeys := map[string]bool{
		"name": true, "country_code": true, "online": true, "upload_speed": true, "download_speed": true,
		"traffic_used": true, "traffic_limit": true,
		"cpu_pct": true, "loadavg": true,
		"mem_used": true, "mem_total": true, "disk_used": true, "disk_total": true,
	}
	for key := range probe {
		if !wantKeys[key] {
			t.Fatalf("public probe returned non-allowlisted key %q: %#v", key, probe)
		}
	}
	for _, key := range []string{"cpu_pct", "loadavg", "mem_used", "mem_total", "disk_used", "disk_total"} {
		if _, ok := probe[key]; !ok {
			t.Fatalf("public probe omitted live metric %q: %#v", key, probe)
		}
	}
	if probe["cpu_pct"] != 17.5 || probe["loadavg"] != "0.12 0.08 0.03" {
		t.Fatalf("cpu payload=%#v", probe)
	}
	if probe["country_code"] != "US" {
		t.Fatalf("country_code=%#v, want US", probe["country_code"])
	}
	if probe["online"] != true || probe["upload_speed"] != float64(1234) || probe["download_speed"] != float64(5678) {
		t.Fatalf("live status payload=%#v", probe)
	}

	body := response.Body.String()
	for _, sensitive := range []string{
		server.Token, server.IPAddress, server.IPAddressV6, server.Domain,
		server.PullAddress, server.PullToken, server.AgentToken,
	} {
		if strings.Contains(body, sensitive) {
			t.Fatalf("public payload leaked sensitive server value %q: %s", sensitive, body)
		}
	}
}

func TestProbeDisguiseDefaultsToAllServersUntilAnEmptySelectionIsSaved(t *testing.T) {
	repo, first := newProbePublicRepository(t)
	second := &storage.RemoteServer{
		Name:      "second-public-edge",
		Token:     "second-probe-private-token",
		Status:    storage.RemoteServerStatusConnected,
		IPAddress: "203.0.113.94",
	}
	if err := repo.CreateRemoteServer(context.Background(), second); err != nil {
		t.Fatalf("CreateRemoteServer(second): %v", err)
	}
	setProbePublicSetting(t, repo, probeDisguiseEnabledKey, "1")
	setProbePublicSetting(t, repo, probeDisguiseShowNameKey, "1")

	public := NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	response := httptest.NewRecorder()
	public.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	payload := decodeProbePayload(t, response)
	servers, ok := payload["servers"].([]any)
	if !ok || len(servers) != 2 {
		t.Fatalf("default selection servers=%#v, want both remote servers", payload["servers"])
	}

	settings := NewSystemSettingsHandler(repo, nil)
	settingsResponse := httptest.NewRecorder()
	settings.GetProbeDisguise(settingsResponse, httptest.NewRequest(http.MethodGet, "/api/admin/system-settings/probe-disguise", nil))
	var config map[string]any
	if err := json.Unmarshal(settingsResponse.Body.Bytes(), &config); err != nil {
		t.Fatalf("decode settings response: %v", err)
	}
	if config["server_ids_default"] != true {
		t.Fatalf("server_ids_default=%#v, want true", config["server_ids_default"])
	}
	ids, ok := config["server_ids"].([]any)
	if !ok || len(ids) != 2 || ids[0] != float64(first.ID) || ids[1] != float64(second.ID) {
		t.Fatalf("default server_ids=%#v, want [%d %d]", config["server_ids"], first.ID, second.ID)
	}

	setProbePublicSetting(t, repo, probeDisguiseServerIDsKey, "[]")
	public = NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	response = httptest.NewRecorder()
	public.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	payload = decodeProbePayload(t, response)
	if servers, ok := payload["servers"].([]any); !ok || len(servers) != 0 {
		t.Fatalf("explicit empty selection servers=%#v, want none", payload["servers"])
	}

	settingsResponse = httptest.NewRecorder()
	settings.GetProbeDisguise(settingsResponse, httptest.NewRequest(http.MethodGet, "/api/admin/system-settings/probe-disguise", nil))
	config = map[string]any{}
	if err := json.Unmarshal(settingsResponse.Body.Bytes(), &config); err != nil {
		t.Fatalf("decode explicit-empty settings response: %v", err)
	}
	if config["server_ids_default"] != false {
		t.Fatalf("server_ids_default=%#v, want false", config["server_ids_default"])
	}
	if ids, ok := config["server_ids"].([]any); !ok || len(ids) != 0 {
		t.Fatalf("explicit empty server_ids=%#v, want []", config["server_ids"])
	}

	// The editor can explicitly restore the dynamic all-server default.  This
	// must clear the saved empty array rather than serializing today's IDs.
	resetRequest := httptest.NewRequest(http.MethodPut, "/api/admin/system-settings/probe-disguise", strings.NewReader(`{
		"enabled": true,
		"title": "",
		"show_name": true,
		"server_ids_default": true
	}`))
	resetResponse := httptest.NewRecorder()
	settings.SetProbeDisguise(resetResponse, resetRequest)
	if resetResponse.Code != http.StatusOK {
		t.Fatalf("reset default status=%d body=%s", resetResponse.Code, resetResponse.Body.String())
	}
	if raw, err := repo.GetSystemSetting(context.Background(), probeDisguiseServerIDsKey); err != nil || raw != "" {
		t.Fatalf("default reset server_ids=%q err=%v, want empty setting", raw, err)
	}
	third := &storage.RemoteServer{Name: "third-public-edge", Token: "third-probe-private-token", Status: storage.RemoteServerStatusConnected, IPAddress: "203.0.113.95"}
	if err := repo.CreateRemoteServer(context.Background(), third); err != nil {
		t.Fatalf("CreateRemoteServer(third): %v", err)
	}
	public = NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	response = httptest.NewRecorder()
	public.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	payload = decodeProbePayload(t, response)
	if servers, ok := payload["servers"].([]any); !ok || len(servers) != 3 {
		t.Fatalf("restored default selection servers=%#v, want all three", payload["servers"])
	}
}

func TestProbeDisguiseEnabledDefaultsOnFreshInstallAndKeepsLegacyDisabled(t *testing.T) {
	repo, _ := newProbePublicRepository(t)
	settings := NewSystemSettingsHandler(repo, nil)

	configResponse := httptest.NewRecorder()
	settings.GetProbeDisguise(configResponse, httptest.NewRequest(http.MethodGet, "/api/admin/system-settings/probe-disguise", nil))
	var config map[string]any
	if err := json.Unmarshal(configResponse.Body.Bytes(), &config); err != nil {
		t.Fatalf("decode default probe settings: %v", err)
	}
	if config["enabled"] != true {
		t.Fatalf("fresh probe enabled=%#v, want true", config["enabled"])
	}

	public := NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	response := httptest.NewRecorder()
	public.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	if payload := decodeProbePayload(t, response); payload["enabled"] != true {
		t.Fatalf("fresh public probe enabled=%#v, want true", payload["enabled"])
	}

	setProbePublicSetting(t, repo, probeDisguiseEnabledKey, "0")
	public = NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	response = httptest.NewRecorder()
	public.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	if payload := decodeProbePayload(t, response); payload["enabled"] != false {
		t.Fatalf("explicit disabled public probe=%#v, want false", payload["enabled"])
	}

	// Pre-change releases stored false as an empty switch. A non-empty
	// companion setting identifies that legacy editor state and keeps it off.
	setProbePublicSetting(t, repo, probeDisguiseEnabledKey, "")
	setProbePublicSetting(t, repo, probeDisguiseMetricCPUKey, "1")
	public = NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	response = httptest.NewRecorder()
	public.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	if payload := decodeProbePayload(t, response); payload["enabled"] != false {
		t.Fatalf("legacy disabled public probe=%#v, want false", payload["enabled"])
	}
}

func TestProbePublicPayloadHidesDisabledMetricFamiliesAndWorksWithoutStore(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	enableProbeForServer(t, repo, server.ID)
	setProbePublicSetting(t, repo, probeDisguiseShowNameKey, "")
	setProbePublicSetting(t, repo, probeDisguiseMetricCPUKey, "0")
	setProbePublicSetting(t, repo, probeDisguiseMetricMemKey, "0")
	setProbePublicSetting(t, repo, probeDisguiseMetricDiskKey, "0")
	setProbePublicSetting(t, repo, probeDisguiseMetricTrafficKey, "0")
	setProbePublicSetting(t, repo, probeDisguiseMetricSpeedKey, "0")

	// The constructor's two-argument form is used by older call sites and must
	// still serve a safe payload while system metrics have not been injected.
	handler := NewProbePublicHandler(repo, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	payload := decodeProbePayload(t, response)
	servers := payload["servers"].([]any)
	probe := servers[0].(map[string]any)
	if len(probe) != 1 || probe["online"] != true {
		t.Fatalf("hidden metrics payload=%#v, want only online", probe)
	}
	for _, configKey := range []string{"show_cpu", "show_memory", "show_disk", "show_traffic", "show_speed"} {
		if payload[configKey] != false {
			t.Fatalf("%s=%#v, want false", configKey, payload[configKey])
		}
	}
}

func TestProbePublicPayloadRetainsLastSystemMetricsWhenServerIsOffline(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	enableProbeForServer(t, repo, server.ID)
	metrics := NewProbeMetricsStore()
	if ok := metrics.IngestSys(server.ID, ProbeSysWire{
		CPUPct:  9.5,
		HasCPU:  true,
		MemUsed: 2 << 30, MemTotal: 8 << 30, HasMem: true,
		DiskUsed: 30 << 30, DiskTotal: 100 << 30, HasDisk: true,
	}); !ok {
		t.Fatal("IngestSys returned false for a valid report")
	}
	if _, _, _, err := repo.MarkRemoteServerOfflineByID(context.Background(), server.ID); err != nil {
		t.Fatalf("MarkRemoteServerOfflineByID: %v", err)
	}
	snapshot := metrics.data[server.ID]
	snapshot.At = time.Now().Add(-time.Hour)
	metrics.data[server.ID] = snapshot
	setProbePublicSetting(t, repo, probeDisguiseMetricDiskKey, "0")

	response := httptest.NewRecorder()
	NewProbePublicHandler(repo, nil, metrics).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	probe := decodeProbePayload(t, response)["servers"].([]any)[0].(map[string]any)
	if probe["online"] != false {
		t.Fatalf("online=%#v, want false", probe["online"])
	}
	if probe["cpu_pct"] != 9.5 || probe["mem_used"] != float64(2<<30) || probe["mem_total"] != float64(8<<30) {
		t.Fatalf("offline payload lost last system sample: %#v", probe)
	}
	for _, key := range []string{"disk_used", "disk_total"} {
		if _, ok := probe[key]; ok {
			t.Fatalf("offline payload exposed disabled %s: %#v", key, probe)
		}
	}
}

func TestProbeMetricsStorePrunesMissingNodesButRetainsLastSamples(t *testing.T) {
	metrics := NewProbeMetricsStore()
	metrics.data[11] = ProbeSysSnapshot{At: time.Now().Add(-probeMetricsMaxAge - time.Second), HasCPU: true}
	metrics.data[12] = ProbeSysSnapshot{At: time.Now(), HasCPU: true}
	metrics.data[13] = ProbeSysSnapshot{At: time.Now().Add(-time.Hour), HasCPU: true}
	metrics.PruneMissing(map[int64]struct{}{13: {}}, time.Now())
	if _, ok := metrics.data[11]; ok {
		t.Fatal("expired snapshot was retained")
	}
	if _, ok := metrics.data[12]; !ok {
		t.Fatal("fresh snapshot was removed")
	}
	if _, ok := metrics.LatestSnapshot(13); !ok {
		t.Fatal("registered node lost its last snapshot")
	}
	if _, ok := metrics.Snapshot(13); ok {
		t.Fatal("last snapshot was treated as a live report")
	}
}

func TestProbePublicUsesStoredHistoryWhenOfflineWithoutMemorySnapshot(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	ctx := context.Background()
	enableProbeForServer(t, repo, server.ID)
	if err := repo.CreateUser(ctx, "founder", "", "", "unused", storage.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if ok, err := repo.InstallPlugin(ctx, "founder", storage.InstalledPlugin{ID: storage.MonitoringPluginID, Version: "1.0.0"}, []byte("fixture")); err != nil || !ok {
		t.Fatalf("install fixture: %t, %v", ok, err)
	}
	if _, _, _, err := repo.MarkRemoteServerOfflineByID(ctx, server.ID); err != nil {
		t.Fatal(err)
	}
	cpu, memory, disk, latency := 9.5, 24.5, 81.0, 10.0
	now := time.Now().Unix()
	if err := repo.SaveMonitoringPoints(ctx, []storage.MonitoringPoint{
		{ServerID: server.ID, At: now - 120, CPU: &cpu, Memory: &memory, Disk: &disk},
		{ServerID: server.ID, At: now - 60, Cloudflare: &latency},
	}); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		response := httptest.NewRecorder()
		NewProbePublicHandler(repo, nil, NewProbeMetricsStore()).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
		return decodeProbePayload(t, response)["servers"].([]any)[0].(map[string]any)
	}
	probe := read()
	if probe["online"] != false || probe["cpu_pct"] != cpu || probe["mem_pct"] != memory || probe["disk_pct"] != disk {
		t.Fatalf("missing stored performance sample: %#v", probe)
	}
	setProbePublicSetting(t, repo, "monitoring_enabled", "0")
	if probe = read(); probe["cpu_pct"] != nil || probe["mem_pct"] != nil || probe["disk_pct"] != nil {
		t.Fatalf("private history reached the public card: %#v", probe)
	}
}

func TestProbeConfigUpdatesAlwaysCollectManagementTelemetry(t *testing.T) {
	repo, server := newProbePublicRepository(t)

	want := map[string]string{
		"probe_collect_cpu": "1", "probe_collect_mem": "1", "probe_collect_disk": "1",
	}
	if got := ProbeConfigUpdates(context.Background(), repo, server.ID); !mapsEqual(got, want) {
		t.Fatalf("disabled public probe config=%#v want=%#v", got, want)
	}

	enableProbeForServer(t, repo, server.ID)
	setProbePublicSetting(t, repo, probeDisguiseServerIDsKey, "[]")
	setProbePublicSetting(t, repo, probeDisguiseMetricMemKey, "0")
	if got := ProbeConfigUpdates(context.Background(), repo, server.ID); !mapsEqual(got, want) {
		t.Fatalf("hidden public metric config=%#v want=%#v", got, want)
	}
	zeroes := map[string]string{
		"probe_collect_cpu": "0", "probe_collect_mem": "0", "probe_collect_disk": "0",
	}
	if got := ProbeConfigUpdates(context.Background(), nil, server.ID); !mapsEqual(got, zeroes) {
		t.Fatalf("nil repo config=%#v want=%#v", got, zeroes)
	}
}

func TestRemoteServerListIncludesLiveMetricsAndCountryCode(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	metrics := NewProbeMetricsStore()
	if ok := metrics.IngestSys(server.ID, ProbeSysWire{
		CPUPct:  23.5,
		LoadAvg: "0.31 0.22 0.14",
		HasCPU:  true,
		MemUsed: 4 << 30, MemTotal: 8 << 30, HasMem: true,
		DiskUsed: 50 << 30, DiskTotal: 100 << 30, HasDisk: true,
	}); !ok {
		t.Fatal("IngestSys returned false for a valid report")
	}
	geoIPCache.Store(server.IPAddress, "US")
	t.Cleanup(func() { geoIPCache.Delete(server.IPAddress) })

	handler := NewXrayServerHandler(repo, nil, nil)
	handler.SetProbeMetricsStore(metrics)
	response := handler.BuildRemoteServersList(context.Background())
	if !response.Success || len(response.Servers) != 1 {
		t.Fatalf("server response=%+v", response)
	}
	extended := response.Servers[0]
	if extended.CountryCode != "US" {
		t.Fatalf("country_code=%q, want US", extended.CountryCode)
	}
	if extended.CPUPct == nil || *extended.CPUPct != 23.5 || extended.LoadAvg != "0.31 0.22 0.14" {
		t.Fatalf("cpu fields=%+v", extended)
	}
	if extended.MemUsed == nil || extended.MemTotal == nil || *extended.MemUsed != 4<<30 || *extended.MemTotal != 8<<30 {
		t.Fatalf("memory fields=%+v", extended)
	}
	if extended.DiskUsed == nil || extended.DiskTotal == nil || *extended.DiskUsed != 50<<30 || *extended.DiskTotal != 100<<30 {
		t.Fatalf("disk fields=%+v", extended)
	}
}

func TestProbeDisguiseRejectsInvalidLogoBeforeSavingOtherSettings(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	handler := NewSystemSettingsHandler(repo, nil)
	request := httptest.NewRequest(http.MethodPut, "/api/admin/system-settings/probe-disguise", strings.NewReader(`{
		"enabled": true,
		"title": "should not persist",
		"server_ids": [`+strconv.FormatInt(server.ID, 10)+`],
		"show_name": true,
		"logo": "ftp://invalid.example/logo.svg"
	}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	handler.SetProbeDisguise(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want=%d body=%s", response.Code, http.StatusBadRequest, response.Body.String())
	}
	for _, key := range []string{
		probeDisguiseEnabledKey,
		probeDisguiseTitleKey,
		probeDisguiseServerIDsKey,
		probeDisguiseShowNameKey,
		probeDisguiseLogoKey,
	} {
		if value, err := repo.GetSystemSetting(context.Background(), key); err != nil || value != "" {
			t.Fatalf("invalid logo partially saved %s=%q err=%v", key, value, err)
		}
	}
}

func mapsEqual(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for key, value := range want {
		if got[key] != value {
			return false
		}
	}
	return true
}

func TestProbePublicWebSocketDisabledAndEnabled(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	setProbePublicSetting(t, repo, probeDisguiseEnabledKey, "0")
	public := NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	wsHandler := NewProbeWSHandler(public)

	disabled := httptest.NewRecorder()
	wsHandler.ServeHTTP(disabled, httptest.NewRequest(http.MethodGet, "/api/public/probe-ws", nil))
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled websocket status=%d want=%d", disabled.Code, http.StatusNotFound)
	}

	enableProbeForServer(t, repo, server.ID)
	serverHTTP := httptest.NewServer(wsHandler)
	defer serverHTTP.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(serverHTTP.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial public websocket: %v", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	messageType, message, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read initial public websocket frame: %v", err)
	}
	if messageType != websocket.TextMessage {
		t.Fatalf("message type=%d want text", messageType)
	}
	var payload map[string]any
	if err := json.Unmarshal(message, &payload); err != nil {
		t.Fatalf("decode websocket payload: %v", err)
	}
	if payload["enabled"] != true {
		t.Fatalf("websocket enabled=%#v", payload["enabled"])
	}
	if strings.Contains(string(message), server.Token) || strings.Contains(string(message), server.IPAddress) {
		t.Fatalf("websocket payload leaked private server data: %s", message)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte("client payload is not allowed")); err != nil {
		t.Fatalf("write prohibited client payload: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set close read deadline: %v", err)
	}
	if _, _, err := conn.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
		t.Fatalf("public websocket accepted a client payload: %v", err)
	}
}

func TestProbeWebSocketBroadcastUsesOneSecondLiveCadence(t *testing.T) {
	if probeWSBroadcastPeriod != time.Second {
		t.Fatalf("probe websocket broadcast period=%s, want %s", probeWSBroadcastPeriod, time.Second)
	}
}

func TestProbeWebSocketReservesPendingClientLimits(t *testing.T) {
	handler := NewProbeWSHandler(nil)
	const address = "198.51.100.24"
	for range probeWSMaxPerIP {
		if !handler.reserveClientSlot(address) {
			t.Fatal("expected per-IP reservation to succeed below the limit")
		}
	}
	if handler.reserveClientSlot(address) {
		t.Fatal("per-IP reservation exceeded its limit")
	}
	for range probeWSMaxPerIP {
		handler.releaseClientSlot(address)
	}

	for i := 0; i < probeWSMaxClients; i++ {
		if !handler.reserveClientSlot("198.51.100." + strconv.Itoa(i)) {
			t.Fatalf("global reservation %d unexpectedly failed", i)
		}
	}
	if handler.reserveClientSlot("203.0.113.1") {
		t.Fatal("global reservation exceeded its limit")
	}
}

func TestProbeWSClientIPOnlyTrustsLocalProxyRealIP(t *testing.T) {
	proxied := httptest.NewRequest(http.MethodGet, "/api/public/probe-ws", nil)
	proxied.RemoteAddr = "127.0.0.1:43120"
	proxied.Header.Set("X-Real-IP", "198.51.100.44")
	proxied.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := probeWSClientIP(proxied); got != "198.51.100.44" {
		t.Fatalf("proxied client IP=%q, want X-Real-IP", got)
	}

	direct := httptest.NewRequest(http.MethodGet, "/api/public/probe-ws", nil)
	direct.RemoteAddr = "198.51.100.45:43120"
	direct.Header.Set("X-Real-IP", "203.0.113.10")
	direct.Header.Set("X-Forwarded-For", "203.0.113.11")
	if got := probeWSClientIP(direct); got != "198.51.100.45" {
		t.Fatalf("direct client IP=%q, must ignore spoofable headers", got)
	}
}

func TestProbePublicHostInfoSanitizationFallbackAndShowCPUGate(t *testing.T) {
	ctx := context.Background()
	repo, server := newProbePublicRepository(t)
	enableProbeForServer(t, repo, server.ID)

	metrics := NewProbeMetricsStore()
	info, changed := metrics.IngestHostInfo(server.ID, ProbeSysWire{
		OSName:    "Windows!@#",
		OSVersion: "Windows 10 IoT\r\nEnterprise LTSC 2021",
		HostArch:  "amd64",
		CPUModel:  "Intel(R) Xeon(R) Platinum 8255C\x00 @ 2.50GHz",
		CPUCores:  4,
	})
	if !changed {
		t.Fatal("expected initial host info ingestion to report changed=true")
	}
	if info.OSName != "windows" {
		t.Fatalf("OSName=%q, want windows", info.OSName)
	}
	if strings.ContainsAny(info.OSVersion, "\r\n\x00") || strings.ContainsAny(info.CPUModel, "\r\n\x00") {
		t.Fatalf("host metadata leaked control chars: %+v", info)
	}
	if err := repo.UpsertRemoteServerHostInfo(ctx, server.ID, info); err != nil {
		t.Fatalf("UpsertRemoteServerHostInfo failed: %v", err)
	}

	// Simulate fresh restart where store is empty, verifying DB fallback populates host metadata.
	freshStore := NewProbeMetricsStore()
	if ok := freshStore.IngestSys(server.ID, ProbeSysWire{
		HasCPU: true, CPUPct: 12.5, LoadAvg: "0.25 0.15 0.10 1/104", UptimeSec: 2879412,
	}); !ok {
		t.Fatal("IngestSys failed")
	}

	handler := NewProbePublicHandler(repo, nil, freshStore)
	req := httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	payload := decodeProbePayload(t, rec)
	servers := payload["servers"].([]any)
	probe := servers[0].(map[string]any)
	if probe["os_name"] != "windows" || probe["host_arch"] != "amd64" {
		t.Fatalf("missing OS fallback metadata: %#v", probe)
	}
	if probe["cpu_model"] != info.CPUModel || probe["cpu_cores"] != float64(4) || probe["uptime_sec"] != float64(2879412) {
		t.Fatalf("missing CPU/uptime metadata: %#v", probe)
	}

	// Turning off CPU metric visibility must hide CPU model & cores while preserving OS icon info.
	setProbePublicSetting(t, repo, probeDisguiseMetricCPUKey, "0")
	rec2 := httptest.NewRecorder()
	NewProbePublicHandler(repo, nil, freshStore).ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	probeHiddenCPU := decodeProbePayload(t, rec2)["servers"].([]any)[0].(map[string]any)
	if _, ok := probeHiddenCPU["cpu_model"]; ok {
		t.Fatalf("expected cpu_model hidden when show_cpu=0: %#v", probeHiddenCPU)
	}
	if _, ok := probeHiddenCPU["cpu_cores"]; ok {
		t.Fatalf("expected cpu_cores hidden when show_cpu=0: %#v", probeHiddenCPU)
	}
	if probeHiddenCPU["os_name"] != "windows" {
		t.Fatalf("expected os_name preserved when show_cpu=0: %#v", probeHiddenCPU)
	}
}

func TestProbePublicStreamingDualStackSkipsUnsupported(t *testing.T) {
	repo, server := newProbePublicRepository(t)
	enableProbeForServer(t, repo, server.ID)
	ctx := context.Background()

	if err := repo.CreateUser(ctx, "founder", "", "", "unused", storage.RoleAdmin, ""); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	installed, err := repo.InstallPlugin(ctx, "founder", storage.InstalledPlugin{
		ID: storage.StreamingPluginID, Version: "1.0.0", Name: "Streaming",
		Publisher: "RelayDock", Description: "Unlock check", Capability: "streaming.v1",
	}, []byte("streaming-bundle"))
	if err != nil || !installed {
		t.Fatalf("InstallPlugin installed=%v err=%v", installed, err)
	}

	at := time.Now().Unix()
	if err := repo.InsertStreamingResults(ctx, []storage.StreamingResult{
		// IPv4 unsupported, IPv6 usable: primary must fall back to IPv6.
		{ServerID: server.ID, Service: "netflix", Stack: "ipv4", Status: "unsupported", Detail: "not offered", At: at},
		{ServerID: server.ID, Service: "netflix", Stack: "ipv6", Status: "unlocked", Region: "HK", At: at},
		// IPv4 usable, IPv6 unsupported: primary stays IPv4.
		{ServerID: server.ID, Service: "disney", Stack: "ipv4", Status: "unlocked", Region: "US", At: at},
		{ServerID: server.ID, Service: "disney", Stack: "ipv6", Status: "unsupported", At: at},
		// Neither stack usable: primary falls back to IPv4 as before.
		{ServerID: server.ID, Service: "youtube", Stack: "ipv4", Status: "unsupported", At: at},
		{ServerID: server.ID, Service: "youtube", Stack: "ipv6", Status: "error", At: at},
		// By default all enabled services (including meta and instagram) are public;
		// admins can hide any subset via config.PublicServices.
		{ServerID: server.ID, Service: "meta", Stack: "ipv4", Status: "unlocked", Region: "US", Detail: "facebook", At: at},
		{ServerID: server.ID, Service: "meta", Stack: "ipv6", Status: "unlocked", Region: "US", Detail: "facebook", At: at},
		{ServerID: server.ID, Service: "instagram", Stack: "ipv4", Status: "unlocked", Region: "US", Detail: "post", At: at},
		{ServerID: server.ID, Service: "instagram", Stack: "ipv6", Status: "blocked", Region: "US", Detail: "muted", At: at},
	}); err != nil {
		t.Fatalf("InsertStreamingResults: %v", err)
	}

	handler := NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	payload := decodeProbePayload(t, response)
	servers, ok := payload["servers"].([]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("servers=%#v, want one selected server", payload["servers"])
	}
	probe, ok := servers[0].(map[string]any)
	if !ok {
		t.Fatalf("server payload=%T, want object", servers[0])
	}
	entries, ok := probe["streaming"].([]any)
	if !ok || len(entries) != 5 {
		t.Fatalf("streaming=%#v, want five services by default", probe["streaming"])
	}
	byService := map[string]map[string]any{}
	for _, raw := range entries {
		entry, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("streaming entry=%T, want object", raw)
		}
		byService[entry["service"].(string)] = entry
	}

	netflix := byService["netflix"]
	if netflix["status"] != "unlocked" || netflix["region"] != "HK" {
		t.Fatalf("netflix primary=%#v, want IPv6 unlocked/HK fallback", netflix)
	}
	if ipv4, ok := netflix["ipv4"].(map[string]any); !ok || ipv4["status"] != "unsupported" {
		t.Fatalf("netflix ipv4 stack=%#v, want unsupported preserved", netflix["ipv4"])
	}
	disney := byService["disney"]
	if disney["status"] != "unlocked" || disney["region"] != "US" {
		t.Fatalf("disney primary=%#v, want IPv4 unlocked/US", disney)
	}
	youtube := byService["youtube"]
	if youtube["status"] != "unsupported" {
		t.Fatalf("youtube primary=%#v, want IPv4 unsupported when neither stack is usable", youtube)
	}
	if _, shown := byService["meta"]; !shown {
		t.Fatalf("meta should be visible on public probe API by default")
	}
	if _, shown := byService["instagram"]; !shown {
		t.Fatalf("instagram should be visible on public probe API by default")
	}

	// Hide meta and instagram from public probe page via PublicServices config.
	cfg := repo.StreamingConfig(ctx)
	cfg.PublicServices = []string{"netflix", "disney", "youtube"}
	if err := repo.SetStreamingConfig(ctx, cfg); err != nil {
		t.Fatalf("SetStreamingConfig: %v", err)
	}
	filteredHandler := NewProbePublicHandler(repo, nil, NewProbeMetricsStore())
	filteredResp := httptest.NewRecorder()
	filteredHandler.ServeHTTP(filteredResp, httptest.NewRequest(http.MethodGet, "/api/public/probe-servers", nil))
	filteredPayload := decodeProbePayload(t, filteredResp)
	filteredServer := filteredPayload["servers"].([]any)[0].(map[string]any)
	filteredEntries := filteredServer["streaming"].([]any)
	if len(filteredEntries) != 3 {
		t.Fatalf("filtered streaming=%#v, want 3 services after hiding meta/instagram", filteredEntries)
	}
	for _, raw := range filteredEntries {
		svc := raw.(map[string]any)["service"].(string)
		if svc == "meta" || svc == "instagram" {
			t.Fatalf("expected %s to be hidden when excluded from public_services", svc)
		}
	}
}
