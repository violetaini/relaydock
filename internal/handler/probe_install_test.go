package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/violetaini/relaydock/internal/securechan"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

func TestMonitoringProbeEnrollment(t *testing.T) {
	t.Setenv("RELAYDOCK_"+panelSourceIPsEnv, "")
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	identity, err := securechan.LoadOrGenerate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	handler := NewXrayServerHandler(repo, nil, NewCryptoConfig(identity, nil))

	create := httptest.NewRequest(http.MethodPost, "https://panel.example/api/admin/remote-servers/create",
		strings.NewReader("{\"name\":\"Monitor HK\",\"xray_mode\":\"probe\",\"traffic_source\":\"xray\",\"connection_mode\":\"pull\",\"listen_port\":25000,\"ddns_enabled\":true,\"auto_update_agent\":true}"))
	created := httptest.NewRecorder()
	handler.CreateRemoteServer(created, create)
	var result struct {
		Success         bool              `json:"success"`
		InstallCommand  string            `json:"install_command"`
		InstallCommands map[string]string `json:"install_commands"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil || !result.Success {
		t.Fatalf("create status=%d, body=%s", created.Code, created.Body.String())
	}
	records, err := repo.ListRemoteServers(ctx)
	if err != nil || len(records) != 1 {
		t.Fatalf("list got %d records: %v", len(records), err)
	}
	server := records[0]
	if server.XrayMode != storage.XrayModeProbe || server.ConnectionMode != storage.ConnectionModeWebSocket ||
		server.ListenPort != 0 || server.TrafficSource != "system" || server.DDNSEnabled || server.AutoUpdateAgent {
		t.Fatal("probe is not restricted to outgoing system telemetry")
	}
	if len(buildAgentURLCandidates(&server, "/api/child/health")) != 0 {
		t.Fatal("probe has an incoming management destination")
	}

	_, afterBearer, ok := strings.Cut(result.InstallCommand, "Authorization: Bearer ")
	if !ok {
		t.Fatal("missing install ticket")
	}
	ticket, _, _ := strings.Cut(afterBearer, "'")
	download := func(credential, platform string) *httptest.ResponseRecorder {
		path := "/api/remote/install.sh?xray_mode=embedded&platform=" + platform
		if platform == "openwrt" {
			path = OpenWrtInstallPath
		}
		req := httptest.NewRequest(http.MethodGet, "https://panel.example"+path, nil)
		req.Header.Set("Authorization", "Bearer "+credential)
		res := httptest.NewRecorder()
		handler.GetRemoteInstallScript(res, req)
		return res
	}
	if res := download(server.Token, ""); res.Code != http.StatusUnauthorized {
		t.Fatalf("probe installer accepted a reusable token: %d", res.Code)
	}
	res := download(ticket, "")
	if res.Code != http.StatusOK {
		t.Fatalf("probe installer status=%d", res.Code)
	}
	script := res.Body.String()
	if strings.Contains(script, "\r") {
		t.Fatal("probe installer contains carriage returns")
	}
	for _, required := range []string{"xray_mode: probe", "connection_mode: websocket", "Type=notify", "sha256sum --check", "__supports-probe", "relaydock-probe.service", "Environment=\"RELAYDOCK_GITHUB_PROXY=$GITHUB_PROXY\""} {
		if !strings.Contains(script, required) {
			t.Errorf("probe installer missing %q", required)
		}
	}
	for _, forbidden := range []string{"arcway-expiry-guard", "systemctl start xray", "systemctl restart nginx", "iptables", "nftables"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("probe installer contains %q", forbidden)
		}
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command(bash, "-n")
		cmd.Stdin = strings.NewReader(script)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("probe installer syntax: %v\n%s", err, output)
		}
	}
	if res := download(ticket, ""); res.Code != http.StatusUnauthorized {
		t.Fatalf("probe installer accepted a consumed ticket: %d", res.Code)
	}
	for _, platform := range []struct {
		name, interpreter, filename string
		required                    []string
	}{
		{"windows", "Invoke-WebRequest", "install-probe.ps1", []string{"Get-FileHash", "New-ScheduledTaskTrigger -AtStartup", "RelayDock Agent", "PROCESSOR_ARCHITEW6432", "Invoke-WebRequest -UseBasicParsing -Uri $uri", "Set-Acl -LiteralPath $directory", "RELAYDOCK_GITHUB_PROXY", "webssh.yaml"}},
		{"openwrt", "|sh)", "install-probe.sh", []string{"#!/bin/sh", "USE_PROCD=1", "sha256sum -c", "procd_set_param respawn", "df -k", "agent.log", "procd_set_param env \"RELAYDOCK_GITHUB_PROXY=$GITHUB_PROXY\"", "webssh.yaml", "/sys/fs/cgroup/cgroup.procs", "rdssh-"}},
	} {
		t.Run(platform.name, func(t *testing.T) {
			command := result.InstallCommands[platform.name]
			route := "platform=" + platform.name
			if platform.name == "openwrt" {
				route = OpenWrtInstallPath
				if len(command) > 128 || !strings.Contains(command, "&&printf") {
					t.Fatal("expected a compact command that waits for curl to finish")
				}
				if download(server.Token, platform.name).Code != http.StatusUnauthorized {
					t.Fatal("short route accepted a reusable token")
				}
			}
			if !strings.Contains(command, platform.interpreter) || !strings.Contains(command, route) || strings.Contains(command, server.Token) {
				t.Fatal("installer command uses the wrong platform or contains the server token")
			}
			_, credential, ok := strings.Cut(command, "Bearer ")
			if !ok {
				t.Fatal("missing portable probe ticket")
			}
			credential, _, _ = strings.Cut(credential, "'")
			if credential == ticket {
				t.Fatal("portable probe must have an independent ticket")
			}
			if res := download(credential, "unknown"); res.Code != http.StatusBadRequest {
				t.Fatalf("unexpected platform returned %d", res.Code)
			}
			res := download(credential, platform.name)
			if res.Code != http.StatusOK || !strings.Contains(res.Header().Get("Content-Disposition"), platform.filename) ||
				res.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("portable installer returned %d (%v)", res.Code, res.Header())
			}
			body := res.Body.String()
			if platform.name == "openwrt" {
				if strings.Contains(body, "\r") {
					t.Fatal("openwrt installer contains carriage returns")
				}
				if strings.Contains(body, "$((df") {
					t.Fatal("df subshell will be parsed as arithmetic by ash")
				}
				if bb, err := exec.LookPath("busybox"); err == nil {
					for _, script := range []string{command, body} {
						cmd := exec.Command(bb, "ash", "-n")
						cmd.Stdin = strings.NewReader(script)
						if out, err := cmd.CombinedOutput(); err != nil {
							t.Fatalf("ash parse failed: %v %s", err, out)
						}
					}
				}
			}
			for _, fragment := range append(platform.required, "xray_mode: probe", "master_public_key:", "checksums.txt") {
				if !strings.Contains(body, fragment) {
					t.Errorf("installer is missing %q", fragment)
				}
			}
			if res := download(credential, platform.name); res.Code != http.StatusUnauthorized {
				t.Fatalf("portable installer accepted a consumed ticket: %d", res.Code)
			}
		})
	}
}

func TestWindowsProbeAutoUpdate(t *testing.T) {
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	identity, err := securechan.LoadOrGenerate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	h := NewXrayServerHandler(repo, nil, NewCryptoConfig(identity, nil))
	for _, platform := range []string{"windows", "openwrt"} {
		for i, option := range []string{"", `,"auto_update_agent":false`} {
			payload := fmt.Sprintf(`{"name":"%s-%d","xray_mode":"probe","install_platform":"%s"%s}`, platform, i, platform, option)
			res := httptest.NewRecorder()
			h.CreateRemoteServer(res, httptest.NewRequest(http.MethodPost, "https://panel.example/api/admin/remote-servers/create", strings.NewReader(payload)))
			var result struct {
				Server storage.RemoteServer `json:"server"`
			}
			if err := json.Unmarshal(res.Body.Bytes(), &result); err != nil || result.Server.ID == 0 {
				t.Fatalf("create %s probe: %d %v", platform, res.Code, err)
			}
			stored, err := repo.GetRemoteServer(context.Background(), result.Server.ID)
			if err != nil || stored.AutoUpdateAgent != (option == "") {
				t.Fatalf("wrong %s auto-update state for %q: %v", platform, option, err)
			}
		}
	}
}

func TestHostInfoSyncsInstallPlatform(t *testing.T) {
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	identity, err := securechan.LoadOrGenerate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	h := NewXrayServerHandler(repo, nil, NewCryptoConfig(identity, nil))
	res := httptest.NewRecorder()
	h.CreateRemoteServer(res, httptest.NewRequest(http.MethodPost, "https://panel.example/api/admin/remote-servers/create",
		strings.NewReader(`{"name":"reinstalled-node","xray_mode":"probe","install_platform":"windows"}`)))
	var created struct {
		Server storage.RemoteServer `json:"server"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &created); err != nil || created.Server.ID == 0 {
		t.Fatalf("create server: %d %v", res.Code, err)
	}
	ctx := context.Background()
	for _, tc := range []struct {
		osName string
		want   string
	}{
		{"debian", "linux"},
		{"istoreos", "openwrt"},
		{"windows", "windows"},
	} {
		if err := repo.UpsertRemoteServerHostInfo(ctx, created.Server.ID, storage.RemoteServerHostInfo{OSName: tc.osName}); err != nil {
			t.Fatalf("UpsertRemoteServerHostInfo(%s): %v", tc.osName, err)
		}
		updated, err := repo.GetRemoteServer(ctx, created.Server.ID)
		if err != nil || updated.InstallPlatform != tc.want {
			t.Fatalf("after os_name=%q install_platform=%q, want %q (err=%v)", tc.osName, updated.InstallPlatform, tc.want, err)
		}
	}
}

func TestPortableXrayServerEnrollment(t *testing.T) {
	t.Setenv("RELAYDOCK_"+panelSourceIPsEnv, "")
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	identity, err := securechan.LoadOrGenerate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	handler := NewXrayServerHandler(repo, nil, NewCryptoConfig(identity, nil))
	const panel = "https://panel.example"
	created := httptest.NewRecorder()
	handler.CreateRemoteServer(created, httptest.NewRequest(http.MethodPost, panel+"/api/admin/remote-servers/create",
		strings.NewReader(`{"name":"portable-xray","xray_mode":"embedded","install_platform":"windows","connection_mode":"pull","listen_port":23889,"auto_update_agent":true}`)))
	var result RemoteServerResponse
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil || !result.Success || result.Server == nil {
		t.Fatalf("create portable embedded server: status=%d, body=%s", created.Code, created.Body)
	}
	if result.Server.XrayMode != "embedded" || result.Server.ConnectionMode != storage.ConnectionModeWebSocket || !result.Server.UsesPortableAgent() ||
		result.Server.ListenPort != 0 || !result.Server.AutoUpdateAgent || result.InstallCommand != "" {
		t.Fatalf("unexpected portable server configuration: %+v", result.Server)
	}
	stored, err := repo.GetRemoteServer(context.Background(), result.Server.ID)
	if err != nil || !stored.UsesPortableAgent() {
		t.Fatalf("portable platform was not persisted: %v", err)
	}
	stored.IPAddress = "192.0.2.10"
	if len(buildAgentURLCandidates(stored, "/api/child/health")) != 0 {
		t.Fatal("outbound-only Agent must not fall back to inbound HTTP")
	}
	if _, err := managedExpiryGuardPort(stored); err == nil {
		t.Fatal("portable server must not use the Linux expiry guard port")
	}
	revealed := httptest.NewRecorder()
	handler.RevealServerToken(revealed, httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/api/admin/remote-servers/reveal-token?server_id=%d", panel, result.Server.ID), nil))
	var reveal struct {
		Success         bool              `json:"success"`
		InstallCommands map[string]string `json:"install_commands"`
	}
	if err := json.Unmarshal(revealed.Body.Bytes(), &reveal); err != nil || !reveal.Success {
		t.Fatalf("reveal portable Xray credentials: status=%d, body=%s", revealed.Code, revealed.Body)
	}
	for _, platform := range []string{"windows", "openwrt"} {
		command := reveal.InstallCommands[platform]
		_, afterBearer, ok := strings.Cut(command, "Bearer ")
		if !ok || result.InstallCommands[platform] == command {
			t.Fatalf("missing fresh portable install ticket for %s", platform)
		}
		ticket, _, _ := strings.Cut(afterBearer, "'")
		path := "/api/remote/install.sh?platform=" + platform + "&xray_mode=probe"
		if platform == "openwrt" {
			path = OpenWrtInstallPath
		}
		request := httptest.NewRequest(http.MethodGet, panel+path, nil)
		request.Header.Set("Authorization", "Bearer "+ticket)
		downloaded := httptest.NewRecorder()
		handler.GetRemoteInstallScript(downloaded, request)
		if downloaded.Code != http.StatusOK || !strings.Contains(downloaded.Body.String(), "xray_mode: embedded") ||
			!strings.Contains(downloaded.Body.String(), "-portable") ||
			!strings.Contains(downloaded.Body.String(), "relaydock-portable-") {
			t.Fatalf("%s installer did not use the authorized embedded mode, status=%d", platform, downloaded.Code)
		}
	}
}

func TestMonitoringProbeStoresHostTelemetryIndependentlyOfXray(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	server := &storage.RemoteServer{Name: "monitor", Token: "monitor-test", XrayMode: storage.XrayModeProbe}
	if err := repo.CreateRemoteServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	ws := NewRemoteWSHandler(repo, nil)
	ws.SetProbeMetricsStore(NewProbeMetricsStore())
	conn := &RemoteWSConnection{probe: true, ServerID: server.ID, ServerName: server.Name}
	ws.handleTraffic(conn, json.RawMessage(`{"sysmetrics":{"cpu_pct":20,"has_cpu":true},"system":{"rx_total":1000,"tx_total":2000,"boot_time_unix":100}}`))
	ws.handleTraffic(conn, json.RawMessage(`{"system":{"rx_total":1010,"tx_total":2020,"boot_time_unix":100}}`))
	used, err := repo.GetServerTrafficUsed(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if used != 30 {
		t.Errorf("probe total system traffic = %d bytes", used)
	}
	if _, ok := ws.probeStore.Snapshot(server.ID); !ok {
		t.Error("probe host metrics missing")
	}
}

func TestMonitoringProbeWebSocketRequiresEncryptedAuth(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	server := &storage.RemoteServer{Name: "monitor", Token: "monitor-ws-test", XrayMode: storage.XrayModeProbe}
	if err := repo.CreateRemoteServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	identity, err := securechan.LoadOrGenerate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	handler := NewRemoteWSHandler(repo, nil)
	handler.SetCrypto(NewCryptoConfig(identity, nil))
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http"), http.Header{"User-Agent": {version.AgentUserAgent}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	authPayload := json.RawMessage(`{"token":"monitor-ws-test","xray_mode":"probe","capabilities":{"rpc":true,"stream":true,"agent_self_upgrade":true,"webssh_v1":true,"webssh_files_v1":true}}`)
	auth := WSMessage{Type: WSMsgTypeAuth, Payload: authPayload}
	if err := conn.WriteJSON(auth); err != nil {
		t.Fatal(err)
	}
	var reply WSMessage
	if err := conn.ReadJSON(&reply); err != nil {
		t.Fatal(err)
	}
	var result WSAuthResultPayload
	if err := json.Unmarshal(reply.Payload, &result); err != nil || result.Success {
		t.Fatalf("unencrypted probe auth was not denied: %s", reply.Payload)
	}

	private, public, err := securechan.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	keyPayload, err := json.Marshal(WSKeyExchangePayload{AgentEphemeralPub: base64.StdEncoding.EncodeToString(public)})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteJSON(WSMessage{Type: WSMsgTypeKeyExchange, Payload: keyPayload}); err != nil {
		t.Fatal(err)
	}
	if err := conn.ReadJSON(&reply); err != nil {
		t.Fatal(err)
	}
	var keyReply WSKeyExchangeRespPayload
	if err := json.Unmarshal(reply.Payload, &keyReply); err != nil {
		t.Fatal(err)
	}
	masterKey, err := base64.StdEncoding.DecodeString(keyReply.MasterEphemeralPub)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := securechan.ComputeSharedSecret(private, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	session, err := securechan.DeriveSession(secret, public, masterKey, false)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := session.Encrypt(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatal(err)
	}
	_, frame, err = conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	body, err = session.Decrypt(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(reply.Payload, &result); err != nil || !result.Success {
		t.Fatalf("encrypted probe auth failed: %s", reply.Payload)
	}
	registered, ok := handler.GetConnectionByServerID(server.ID)
	if !ok || !registered.probe || !registered.Capabilities.WebSSH || registered.Capabilities.RPC || registered.Capabilities.WebSSHFiles {
		t.Fatal("probe connection registered with incorrect management permissions")
	}
	if !registered.Capabilities.Stream || !registered.Capabilities.AgentSelfUpgrade {
		t.Fatal("missing probe upgrade capabilities")
	}
	if err := handler.CallAgentStream(ctx, server.ID, http.MethodPost, "/api/child/other", "", nil, nil, nil, time.Second); err != ErrWSRPCUnavailable {
		t.Fatal("probe accepted a non-upgrade stream")
	}
	ch := make(chan wsStreamFrame, 2)
	registered.pendingStream.Store("test-upgrade", ch)
	defer registered.pendingStream.Delete("test-upgrade")
	for _, msg := range []WSMessage{
		{Type: WSMsgTypeRPCStreamData, Payload: json.RawMessage(`{"request_id":"test-upgrade","data":"Binary replaced"}`)},
		{Type: WSMsgTypeRPCReply, Payload: json.RawMessage(`{"request_id":"test-upgrade","status":200}`)},
	} {
		raw, err := json.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := session.Encrypt(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.WriteMessage(websocket.BinaryMessage, frame); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case got := <-ch:
			if (i == 0 && string(got.Data) != "Binary replaced") || (i == 1 && (got.End == nil || got.End.Status != 200)) {
				t.Fatalf("unexpected upgrade frame %d", i)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("missing encrypted upgrade frame %d", i)
		}
	}
}

func TestInstallScriptGitHubProxyValidationAndDefaults(t *testing.T) {
	t.Setenv("RELAYDOCK_"+panelSourceIPsEnv, "203.0.113.10")
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	identity, err := securechan.LoadOrGenerate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	handler := NewXrayServerHandler(repo, nil, NewCryptoConfig(identity, nil))

	probe := &storage.RemoteServer{Name: "proxy-probe", Token: "proxy-probe-tok", XrayMode: storage.XrayModeProbe, ConnectionMode: storage.ConnectionModeWebSocket}
	if err := repo.CreateRemoteServer(context.Background(), probe); err != nil {
		t.Fatal(err)
	}

	// Reject insecure or malformed github_proxy query parameter
	for _, badProxy := range []string{"http://ghfast.top/", "https://ghfast.top/ bad", "https://ghfast.top/'inject"} {
		ticket, err := handler.issueRemoteInstallTicket(&http.Request{}, probe.ID)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/remote/install.sh?platform=windows&github_proxy="+url.QueryEscape(badProxy), nil)
		req.Header.Set("Authorization", "Bearer "+ticket)
		rec := httptest.NewRecorder()
		handler.GetRemoteInstallScript(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad github_proxy %q status=%d want 400", badProxy, rec.Code)
		}
	}

	// Normalize valid HTTPS github_proxy query parameter into default variable
	ticket, err := handler.issueRemoteInstallTicket(&http.Request{}, probe.ID)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/remote/install.sh?platform=windows&github_proxy=https://ghfast.top", nil)
	req.Header.Set("Authorization", "Bearer "+ticket)
	rec := httptest.NewRecorder()
	handler.GetRemoteInstallScript(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid github_proxy status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "$DefaultGitHubProxy = 'https://ghfast.top/'") {
		t.Fatalf("expected normalized DefaultGitHubProxy in script:\n%s", rec.Body.String()[:300])
	}
}

func TestUpdateRemoteServerAutoUpdateEndpoint(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	handler := NewXrayServerHandler(repo, nil, nil)

	managed := &storage.RemoteServer{
		Name:            "managed-linux",
		Token:           "managed-tok",
		XrayMode:        "embedded",
		AutoUpdateAgent: true,
	}
	if err := repo.CreateRemoteServer(ctx, managed); err != nil {
		t.Fatal(err)
	}
	probe := &storage.RemoteServer{
		Name:            "probe-linux",
		Token:           "probe-tok",
		XrayMode:        storage.XrayModeProbe,
		AutoUpdateAgent: false,
	}
	if err := repo.CreateRemoteServer(ctx, probe); err != nil {
		t.Fatal(err)
	}

	// Toggle off for managed server
	req := httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/auto-update", strings.NewReader(fmt.Sprintf(`{"server_id":%d,"auto_update_agent":false}`, managed.ID)))
	rec := httptest.NewRecorder()
	handler.UpdateRemoteServerAutoUpdate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable auto_update status=%d body=%s", rec.Code, rec.Body.String())
	}
	updated, err := repo.GetRemoteServer(ctx, managed.ID)
	if err != nil || updated.AutoUpdateAgent {
		t.Fatalf("expected AutoUpdateAgent=false after update, got %+v err=%v", updated, err)
	}

	// Toggle back on for managed server
	req = httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/auto-update", strings.NewReader(fmt.Sprintf(`{"server_id":%d,"auto_update_agent":true}`, managed.ID)))
	rec = httptest.NewRecorder()
	handler.UpdateRemoteServerAutoUpdate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable auto_update status=%d body=%s", rec.Code, rec.Body.String())
	}
	updated, err = repo.GetRemoteServer(ctx, managed.ID)
	if err != nil || !updated.AutoUpdateAgent {
		t.Fatalf("expected AutoUpdateAgent=true after update, got %+v err=%v", updated, err)
	}

	// Toggle on for probe server now supported once agent supports self-upgrade
	req = httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/auto-update", strings.NewReader(fmt.Sprintf(`{"server_id":%d,"auto_update_agent":true}`, probe.ID)))
	rec = httptest.NewRecorder()
	handler.UpdateRemoteServerAutoUpdate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe auto_update status=%d body=%s", rec.Code, rec.Body.String())
	}
	probeUpdated, err := repo.GetRemoteServer(ctx, probe.ID)
	if err != nil || !probeUpdated.AutoUpdateAgent {
		t.Fatalf("expected probe AutoUpdateAgent=true after update, got %+v err=%v", probeUpdated, err)
	}
}
