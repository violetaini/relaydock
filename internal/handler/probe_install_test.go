package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	t.Setenv(panelSourceIPsEnv, "")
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
		Success        bool   `json:"success"`
		InstallCommand string `json:"install_command"`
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
	download := func(credential string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/remote/install.sh?xray_mode=embedded", nil)
		req.Header.Set("Authorization", "Bearer "+credential)
		res := httptest.NewRecorder()
		handler.GetRemoteInstallScript(res, req)
		return res
	}
	if res := download(server.Token); res.Code != http.StatusUnauthorized {
		t.Fatalf("probe installer accepted a reusable token: %d", res.Code)
	}
	res := download(ticket)
	if res.Code != http.StatusOK {
		t.Fatalf("probe installer status=%d", res.Code)
	}
	script := res.Body.String()
	for _, required := range []string{"xray_mode: probe", "connection_mode: websocket", "Type=notify", "sha256sum --check", "__supports-probe", "relaydock-probe.service"} {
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
	if res := download(ticket); res.Code != http.StatusUnauthorized {
		t.Fatalf("probe installer accepted a consumed ticket: %d", res.Code)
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
	authPayload := json.RawMessage(`{"token":"monitor-ws-test","xray_mode":"probe","capabilities":{"rpc":true,"webssh_v1":true,"webssh_files_v1":true}}`)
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
}
