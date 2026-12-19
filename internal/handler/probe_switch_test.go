package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/securechan"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestProbeSwitchRoundTrip(t *testing.T) {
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
	installExpiryGuardAssetFixtures(t)
	t.Setenv("RELAYDOCK_"+panelSourceIPsEnv, "192.0.2.1")

	server := &storage.RemoteServer{
		Name: "node", Token: "test-node", XrayMode: "embedded",
		ConnectionMode: storage.ConnectionModeWebSocket, ListenPort: 24889,
	}
	if err := repo.CreateRemoteServer(ctx, server); err != nil {
		t.Fatal(err)
	}

	handler := NewXrayServerHandler(repo, nil, NewCryptoConfig(identity, nil))
	ws := NewRemoteWSHandler(repo, nil)
	handler.SetWSHandler(ws)
	var installerNonce string
	for i, target := range []string{"probe", "embedded"} {
		source := server.XrayMode
		ticket := strings.Repeat(string("ab"[i]), 64)
		if err := repo.CreateRemoteProbeSwitch(ctx, server.ID, source, target, ticket, time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, release, err := repo.AcquireRemoteServerMutationLease(ctx, server.ID); err == nil {
			release()
			t.Fatal("a normal management mutation was allowed during the switch")
		}

		getScript := func() *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, "https://panel.example/api/remote/probe-switch/script", nil)
			r.Header.Set("Authorization", "Bearer "+ticket)
			w := httptest.NewRecorder()
			handler.HandleProbeSwitchScript(w, r)
			return w
		}
		response := getScript()
		if response.Code != 200 {
			t.Fatalf("script for %s returned status %d", target, response.Code)
		}
		provisioningScript := response.Body.String()
		if strings.Contains(provisioningScript, "\r") {
			t.Fatal("switch wrapper contains carriage returns")
		}
		signature, err := base64.StdEncoding.DecodeString(response.Header().Get("X-RelayDock-Switch-Signature"))
		if err != nil || !securechan.Verify(identity.PublicKey, response.Body.Bytes(), signature) {
			t.Fatal("invalid script signature")
		}
		if !strings.Contains(provisioningScript, "\nstop_switch_source\n") {
			t.Fatal("script does not defer source shutdown until installer preflight")
		}
		if bash, err := exec.LookPath("bash"); err == nil {
			cmd := exec.Command(bash, "-n")
			cmd.Stdin = strings.NewReader(provisioningScript)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("switch wrapper syntax: %v\n%s", err, out)
			}
		}
		if response := getScript(); response.Code != 401 {
			t.Fatalf("script ticket was reusable: %d", response.Code)
		}

		report := func(result string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, "https://panel.example/api/remote/probe-switch/result", nil)
			r.Header.Set("Authorization", "Bearer "+ticket)
			r.Header.Set("X-RelayDock-Switch-Result", result)
			w := httptest.NewRecorder()
			handler.HandleProbeSwitchResult(w, r)
			return w
		}
		if res := report("success"); res.Code != 409 {
			t.Fatalf("switch committed before the new agent connected: %d", res.Code)
		}
		if stored, err := repo.GetRemoteServer(ctx, server.ID); err != nil || stored.XrayMode != source {
			t.Fatalf("source mode was modified before readiness: %+v, %v", stored, err)
		}
		ws.conns.Store(server.Token, &RemoteWSConnection{ServerID: server.ID, Encrypted: true, xrayMode: target, xrayReady: target == "embedded"})
		if target == "embedded" {
			if res := report("success"); res.Code != 409 {
				t.Fatalf("embedded switch committed without completing the standard installer: %d", res.Code)
			}
			for _, line := range strings.Split(provisioningScript, "\n") {
				if value, ok := strings.CutPrefix(line, "INSTALL_NONCE="); ok {
					installerNonce = strings.Trim(value, "'")
					break
				}
			}
			if installerNonce == "" {
				t.Fatal("managed installer nonce is missing")
			}
			policy, err := handler.remoteInstallationPolicyContext(ctx, httptest.NewRequest(http.MethodGet, "https://panel.example", nil), []string{"192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			fingerprint, err := storage.RemoteServerInstallationPolicyFingerprintWithContext(server, policy)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.BeginRemoteServerInstallationWithPolicyContext(ctx, server.ID, "unrelated-install", time.Now().Add(time.Minute), fingerprint, policy); err == nil {
				t.Fatal("unrelated installer was allowed to begin")
			}
			if err := repo.BeginRemoteServerInstallationWithPolicyContext(ctx, server.ID, installerNonce, time.Now().Add(time.Minute), fingerprint, policy); err != nil {
				t.Fatal(err)
			}
			if err := repo.MarkRemoteServerInstallationReady(ctx, server.ID, installerNonce); err != nil {
				t.Fatal(err)
			}
			if err := repo.MarkRemoteServerInstallationPrepared(ctx, server.ID, installerNonce); err != nil {
				t.Fatal(err)
			}
			if err := repo.FinalizeRemoteServerInstallation(ctx, server.ID, installerNonce); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if res := report("success"); res.Code != 200 {
				t.Fatalf("switch to %s rejected: %d", target, res.Code)
			}
		}
		stored, err := repo.GetRemoteServer(ctx, server.ID)
		if err != nil || stored.ID != server.ID || stored.XrayMode != target || stored.ListenPort != 24889 {
			t.Fatalf("mode switch did not preserve node identity and settings: %+v, %v", stored, err)
		}
		server = stored
	}
}

func TestHandleProbeSwitchReportsDiagnosticReasons(t *testing.T) {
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

	server := &storage.RemoteServer{
		Name: "node", Token: "test-diag", XrayMode: "embedded",
		ConnectionMode: storage.ConnectionModeWebSocket, ListenPort: 24889,
	}
	if err := repo.CreateRemoteServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	ws := NewRemoteWSHandler(repo, nil)
	handler := NewXrayServerHandler(repo, nil, NewCryptoConfig(identity, nil))
	handler.SetWSHandler(ws)

	query := func(serverID int64) (bool, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/admin/remote-servers/probe-switch?server_id="+strconv.FormatInt(serverID, 10), nil)
		rec := httptest.NewRecorder()
		handler.HandleProbeSwitch(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Supported bool   `json:"supported"`
			Reason    string `json:"reason"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Supported, body.Reason
	}

	if ok, reason := query(server.ID); ok || !strings.Contains(reason, "离线") {
		t.Fatalf("offline expected reason, got ok=%v reason=%q", ok, reason)
	}

	ws.conns.Store(server.Token, &RemoteWSConnection{
		ServerID: server.ID, Encrypted: false, xrayMode: "embedded",
	})
	if ok, reason := query(server.ID); ok || !strings.Contains(reason, "加密") {
		t.Fatalf("unencrypted expected reason, got ok=%v reason=%q", ok, reason)
	}

	ws.conns.Store(server.Token, &RemoteWSConnection{
		ServerID: server.ID, Encrypted: true, xrayMode: "embedded",
		probeSwitchDetail: "master_url_not_https",
	})
	if ok, reason := query(server.ID); ok || !strings.Contains(reason, "HTTPS") {
		t.Fatalf("master_url_not_https expected reason, got ok=%v reason=%q", ok, reason)
	}

	ws.conns.Store(server.Token, &RemoteWSConnection{
		ServerID: server.ID, Encrypted: true, xrayMode: "embedded",
		Capabilities: AgentCapabilities{ProbeSwitch: true},
	})
	if ok, reason := query(server.ID); !ok || reason != "" {
		t.Fatalf("ready expected supported=true, got ok=%v reason=%q", ok, reason)
	}
}
