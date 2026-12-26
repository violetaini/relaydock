package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestWebSSHBindsSessionAndAgentTicketsAndRevokesLiveConnection(t *testing.T) {
	t.Run("legacy browser", func(t *testing.T) { testWebSSHSession(t, "") })
	t.Run("browser measuring RTT", func(t *testing.T) { testWebSSHSession(t, "?rtt=1") })
	t.Run("segmented RTT", func(t *testing.T) { testWebSSHSession(t, "?rtt=1&segments=1") })
}

func testWebSSHSession(t *testing.T, query string) {
	t.Helper()
	measureRTT := query != ""
	segments := strings.Contains(query, "segments=1")
	h := newWebSSHHandler()
	var enabled atomic.Bool
	enabled.Store(true)
	h.enabled = func(_ context.Context, id int64) (bool, bool, error) {
		return true, id == 7 && enabled.Load(), nil
	}
	h.identity = func(_ context.Context, token string) (storage.User, bool) {
		return storage.User{Username: "operator"}, token == "interactive"
	}
	agentTicket := make(chan string, 1)
	h.peer = func(_ context.Context, id int64) (webSSHPeer, bool) {
		return webSSHPeer{current: func() bool { return true }, invite: func(_ string, ticket string) error {
			agentTicket <- ticket
			return nil
		}}, id == 7
	}
	h.audit = func(string, *webSSHSession) {}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/admin/plugins/webssh/{id}/sessions", h.Issue)
	mux.HandleFunc("GET /api/plugins/webssh/browser", h.Browser)
	mux.HandleFunc("GET /api/plugins/webssh/agent", h.Agent)
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport)
	dialer := websocket.Dialer{TLSClientConfig: transport.TLSClientConfig.Clone(), HandshakeTimeout: time.Second}
	wss := strings.Replace(server.URL, "https://", "wss://", 1)
	post := func(id, origin, token string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+"/api/admin/plugins/webssh/"+id+"/sessions", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var reply struct{ Ticket string }
		if res.StatusCode == http.StatusCreated {
			if err := json.NewDecoder(res.Body).Decode(&reply); err != nil {
				t.Fatal(err)
			}
		}
		return res.StatusCode, reply.Ticket
	}
	for _, test := range []struct{ id, origin, token string }{
		{"9", server.URL, "interactive"}, {"7", "https://other.example", "interactive"}, {"7", server.URL, "api-or-service"},
	} {
		if status, _ := post(test.id, test.origin, test.token); status != http.StatusForbidden {
			t.Fatalf("unexpected access: %d", status)
		}
	}
	status, ticket := post("7", server.URL, "interactive")
	if status != http.StatusCreated || len(ticket) != 64 {
		t.Fatalf("ticket was not issued: %d", status)
	}
	assertDenied := func(path string, header http.Header) {
		t.Helper()
		conn, resp, err := dialer.Dial(wss+path, header)
		if conn != nil {
			conn.Close()
		}
		if resp != nil {
			defer resp.Body.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unexpected upgrade result for %s: %v", path, err)
		}
	}
	assertDenied("/api/plugins/webssh/browser", http.Header{"Origin": {"https://other.example"}})
	assertDenied("/api/plugins/webssh/agent", http.Header{"Authorization": {"Bearer " + ticket}})
	connect := func(path string, header http.Header) *websocket.Conn {
		t.Helper()
		c, _, err := dialer.Dial(wss+path, header)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
		return c
	}
	write := func(c *websocket.Conn, kind int, data string) {
		t.Helper()
		if err := c.WriteMessage(kind, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *websocket.Conn, kind int, value string) {
		t.Helper()
		got, body, err := c.ReadMessage()
		if err != nil || got != kind || string(body) != value {
			t.Fatalf("expected frame %d %q: %d %q %v", kind, value, got, body, err)
		}
	}
	browserPath := "/api/plugins/webssh/browser" + query
	br := connect(browserPath, http.Header{"Origin": {server.URL}})
	defer br.Close()
	write(br, websocket.TextMessage, ticket)
	var invitation string
	select {
	case invitation = <-agentTicket:
	case <-time.After(time.Second):
		t.Fatal("Agent invitation not sent")
	}
	assertDenied("/api/plugins/webssh/agent", http.Header{"Authorization": {"Bearer " + invitation}, "Origin": {server.URL}})
	agent := connect("/api/plugins/webssh/agent", http.Header{"Authorization": {"Bearer " + invitation}})
	defer agent.Close()
	read(agent, websocket.TextMessage, "start")
	assertDenied("/api/plugins/webssh/agent", http.Header{"Authorization": {"Bearer " + invitation}})
	replay := connect("/api/plugins/webssh/browser", http.Header{"Origin": {server.URL}})
	defer replay.Close()
	write(replay, websocket.TextMessage, ticket)
	if _, _, err := replay.ReadMessage(); err == nil {
		t.Fatal("browser ticket was reusable")
	}
	write(agent, websocket.TextMessage, "ready")
	read(br, websocket.TextMessage, "ready")
	if measureRTT {
		read(br, websocket.TextMessage, "rtt:ready")
		if segments {
			pong := agent.PingHandler()
			agent.SetPingHandler(func(data string) error {
				time.Sleep(15 * time.Millisecond)
				return pong(data)
			})
		}
		write(br, websocket.TextMessage, "rtt:1")
		write(br, websocket.TextMessage, "rtt:2")
	}
	write(br, websocket.TextMessage, `{"rows":32,"cols":104}`)
	read(agent, websocket.TextMessage, `{"rows":32,"cols":104}`)
	if segments {
		kind, payload, err := br.ReadMessage()
		us, parseErr := strconv.ParseInt(strings.TrimPrefix(string(payload), "rtt:1:"), 10, 64)
		if err != nil || kind != websocket.TextMessage || !strings.HasPrefix(string(payload), "rtt:1:") || parseErr != nil || us < 15000 {
			t.Fatalf("missing Agent time in RTT reply %q: %v", payload, err)
		}
	} else if measureRTT {
		read(br, websocket.TextMessage, "rtt:1")
	}
	write(br, websocket.BinaryMessage, "test input")
	read(agent, websocket.BinaryMessage, "test input")
	write(agent, websocket.BinaryMessage, "test output")
	read(br, websocket.BinaryMessage, "test output")
	enabled.Store(false)
	if _, _, err := br.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) ||
		!strings.HasSuffix(err.Error(), ": authorization revoked") {
		t.Fatalf("revocation did not close browser: %v", err)
	}
	if _, _, err := agent.ReadMessage(); err == nil {
		t.Fatal("revocation did not close Agent connection")
	}
}

func TestWebSSHCloseReasonsSeparateIdleFromRevocation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		enabled     bool
		interactive bool
		agentOnline bool
		inputAge    time.Duration
		want        string
	}{
		{"active", true, true, true, 0, ""},
		{"idle", true, true, true, webSSHIdleTimeout, "terminal idle timeout"},
		{"disabled while idle", false, true, true, webSSHIdleTimeout, "authorization revoked"},
		{"expired login", true, false, true, 0, "authorization revoked"},
		{"disconnected Agent", true, true, false, 0, "Agent is unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newWebSSHHandler()
			h.enabled = func(context.Context, int64) (bool, bool, error) { return true, tc.enabled, nil }
			h.identity = func(context.Context, string) (storage.User, bool) {
				return storage.User{Username: "operator"}, tc.interactive
			}
			h.peer = func(context.Context, int64) (webSSHPeer, bool) {
				return webSSHPeer{}, tc.agentOnline
			}
			s := &webSSHSession{
				user: "operator", server: 7, done: make(chan struct{}),
				peer: webSSHPeer{current: func() bool { return true }},
			}
			if got := h.bridgeCloseReason(context.Background(), s, time.Now().Add(-tc.inputAge)); got != tc.want {
				t.Fatalf("close reason = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWebSSHSessionLimitsWithoutTOTP(t *testing.T) {
	h := newWebSSHHandler()
	user := storage.User{Username: "operator"}
	other := storage.User{Username: "other-operator"}
	now := time.Now()
	ticket, session, status := h.issue(user, "browser", 1, webSSHPeer{}, now)
	if status != http.StatusCreated || ticket == "" || session == nil {
		t.Fatalf("could not issue session without TOTP: %d", status)
	}
	// Different operator on same server hits 409 Conflict
	if _, _, status := h.issue(other, "browser", 1, webSSHPeer{}, now); status != http.StatusConflict {
		t.Fatalf("expected 409 for competing operator on same server, got %d", status)
	}
	// Same operator on same server supersedes prior session cleanly
	ticket2, session2, status := h.issue(user, "browser", 1, webSSHPeer{}, now)
	if status != http.StatusCreated || ticket2 == ticket || session2 == nil {
		t.Fatalf("expected same operator reconnect to supersede previous session, got %d", status)
	}
	select {
	case <-session.done:
	default:
		t.Fatal("expected superseded session done channel to close")
	}
	if reason := session.revokedReason("authorization revoked"); reason != "terminal session replaced" {
		t.Fatalf("expected a replacement reason, got %q", reason)
	}
	for id := int64(2); id <= 16; id++ {
		if _, _, status := h.issue(user, "browser", id, webSSHPeer{}, now); status != http.StatusCreated {
			t.Fatalf("expected separate session for node %d, got %d", id, status)
		}
	}
	if _, _, status := h.issue(user, "browser", 17, webSSHPeer{}, now); status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 at the panel-wide capacity, got %d", status)
	}
	h.release(ticket2, session2)
	if _, _, status := h.issue(user, "browser", 1, webSSHPeer{}, now); status != http.StatusCreated {
		t.Fatalf("expected session allowed after release, got %d", status)
	}
}

func TestWebSSHBoundsFrames(t *testing.T) {
	if webSSHInput(websocket.TextMessage, []byte(`{"rows":1024,"cols":84}`)) ||
		webSSHInput(websocket.TextMessage, []byte(`{"cmd":"ignored"}`)) ||
		webSSHInput(websocket.BinaryMessage, make([]byte, webSSHFrameLimit+1)) ||
		!webSSHInput(websocket.TextMessage, []byte(`{"rows":24,"cols":80}`)) {
		t.Fatal("terminal accepted unsupported or unbounded frames")
	}
}

func TestWebSSHRefreshesInstalledRendererAfterVerifyingNewArchive(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	if err := repo.CreateUser(ctx, "founder", "", "", "unused", storage.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	const id = "webssh"
	archive := func(version, capability string) []byte {
		return []byte(fmt.Sprintf("{\"id\":\"webssh\",\"version\":%q,\"capability\":%q,\"script\":\"/* %s */\",\"style\":\"body{}\"}", version, capability, version))
	}
	old, upgraded := archive("1.0.1", "webssh.v1"), archive("2.0.0", "webssh.v2")
	upgradedDigest := fmt.Sprintf("%x", sha256.Sum256(upgraded))
	if ok, err := repo.InstallPlugin(ctx, "founder", storage.InstalledPlugin{
		ID: id, Version: "1.0.1", Name: "Agent WebSSH", Capability: "webssh.v1",
	}, old); err != nil || !ok {
		t.Fatalf("install old plugin: %v", err)
	}
	if _, err := repo.SetWebSSHEnabled(ctx, "founder", 0, false); err != nil {
		t.Fatal(err)
	}
	bundle := []byte("tampered plugin")
	market := NewPluginMarket(repo, nil)
	market.approvedDigest = func(id, version string) string {
		if id == "webssh" && version == "2.0.0" {
			return upgradedDigest
		}
		return ""
	}
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		switch path {
		case "catalog-v2.json":
			return nil, fmt.Errorf("catalog-v2.json not found")
		case "catalog.json":
			return []byte(fmt.Sprintf(`{"schema":1,"plugins":[{"id":"webssh","version":"2.0.0","capability":"webssh.v2","name":"Agent WebSSH","publisher":"RelayDock","description":"Dynamic","sha256":"%s"}]}`, upgradedDigest)), nil
		case "packages/webssh-2.0.0.json":
			return bundle, nil
		default:
			t.Fatalf("unexpected download: %s", path)
			return nil, nil
		}
	}
	assertVersion := func(expected string) {
		t.Helper()
		renderer, err := market.webSSHRenderer(ctx)
		if err != nil || renderer.version != expected {
			t.Fatalf("expected %s renderer, got %+v (%v)", expected, renderer, err)
		}
	}
	// Tampered bundle is rejected by AutoUpgradeInstalled; renderer stays at 1.0.1 and does not write on GET.
	if upgradedCount := market.AutoUpgradeInstalled(ctx); upgradedCount != 0 {
		t.Fatalf("tampered bundle must not upgrade, got %d", upgradedCount)
	}
	assertVersion("1.0.1")
	bundle = upgraded
	market.nextRead = time.Time{}
	if upgradedCount := market.AutoUpgradeInstalled(ctx); upgradedCount != 1 {
		t.Fatalf("expected verified upgrade count 1, got %d", upgradedCount)
	}
	assertVersion("2.0.0")
	if global, _, err := repo.WebSSHEnabled(ctx, 0); err != nil || global {
		t.Fatalf("plugin upgrade changed the global switch: %t, %v", global, err)
	}
	installed, err := repo.InstalledPlugins(ctx)
	if err != nil || len(installed) != 1 || installed[0].Capability != "webssh.v2" {
		t.Fatalf("expected upgraded capability webssh.v2, got %+v (%v)", installed, err)
	}
	if removed, err := repo.RemovePlugin(ctx, "founder", id); err != nil || !removed {
		t.Fatalf("uninstall: %v", err)
	}
	if renderer, err := market.webSSHRenderer(ctx); err == nil || renderer != nil {
		t.Fatal("loading the renderer restored an uninstalled plugin")
	}
}

func TestWebSSHMarketplaceAndNodeSettingsRequireFounder(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	for _, user := range []string{"founder", "other-admin"} {
		if err := repo.CreateUser(ctx, user, "", "", "unused", storage.RoleAdmin, ""); err != nil {
			t.Fatal(err)
		}
	}
	node := storage.RemoteServer{Name: "fixture", Token: "node-fixture"}
	if err := repo.CreateRemoteServer(ctx, &node); err != nil {
		t.Fatal(err)
	}
	tokens := auth.NewTokenStore(time.Hour)
	founder, _, _ := tokens.Issue("founder")
	admin, _, _ := tokens.Issue("other-admin")
	service, _, _ := tokens.IssueServiceWithTTL("founder", time.Hour)
	h := NewWebSSHHandler(tokens, repo, &RemoteWSHandler{})
	market := NewPluginMarket(repo, h)
	bundle := []byte(`{"id":"webssh","version":"1.0.0","capability":"webssh.v1","script":"console.log('fixture')","style":"body{margin:0}","notices":"fixture"}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(bundle))
	market.approvedDigest = func(id, version string) string {
		if id == "webssh" && version == "1.0.0" {
			return digest
		}
		return ""
	}
	tampered := true
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		switch path {
		case "catalog-v2.json":
			return nil, fmt.Errorf("catalog-v2.json not found")
		case "catalog.json":
			return []byte(fmt.Sprintf(`{"schema":1,"plugins":[{"id":"webssh","version":"1.0.0","capability":"webssh.v1","name":"Agent WebSSH","publisher":"RelayDock","description":"Fixture","sha256":"%s"}]}`, digest)), nil
		case "packages/webssh-1.0.0.json":
			if tampered {
				return []byte("tampered"), nil
			}
			return bundle, nil
		default:
			t.Fatalf("unexpected plugin source path %q", path)
			return nil, nil
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/plugins", market.Catalog)
	mux.HandleFunc("POST /api/admin/plugins/{plugin}/install", market.Install)
	mux.HandleFunc("POST /api/admin/plugins/{plugin}/upgrade", market.Upgrade)
	mux.HandleFunc("DELETE /api/admin/plugins/{plugin}/installation", market.Uninstall)
	mux.HandleFunc("GET /api/plugins/webssh/renderer", market.WebSSHRenderer)
	mux.HandleFunc("GET /api/admin/plugins/webssh/{id}", h.Discovery)
	mux.HandleFunc("PUT /api/admin/plugins/webssh", h.Configure)
	mux.HandleFunc("PUT /api/admin/plugins/webssh/{id}", h.Configure)
	mux.HandleFunc("POST /api/admin/plugins/webssh/{id}/sessions", h.Issue)
	nodePath := fmt.Sprintf("/api/admin/plugins/webssh/%d", node.ID)
	call := func(method, path, token, origin, body string, status int, contains string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != status || !strings.Contains(rec.Body.String(), contains) {
			t.Fatalf("%s %s: got %d %s, expected %d containing %q", method, path, rec.Code, rec.Body.String(), status, contains)
		}
		return rec
	}
	origin := "https://panel.example"
	call("GET", "/api/admin/plugins", admin, "", "", 200, `"can_manage":false`)
	call("GET", "/api/admin/plugins", founder, "", "", 200, `"can_install":true`)
	installPath := "/api/admin/plugins/webssh/install"
	uninstallPath := "/api/admin/plugins/webssh/installation"
	renderPath := "/api/plugins/webssh/renderer"
	call("POST", installPath, admin, origin, "", 403, "")
	call("POST", installPath, founder, "https://other.example", "", 403, "")
	call("GET", nodePath, founder, "", "", 404, "")
	call("GET", renderPath, "", "", "", 404, "")
	call("POST", installPath, founder, origin, "", 502, "plugin verification failed")
	call("GET", nodePath, founder, "", "", 404, "")
	tampered = false
	call("POST", installPath, founder, origin, "", 201, `"installed":true`)
	market.nextRead = time.Time{}
	prevFetch := market.fetch
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		t.Fatalf("unexpected catalog fetch %q on ?installed=1", path)
		return nil, nil
	}
	call("GET", "/api/admin/plugins?installed=1", founder, "", "", 200, `"installed":true`)
	market.fetch = prevFetch
	call("POST", installPath, founder, origin, "", 409, "")

	// Manual catalog upgrade from 1.0.0 -> 2.0.0 with pinned digest verification
	v2Bundle := []byte(`{"id":"webssh","version":"2.0.0","capability":"webssh.v2","script":"console.log('komari v2')","style":"body{margin:0}","notices":"v2"}`)
	v2Digest := fmt.Sprintf("%x", sha256.Sum256(v2Bundle))
	market.approvedDigest = func(id, version string) string {
		if id == "webssh" {
			switch version {
			case "1.0.0":
				return digest
			case "2.0.0":
				return v2Digest
			}
		}
		return ""
	}
	market.fetch = func(_ context.Context, path string, _ int64) ([]byte, error) {
		switch path {
		case "catalog-v2.json":
			return nil, fmt.Errorf("catalog-v2.json not found")
		case "catalog.json":
			return []byte(fmt.Sprintf(`{"schema":1,"plugins":[{"id":"webssh","version":"2.0.0","capability":"webssh.v2","name":"Agent WebSSH","publisher":"RelayDock","description":"Komari UI","sha256":"%s"}]}`, v2Digest)), nil
		case "packages/webssh-2.0.0.json":
			return v2Bundle, nil
		default:
			t.Fatalf("unexpected upgrade path %q", path)
			return nil, nil
		}
	}
	market.nextRead = time.Time{}
	call("GET", "/api/admin/plugins", founder, "", "", 200, `"update_available":true`)
	call("POST", "/api/admin/plugins/webssh/upgrade", admin, origin, "", 403, "")
	call("POST", "/api/admin/plugins/webssh/upgrade", founder, origin, "", 200, `"version":"2.0.0"`)
	call("GET", renderPath, "", "", "", 200, "console.log('komari v2')")

	market.fetch = prevFetch
	market.nextRead = time.Time{}
	render := call("GET", renderPath, "", "", "", 200, "console.log('komari v2')")
	csp := render.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'sha256-") {
		t.Fatalf("renderer CSP = %q", csp)
	}
	if strings.Contains(csp, "sandbox") {
		t.Fatalf("renderer CSP must not force opaque sandbox origin (breaks mobile DPR layout): %q", csp)
	}
	call("GET", nodePath, founder, "", "", 200, `"enabled":true`)
	for _, token := range []string{admin, service, ""} {
		call("GET", nodePath, token, "", "", 403, "")
		call("PUT", nodePath, token, origin, `{"enabled":false}`, 403, "")
		call("POST", nodePath+"/sessions", token, origin, `{}`, 403, "")
	}
	call("PUT", nodePath, founder, "https://other.example", `{"enabled":false}`, 403, "")
	call("PUT", nodePath, founder, origin, `{"enabled":null}`, 400, "")
	session := &webSSHSession{server: node.ID, done: make(chan struct{})}
	h.sessions["fixture"] = session
	call("PUT", nodePath, founder, origin, `{"enabled":false}`, 200, `"enabled":false`)
	select {
	case <-session.done:
	default:
		t.Fatal("panel switch did not immediately revoke the existing session")
	}
	call("PUT", "/api/admin/plugins/webssh", founder, origin, `{"enabled":false}`, 200, `"enabled":false`)
	call("PUT", nodePath, founder, origin, `{"enabled":true}`, 200, `"plugin_enabled":false`)
	call("POST", nodePath+"/sessions", founder, origin, `{}`, 403, "")
	pending := &webSSHSession{server: node.ID, done: make(chan struct{})}
	h.sessions["pending"] = pending
	call("DELETE", uninstallPath, admin, origin, "", 403, "")
	call("DELETE", uninstallPath, founder, origin, "", 204, "")
	select {
	case <-pending.done:
	default:
		t.Fatal("uninstall did not revoke the session")
	}
	call("DELETE", uninstallPath, founder, origin, "", 204, "")
	call("GET", "/api/admin/plugins", founder, "", "", 200, `"installed":false`)
	call("GET", renderPath, "", "", "", 404, "")
	call("GET", nodePath, founder, "", "", 404, "")
	call("POST", installPath, founder, origin, "", 201, `"enabled":false`)
}
