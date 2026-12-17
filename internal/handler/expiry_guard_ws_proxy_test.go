package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/violetaini/relaydock/internal/expiryguard"
	"github.com/violetaini/relaydock/internal/guardwire"
	"github.com/violetaini/relaydock/internal/storage"
)

func attachTestWSGuardProxy(t *testing.T, wsHandler *RemoteWSHandler, server *storage.RemoteServer, guardHandler http.Handler, guardSecret string) {
	t.Helper()
	var wsConn *RemoteWSConnection
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("ws upgrade: %v", err)
			return
		}
		defer conn.Close()
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg WSMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Errorf("unmarshal ws msg: %v", err)
				return
			}
			if msg.Type != WSMsgTypeRPCCall {
				continue
			}
			var call WSRPCCallPayload
			if err := json.Unmarshal(msg.Payload, &call); err != nil {
				t.Errorf("unmarshal rpc call: %v", err)
				return
			}
			var proxyReq expiryGuardWSProxyRequest
			if err := json.Unmarshal(call.Body, &proxyReq); err != nil {
				t.Errorf("unmarshal proxy req: %v", err)
				return
			}
			sealed, err := base64.StdEncoding.DecodeString(proxyReq.BodyB64)
			if err != nil {
				t.Errorf("decode proxy body: %v", err)
				return
			}
			req := httptest.NewRequest(proxyReq.Method, proxyReq.Path, bytes.NewReader(sealed))
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set(guardwire.HeaderTimestamp, proxyReq.Timestamp)
			req.Header.Set(guardwire.HeaderNonce, proxyReq.Nonce)
			req.Header.Set(guardwire.HeaderSignature, proxyReq.Signature)
			rec := httptest.NewRecorder()
			guardHandler.ServeHTTP(rec, req)
			guardBody, _ := io.ReadAll(rec.Result().Body)
			proxyResp, _ := json.Marshal(expiryGuardWSProxyResponse{
				Status:  rec.Code,
				BodyB64: base64.StdEncoding.EncodeToString(guardBody),
			})
			rawReply, _ := json.Marshal(WSRPCReplyPayload{
				RequestID: call.RequestID,
				Status:    http.StatusOK,
				Body:      proxyResp,
			})
			wsHandler.routeRPCReply(wsConn, rawReply)
		}
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + srv.URL[len("http"):]
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial test ws: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })

	wsConn = &RemoteWSConnection{
		Conn:      clientConn,
		Token:     server.Token,
		ServerID:  server.ID,
		Encrypted: true,
		Capabilities: AgentCapabilities{
			RPC:                true,
			ExpiryGuardProxyV1: true,
		},
	}
	wsHandler.conns.Store(server.Token, wsConn)
	_ = guardSecret
}

func TestVerifyRemoteManagementPortsFallsBackToWebSocketGuardProxy(t *testing.T) {
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	// Allocate a valid (>=1024) unprivileged port and close it so direct TCP & HTTP probes fail immediately.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	server := &storage.RemoteServer{
		Name:           "nat-iepl",
		Token:          "nat-iepl-token",
		Status:         storage.RemoteServerStatusConnected,
		ConnectionMode: storage.ConnectionModeWebSocket,
		IPAddress:      "127.0.0.1",
		ListenPort:     closedPort,
	}
	if err := repo.CreateRemoteServer(context.Background(), server); err != nil {
		t.Fatal(err)
	}
	guardSecret, err := repo.GetOrCreateRemoteServerGuardSecret(context.Background(), server.ID)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := expiryguard.New(filepath.Join(t.TempDir(), "state.json"), guardSecret, server.Token, "http://127.0.0.1:1", nil)
	if err != nil {
		t.Fatal(err)
	}

	wsHandler := NewRemoteWSHandler(repo, nil)
	attachTestWSGuardProxy(t, wsHandler, server, guard.Handler(), guardSecret)

	handler := NewXrayServerHandler(repo, nil, nil)
	handler.SetWSHandler(wsHandler)

	const installNonce = "nat-iepl-install-nonce"
	if err := repo.BeginRemoteServerInstallation(context.Background(), server.ID, installNonce, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/remote/management-ready", nil)
	req.RemoteAddr = "127.0.0.1:45678"
	req.Header.Set("Authorization", "Bearer "+server.Token)
	req.Header.Set(remoteInstallationNonceHeader, installNonce)
	rec := httptest.NewRecorder()
	handler.VerifyRemoteManagementPorts(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=200 body=%s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp["transport"] != "websocket-rpc" {
		t.Fatalf("transport=%v want=websocket-rpc", resp["transport"])
	}

	if err := syncRemoteExpiryGuardAgentTokenWithWS(context.Background(), repo, wsHandler, server.ID, "rotated-token"); err != nil {
		t.Fatalf("syncRemoteExpiryGuardAgentTokenWithWS: %v", err)
	}

	remoteManage := &RemoteManageHandler{repo: repo, wsHandler: wsHandler}
	managed := NewManagedNodesHandler(repo, remoteManage, nil)
	if err := managed.requireManagedAgentCapabilities(context.Background(), server.ID); err != nil {
		t.Fatalf("requireManagedAgentCapabilities via WS proxy: %v", err)
	}
	expires := time.Now().Add(time.Hour).UTC()
	if err := managed.ensureManagedClientExpiry(context.Background(), server.ID, "in", map[string]interface{}{"email": "bob__in", "id": "uuid-2"}, &expires); err != nil {
		t.Fatalf("ensureManagedClientExpiry via WS proxy: %v", err)
	}
}
