package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

)

func TestAgentCapabilitiesParseAndFailClosed(t *testing.T) {
	var oldPayload WSAuthPayload
	if err := json.Unmarshal([]byte(`{"token":"old","capabilities":{"rpc":true,"stream":true}}`), &oldPayload); err != nil {
		t.Fatalf("parse old auth payload: %v", err)
	}
	wantMissing := []string{"managed_clients_v1", "client_expiry", "limiter_replace", "limiter_replace_ack"}
	if got := oldPayload.Capabilities.MissingManagedNodeCapabilities(); fmt.Sprint(got) != fmt.Sprint(wantMissing) {
		t.Fatalf("old Agent missing=%v want=%v", got, wantMissing)
	}

	var currentPayload WSAuthPayload
	if err := json.Unmarshal([]byte(`{"token":"current","capabilities":{"rpc":true,"stream":true,"managed_clients_v1":true,"client_expiry":true,"limiter_replace":true,"limiter_replace_ack":true,"agent_uninstall_v2":true,"limiter_denied_v1":true}}`), &currentPayload); err != nil {
		t.Fatalf("parse current auth payload: %v", err)
	}
	if missing := currentPayload.Capabilities.MissingManagedNodeCapabilities(); len(missing) != 0 {
		t.Fatalf("current Agent unexpectedly missing capabilities: %v", missing)
	}
	if !currentPayload.Capabilities.AgentUninstallV2 {
		t.Fatal("current Agent did not advertise agent_uninstall_v2")
	}
	if !currentPayload.Capabilities.LimiterDeniedV1 {
		t.Fatal("current Agent did not advertise limiter_denied_v1")
	}
}

func TestManagedSelectionStaysPendingForOldAgent(t *testing.T) {
	fixture := newManagedUserHTTPFixture(t, "alice")
	servers, err := fixture.repo.ListRemoteServers(context.Background())
	if err != nil || len(servers) != 1 {
		t.Fatalf("resolve fixture server: servers=%v err=%v", servers, err)
	}
	remote := managedRemoteWithCapabilities(fixture.repo, servers[0].ID, AgentCapabilities{RPC: true, Stream: true})
	fixture.handler = NewManagedNodesHandler(fixture.repo, remote, NewLimiterConfigPusher(fixture.repo, nil))
	fixture.handler.guardHTTPClient.Timeout = 10 * time.Millisecond

	request := managedUserHTTPRequest(http.MethodPost,
		fmt.Sprintf("/api/user/managed-nodes/%d/retry", fixture.activation.Selection.ID), "alice", "")
	request.SetPathValue("id", fmt.Sprint(fixture.activation.Selection.ID))
	response := httptest.NewRecorder()
	fixture.handler.HandleUserManagedNodeRetry(response, request)

	if response.Code != http.StatusAccepted {
		t.Fatalf("status=%d want=%d body=%s", response.Code, http.StatusAccepted, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"pending":true`) ||
		!strings.Contains(response.Body.String(), "expiry guard") {
		t.Fatalf("pending response does not explain Agent incompatibility: %s", response.Body.String())
	}
	credential, err := fixture.repo.GetUserInboundConfig(context.Background(), "alice", servers[0].ID, fixture.offer.InboundTag)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("read credential reservation: %v", err)
	}
	if credential != nil {
		t.Fatalf("credential was reserved before capability gate: %#v", credential)
	}
}
