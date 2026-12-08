package handler

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestUpgradeVerifyWaitsForNewWSConnectionPastStalePreConn(t *testing.T) {
	ws := &RemoteWSHandler{}
	preConn := &RemoteWSConnection{
		ServerID:     42,
		ServerName:   "Oracle SJC",
		Token:        "tok-42",
		AgentVersion: "0.4.25",
	}
	ws.conns.Store("tok-42", preConn)

	rm := &RemoteManageHandler{wsHandler: ws}
	rec := httptest.NewRecorder()

	// Simulate old agent exiting via os.Exit(0) + RestartSec=5 taking ~60ms in test time:
	// preConn stays cached briefly, then is replaced by newConn with v0.4.26.
	go func() {
		time.Sleep(45 * time.Millisecond)
		newConn := &RemoteWSConnection{
			ServerID:     42,
			ServerName:   "Oracle SJC",
			Token:        "tok-42",
			AgentVersion: "0.4.26",
		}
		ws.conns.Store("tok-42", newConn)
	}()

	rm.upgradeVerifyWithTimings(rec, rec, "Oracle SJC", 42, "0.4.25", preConn, true, false, 5*time.Millisecond, 10*time.Millisecond, 300*time.Millisecond)

	body := rec.Body.String()
	idx := strings.LastIndex(body, "data: ")
	if idx < 0 {
		t.Fatalf("expected SSE result event, got %q", body)
	}
	payload := strings.TrimSpace(body[idx+len("data: "):])
	var res map[string]any
	if err := json.Unmarshal([]byte(payload), &res); err != nil {
		t.Fatalf("unmarshal result: %v (%s)", err, payload)
	}
	if res["success"] != true || res["post_version"] != "0.4.26" {
		t.Fatalf("expected upgrade success to 0.4.26, got %+v", res)
	}
}
