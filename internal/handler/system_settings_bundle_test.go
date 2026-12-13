package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSystemSettingsBundleHandlerAggregatesAndToleratesPartialFailure(t *testing.T) {
	bundle := NewSystemSettingsBundleHandler([]SettingsBundleEntry{
		{
			Key:  "master_url",
			Path: "/api/admin/system-settings/master-url",
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/admin/system-settings/master-url" {
					t.Errorf("unexpected sub-request %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "master_url": "https://panel.example.com"})
			}),
		},
		{
			Key:  "broken_setting",
			Path: "/api/admin/system-settings/broken",
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "boom", http.StatusInternalServerError)
			}),
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/admin/system-settings/bundle", nil)
	rec := httptest.NewRecorder()
	bundle.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var parsed struct {
		Success bool                       `json:"success"`
		Data    map[string]json.RawMessage `json:"data"`
		Errors  map[string]string          `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !parsed.Success {
		t.Fatalf("expected success=true")
	}
	if _, ok := parsed.Data["master_url"]; !ok {
		t.Fatalf("expected master_url in data")
	}
	if _, ok := parsed.Errors["broken_setting"]; !ok {
		t.Fatalf("expected broken_setting in errors")
	}
}

func TestAgentMasterURLEffectiveResolutionAndCallback(t *testing.T) {
	repo, _ := newProbePublicRepository(t)
	h := NewSystemSettingsHandler(repo, nil)
	if err := repo.SetSystemSetting(t.Context(), "master_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}

	gotCh := make(chan string, 4)
	h.SetOnAgentMasterURLChanged(func(_ context.Context, updated string) {
		gotCh <- updated
	})

	// Plain HTTP non-loopback must be rejected.
	w := httptest.NewRecorder()
	h.SetAgentMasterURL(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"agent_master_url":"http://agent.example.com"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-HTTPS agent_master_url, got %d %s", w.Code, w.Body.String())
	}

	// Setting valid HTTPS URL saves and notifies with agent_master_url.
	w = httptest.NewRecorder()
	h.SetAgentMasterURL(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"agent_master_url":"https://agent.example.com/"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", w.Code, w.Body.String())
	}
	if notified := <-gotCh; notified != "https://agent.example.com" {
		t.Fatalf("expected callback with agent URL, got %q", notified)
	}

	eff, ok, err := EffectiveConfiguredAgentMasterURL(t.Context(), repo)
	if err != nil || !ok || eff != "https://agent.example.com" {
		t.Fatalf("expected https://agent.example.com, got (%q, %v, %v)", eff, ok, err)
	}

	// Clearing agent_master_url falls back to master_url and notifies fallback.
	w = httptest.NewRecorder()
	h.SetAgentMasterURL(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"agent_master_url":""}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on clear, got %d %s", w.Code, w.Body.String())
	}
	if notified := <-gotCh; notified != "https://panel.example.com" {
		t.Fatalf("expected fallback callback with master_url, got %q", notified)
	}

	eff, ok, err = EffectiveConfiguredAgentMasterURL(t.Context(), repo)
	if err != nil || !ok || eff != "https://panel.example.com" {
		t.Fatalf("expected fallback https://panel.example.com, got (%q, %v, %v)", eff, ok, err)
	}
}
