package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
