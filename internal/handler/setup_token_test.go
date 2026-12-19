package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitialSetupRequiresTokenWhenConfigured(t *testing.T) {
	repo := newRemoteHandlerTestRepo(t)
	dataDir := t.TempDir()
	t.Setenv("RELAYDOCK_DATA_DIR", dataDir)
	tokenPath := filepath.Join(dataDir, "setup-token")
	if err := os.WriteFile(tokenPath, []byte("one-time-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler := NewInitialSetupHandler(repo)
	body := `{"username":"admin","password":"long-enough-password","nickname":"管理员"}`

	// Missing token is rejected and does not create the admin.
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/setup/init", strings.NewReader(body)))
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing token status=%d want=%d body=%s", response.Code, http.StatusForbidden, response.Body.String())
	}

	// Wrong token is rejected.
	response = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/setup/init", strings.NewReader(body))
	request.Header.Set("X-RelayDock-Setup-Token", "wrong")
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("wrong token status=%d want=%d", response.Code, http.StatusForbidden)
	}

	// Status reports the requirement.
	statusResponse := httptest.NewRecorder()
	NewSetupStatusHandler(repo).ServeHTTP(statusResponse, httptest.NewRequest(http.MethodGet, "/api/setup/status", nil))
	if !strings.Contains(statusResponse.Body.String(), `"setup_token_required":true`) {
		t.Fatalf("status body=%s, want setup_token_required true", statusResponse.Body.String())
	}

	// Correct token creates the admin and consumes the token file.
	response = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/setup/init", strings.NewReader(body))
	request.Header.Set("X-RelayDock-Setup-Token", "one-time-token")
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("correct token status=%d want=%d body=%s", response.Code, http.StatusCreated, response.Body.String())
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("setup-token file still exists after setup: %v", err)
	}
}
