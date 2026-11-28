package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func uploadAvatarMultipart(t *testing.T, h *AvatarHandler, username, filename string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("avatar", filename)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	_ = writer.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/user/avatar", body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req = req.WithContext(auth.ContextWithUsername(req.Context(), username))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAvatarHandler_RejectsUnsafeSVGAndSetsSandboxHeaders(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := storage.NewTrafficRepository(filepath.Join(tempDir, "test.db"))
	if err != nil {
		t.Fatalf("create repo: %v", err)
	}
	defer repo.Close()

	if err := repo.CreateUser(context.Background(), "alice", "alice@example.com", "Alice", "hash", storage.RoleUser, ""); err != nil {
		t.Fatalf("create user: %v", err)
	}
	h := NewAvatarHandler(repo, filepath.Join(tempDir, "avatars"))

	for _, tc := range []struct {
		name string
		svg  string
	}{
		{name: "script_tag", svg: `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`},
		{name: "xml_script_tag", svg: `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`},
		{name: "event_handler", svg: `<svg xmlns="http://www.w3.org/2000/svg" onload="fetch('https://evil.test')"></svg>`},
		{name: "foreignObject", svg: `<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><iframe src="javascript:alert(1)"></iframe></body></foreignObject></svg>`},
		{name: "late_script_after_512_bytes", svg: `<svg xmlns="http://www.w3.org/2000/svg">` + strings.Repeat("<!--pad-->", 70) + `<script>alert(1)</script></svg>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := uploadAvatarMultipart(t, h, "alice", "evil.svg", []byte(tc.svg))
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "不安全的脚本") {
				t.Fatalf("unsafe SVG %s returned status=%d body=%s, want 400 with unsafe script message", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	safeSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><circle cx="32" cy="32" r="24" fill="#3b82f6"/></svg>`)
	okRec := uploadAvatarMultipart(t, h, "alice", "safe.svg", safeSVG)
	if okRec.Code != http.StatusOK {
		t.Fatalf("safe SVG failed: status=%d body=%s", okRec.Code, okRec.Body.String())
	}
	var resp avatarResponse
	if err := json.Unmarshal(okRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	getReq := httptest.NewRequest(http.MethodGet, resp.AvatarURL, nil)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET avatar status=%d", getRec.Code)
	}
	if got := getRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	csp := getRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("expected sandboxed CSP on avatar response, got %q", csp)
	}
}

func TestOAuthGetRequestBaseURLTrustsProxyOnlyFromTrustedPeer(t *testing.T) {
	untrusted := httptest.NewRequest(http.MethodGet, "http://panel.example.com/api/oauth/github/login", nil)
	untrusted.Host = "panel.example.com"
	untrusted.RemoteAddr = "198.51.100.77:54321"
	untrusted.Header.Set("X-Forwarded-Host", "evil.attacker")
	untrusted.Header.Set("X-Forwarded-Proto", "https")
	if got := getRequestBaseURL(untrusted); got != "http://panel.example.com" {
		t.Fatalf("untrusted proxy headers affected baseURL=%q", got)
	}

	trusted := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12889/api/oauth/github/login", nil)
	trusted.Host = "127.0.0.1:12889"
	trusted.RemoteAddr = "127.0.0.1:43210"
	trusted.Header.Set("X-Forwarded-Host", "panel.example.com")
	trusted.Header.Set("X-Forwarded-Proto", "https")
	if got := getRequestBaseURL(trusted); got != "https://panel.example.com" {
		t.Fatalf("trusted loopback proxy baseURL=%q want https://panel.example.com", got)
	}

	// Direct TLS connection must still respect Host and TLS state when headers are spoofed.
	directTLS := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/oauth/github/login", nil)
	directTLS.Host = "panel.example.com"
	directTLS.RemoteAddr = "198.51.100.77:54321"
	directTLS.Header.Set("X-Forwarded-Host", "evil.attacker")
	directTLS.Header.Set("X-Forwarded-Proto", "http")
	if got := getRequestBaseURL(directTLS); got != "https://panel.example.com" {
		t.Fatalf("expected direct TLS request to resolve https://panel.example.com, got %q", got)
	}
}
