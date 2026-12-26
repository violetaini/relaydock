package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestSecurityAuditFederationAllowlistBlocksTakeoverPaths(t *testing.T) {
	blocked := [][2]string{
		{http.MethodGet, "/api/child/webssh/files?path=/etc/passwd"},
		{http.MethodPost, "/api/child/webssh/files/chunk"},
		{http.MethodPost, "/api/child/agent/update-master-url"},
		{http.MethodPost, "/api/child/cert/deploy"},
		{http.MethodPost, "/api/child/nginx/config"},
		{http.MethodPost, "/api/child/services/control"},
		{http.MethodPost, "/api/child/xray/config"},
		{http.MethodPost, "/api/child/xray/config/files"},
		{http.MethodPost, "/api/child/inbounds/../xray/config"},
		{http.MethodPost, "/api/child/xray%2fconfig"},
		{http.MethodPost, "/api/child//xray/config"},
	}
	for _, tc := range blocked {
		if _, ok := isAllowedFederatedChildRequest(tc[0], tc[1]); ok {
			t.Fatalf("expected federation to block %s %s", tc[0], tc[1])
		}
	}

	allowed := [][2]string{
		{http.MethodGet, "/api/child/inbounds"},
		{http.MethodPost, "/api/child/routing"},
		{http.MethodPost, "/api/child/batch-apply"},
		{http.MethodPost, "/api/child/line-speedtest/run"},
		{http.MethodGet, "/api/child/ports/check?ports=443"},
	}
	for _, tc := range allowed {
		if _, ok := isAllowedFederatedChildRequest(tc[0], tc[1]); !ok {
			t.Fatalf("expected federation to allow %s %s", tc[0], tc[1])
		}
	}
}

func TestSecurityAuditRuleTemplateFilenameValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"../etc/passwd",
		"../../data/config.json",
		"sub/template.yaml",
		`sub\template.yaml`,
		"embed.go",
		"secret.json",
		" leading.yaml",
	} {
		if err := validateSafeRuleTemplateFilename(bad); err == nil {
			t.Fatalf("expected validateSafeRuleTemplateFilename(%q) to fail", bad)
		}
	}
	for _, good := range []string{"default.yaml", "custom-rule.yml"} {
		if err := validateSafeRuleTemplateFilename(good); err != nil {
			t.Fatalf("expected validateSafeRuleTemplateFilename(%q) to pass, got %v", good, err)
		}
	}
}

func TestSecurityAuditChildManageFailClosedAndPathContainment(t *testing.T) {
	h := &ChildManageHandler{}
	req := httptest.NewRequest(http.MethodGet, "/api/child/health", nil)
	if h.authenticate(req) {
		t.Fatal("ChildManageHandler must fail closed when configToken is empty")
	}

	base := t.TempDir()
	if _, ok := childPathWithinDir(base, filepath.Join(base, "..", "outside.conf")); ok {
		t.Fatal("expected relative traversal outside baseDir to be rejected")
	}
	if _, ok := childPathWithinDir(base, base+"-sibling/file.conf"); ok {
		t.Fatal("expected sibling-prefix escape to be rejected")
	}
	if _, ok := childPathWithinDir(base, filepath.Join(base, "sub", "ok.conf")); !ok {
		t.Fatal("expected nested file within baseDir to be allowed")
	}
}

func TestSecurityAuditSetupRestoreAndVerifyDomainEnforceSetupToken(t *testing.T) {
	t.Setenv("RELAYDOCK_SETUP_TOKEN", "secret-init-token-123")
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	restoreHandler := NewSetupRestoreBackupHandler(repo)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/setup/restore-backup", nil)
	restoreHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when setup token missing on /api/setup/restore-backup, got %d %s", rec.Code, rec.Body.String())
	}

	verifyHandler := NewVerifyDomainHandler(repo)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/setup/verify-domain", strings.NewReader(`{"domain":"example.com"}`))
	verifyHandler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when setup token missing on /api/setup/verify-domain, got %d %s", rec2.Code, rec2.Body.String())
	}

	// After initialization, /api/setup/verify-domain must always reject even with token.
	if err := repo.CreateUser(ctx, "founder", "", "", "hash", storage.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/api/setup/verify-domain", strings.NewReader(`{"domain":"example.com","setup_token":"secret-init-token-123"}`))
	verifyHandler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after initialization on /api/setup/verify-domain, got %d %s", rec3.Code, rec3.Body.String())
	}
}

func TestSecurityAuditUserOutboundValidationBlocksFreedomAndPrivateIPs(t *testing.T) {
	ctx := context.Background()
	badConfigs := []map[string]any{
		{"protocol": "freedom", "settings": map[string]any{"redirect": "127.0.0.1:22"}},
		{"protocol": "blackhole", "settings": map[string]any{}},
		{"protocol": "vless", "sendThrough": "127.0.0.1", "settings": map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1"}}}},
		{"protocol": "socks", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1"}}}},
		{"protocol": "http", "settings": map[string]any{"servers": []any{map[string]any{"address": "169.254.169.254"}}}},
		{"protocol": "vless", "streamSettings": map[string]any{"sockopt": map[string]any{"mark": 255}}, "settings": map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1"}}}},
	}
	for i, cfg := range badConfigs {
		if err := validateUserOutboundConfig(ctx, cfg); err == nil {
			t.Fatalf("case %d: expected outbound config to be rejected: %#v", i, cfg)
		}
	}
	goodCfg := map[string]any{
		"protocol": "socks",
		"settings": map[string]any{"servers": []any{map[string]any{"address": "1.1.1.1", "port": 1080}}},
	}
	if err := validateUserOutboundConfig(ctx, goodCfg); err != nil {
		t.Fatalf("expected valid public socks outbound to pass, got %v", err)
	}
}

func TestWebSSHQuickCommandsFounderOnlyAndPersisted(t *testing.T) {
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
	if err := repo.CreateUser(ctx, "bob", "", "", "unused", storage.RoleUser, ""); err != nil {
		t.Fatal(err)
	}
	tokens := auth.NewTokenStore(time.Hour)
	founderTok, _, _ := tokens.Issue("founder")
	adminTok, _, _ := tokens.Issue("other-admin")
	userTok, _, _ := tokens.Issue("bob")

	h := NewWebSSHHandler(tokens, repo, &RemoteWSHandler{})
	origin := "https://panel.example"
	call := func(method, tok, orig, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, origin+"/api/admin/plugins/webssh/quick-commands", bytes.NewBufferString(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if orig != "" {
			req.Header.Set("Origin", orig)
		}
		rec := httptest.NewRecorder()
		h.QuickCommands(rec, req)
		return rec
	}

	// Non-founder admin & regular user cannot read or mutate founder's WebSSH quick commands
	for _, tok := range []string{adminTok, userTok, ""} {
		if rec := call(http.MethodGet, tok, origin, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 GET for non-founder, got %d", rec.Code)
		}
		if rec := call(http.MethodPut, tok, origin, `{"commands":[{"id":"x","label":"evil","command":"id"}]}`); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 PUT for non-founder, got %d", rec.Code)
		}
	}
	// Cross-origin PUT rejected
	if rec := call(http.MethodPut, founderTok, "https://evil.example", `{"commands":[]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-origin PUT, got %d", rec.Code)
	}

	// Founder GET returns 8 curated defaults
	rec := call(http.MethodGet, founderTok, origin, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET defaults, got %d %s", rec.Code, rec.Body.String())
	}
	var res struct {
		Commands []webSSHQuickCommand `json:"commands"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || len(res.Commands) != 8 {
		t.Fatalf("expected 8 default quick commands, got %d (%v)", len(res.Commands), err)
	}

	// Founder PUT saves custom commands, GET reads them back, reset restores defaults
	saveRec := call(http.MethodPut, founderTok, origin, `{"commands":[{"id":"c1","label":"Nginx","command":"systemctl status nginx"}]}`)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("expected 200 PUT custom, got %d %s", saveRec.Code, saveRec.Body.String())
	}
	readRec := call(http.MethodGet, founderTok, origin, "")
	if !strings.Contains(readRec.Body.String(), `"label":"Nginx"`) {
		t.Fatalf("expected persisted custom command, got %s", readRec.Body.String())
	}
	resetRec := call(http.MethodPut, founderTok, origin, `{"reset":true}`)
	if resetRec.Code != http.StatusOK || !strings.Contains(resetRec.Body.String(), `"label":"系统概览"`) {
		t.Fatalf("expected reset to defaults, got %d %s", resetRec.Code, resetRec.Body.String())
	}
}
