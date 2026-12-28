package expiryguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateSelfUpgradeURL(t *testing.T) {
	valid := []string{
		"https://github.com/violetaini/relaydock/releases/download/v0.6.234/arcway-expiry-guard-linux-amd64",
		"https://github.com/violetaini/relaydock/releases/download/v0.6.234/arcway-expiry-guard-linux-arm64",
	}
	for _, u := range valid {
		if err := validateSelfUpgradeURL(u); err != nil {
			t.Fatalf("expected valid URL %q, got %v", u, err)
		}
	}
	invalid := []string{
		"http://github.com/violetaini/relaydock/releases/download/v0.6.234/arcway-expiry-guard-linux-amd64",
		"https://evil.example/violetaini/relaydock/releases/download/v0.6.234/arcway-expiry-guard-linux-amd64",
		"https://github.com/other/repo/releases/download/v0.6.234/arcway-expiry-guard-linux-amd64",
		"https://github.com/violetaini/relaydock/releases/download/v0.6.234/server",
	}
	for _, u := range invalid {
		if err := validateSelfUpgradeURL(u); err == nil {
			t.Fatalf("expected invalid URL %q to be rejected", u)
		}
	}
}

func TestPerformSelfUpgradeVerifiesSHA256AndReplacesAtomically(t *testing.T) {
	payload := append([]byte("\x7fELF"), []byte("dummy-binary-payload-v0.6.234")...)
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	exe := filepath.Join(dir, "arcway-expiry-guard")
	if err := os.WriteFile(exe, []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	g, err := New(filepath.Join(dir, "state.json"), "secret", "tok", srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// Wrong SHA-256 must fail closed and preserve original binary.
	if err := g.performSelfUpgradeFromReader(context.Background(), srv.URL, "0000000000000000000000000000000000000000000000000000000000000000", "0.6.234", exe, srv.Client()); err == nil {
		t.Fatalf("expected SHA-256 mismatch error")
	}
	gotOld, _ := os.ReadFile(exe)
	if string(gotOld) != "old-binary" {
		t.Fatalf("failed upgrade corrupted existing binary: %q", string(gotOld))
	}

	// Correct SHA-256 must atomically swap binary and keep .bak.
	if err := g.performSelfUpgradeFromReader(context.Background(), srv.URL, hexSum, "0.6.234", exe, srv.Client()); err != nil {
		t.Fatalf("expected upgrade success, got %v", err)
	}
	gotNew, _ := os.ReadFile(exe)
	if string(gotNew) != string(payload) {
		t.Fatalf("upgraded binary mismatch")
	}
	gotBak, _ := os.ReadFile(exe + ".bak")
	if string(gotBak) != "old-binary" {
		t.Fatalf("backup binary missing or corrupted: %q", string(gotBak))
	}
}
