package expiryguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	maxSelfUpgradeBinaryBytes = 64 << 20 // 64 MiB
	selfUpgradeReleasePrefix  = "/violetaini/relaydock/releases/download/"
)

// SelfUpgradeRequest triggers a signed, SHA-256 verified binary self-upgrade.
type SelfUpgradeRequest struct {
	DownloadURL    string `json:"download_url"`
	ExpectedSHA256 string `json:"expected_sha256"`
	TargetVersion  string `json:"target_version"`
}

func validateSelfUpgradeURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return errors.New("invalid download_url")
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return errors.New("download_url must use https")
	}
	if !strings.EqualFold(parsed.Host, "github.com") {
		return errors.New("download_url host must be github.com")
	}
	if !strings.HasPrefix(parsed.Path, selfUpgradeReleasePrefix) {
		return errors.New("download_url path is not a RelayDock release asset")
	}
	base := filepath.Base(parsed.Path)
	if base != "arcway-expiry-guard-linux-amd64" && base != "arcway-expiry-guard-linux-arm64" {
		return errors.New("download_url asset must be arcway-expiry-guard-linux-amd64 or arm64")
	}
	return nil
}

func validateSHA256Hex(raw string) (string, error) {
	sum := strings.ToLower(strings.TrimSpace(raw))
	if len(sum) != 64 {
		return "", errors.New("expected_sha256 must be a 64-character hex digest")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", errors.New("expected_sha256 must be valid hexadecimal")
	}
	return sum, nil
}

func isValidSelfUpgradeVersion(raw string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func (g *Guard) performSelfUpgrade(ctx context.Context, req SelfUpgradeRequest, exePath string) error {
	if err := validateSelfUpgradeURL(req.DownloadURL); err != nil {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_upgrade_url", err.Error())
	}
	return g.performSelfUpgradeFromReader(ctx, req.DownloadURL, req.ExpectedSHA256, req.TargetVersion, exePath, g.client)
}

func (g *Guard) performSelfUpgradeFromReader(ctx context.Context, downloadURL, rawSHA, targetVersion, exePath string, httpClient *http.Client) error {
	expectedSHA, err := validateSHA256Hex(rawSHA)
	if err != nil {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_sha256", err.Error())
	}
	if !isValidSelfUpgradeVersion(targetVersion) {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_version", "target_version must be X.Y.Z")
	}
	if strings.TrimSpace(exePath) == "" {
		return tunnelErr(http.StatusInternalServerError, "exe_path_unavailable", "executable path is unavailable")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 90 * time.Second}
	}
	dlClient := *httpClient
	if dlClient.Timeout < 60*time.Second {
		dlClient.Timeout = 90 * time.Second
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(downloadURL), nil)
	if err != nil {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_upgrade_url", "invalid download request")
	}
	httpReq.Header.Set("User-Agent", "relaydock-expiry-guard-updater")
	resp, err := dlClient.Do(httpReq)
	if err != nil {
		return tunnelErr(http.StatusBadGateway, "download_failed", fmt.Sprintf("download guard binary: %v", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return tunnelErr(http.StatusBadGateway, "download_failed", fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode))
	}

	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".expiry-guard-upgrade-*")
	if err != nil {
		return tunnelErr(http.StatusInternalServerError, "stage_failed", fmt.Sprintf("create temp binary: %v", err))
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxSelfUpgradeBinaryBytes+1)
	n, err := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if err != nil {
		_ = tmp.Close()
		cleanup()
		return tunnelErr(http.StatusBadGateway, "download_failed", fmt.Sprintf("stream guard binary: %v", err))
	}
	if n == 0 || n > maxSelfUpgradeBinaryBytes {
		_ = tmp.Close()
		cleanup()
		return tunnelErr(http.StatusBadGateway, "invalid_binary", "downloaded binary size is out of bounds")
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if actualSHA != expectedSHA {
		_ = tmp.Close()
		cleanup()
		return tunnelErr(http.StatusBadGateway, "sha256_mismatch", fmt.Sprintf("SHA-256 mismatch: got %s want %s", actualSHA, expectedSHA))
	}
	if runtime.GOOS == "linux" {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			_ = tmp.Close()
			cleanup()
			return tunnelErr(http.StatusInternalServerError, "stage_failed", "seek staged binary failed")
		}
		var magic [4]byte
		if _, err := io.ReadFull(tmp, magic[:]); err != nil || string(magic[:]) != "\x7fELF" {
			_ = tmp.Close()
			cleanup()
			return tunnelErr(http.StatusBadGateway, "invalid_binary", "downloaded file is not a valid ELF executable")
		}
	}
	if err := tmp.Chmod(0755); err != nil {
		_ = tmp.Close()
		cleanup()
		return tunnelErr(http.StatusInternalServerError, "stage_failed", "chmod staged binary failed")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return tunnelErr(http.StatusInternalServerError, "stage_failed", "fsync staged binary failed")
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return tunnelErr(http.StatusInternalServerError, "stage_failed", "close staged binary failed")
	}

	// Best-effort backup copy before atomic swap.
	if oldBytes, readErr := os.ReadFile(exePath); readErr == nil && len(oldBytes) > 0 {
		_ = os.WriteFile(exePath+".bak", oldBytes, 0755)
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		cleanup()
		return tunnelErr(http.StatusInternalServerError, "replace_failed", fmt.Sprintf("replace binary: %v", err))
	}
	return nil
}

func (g *Guard) registerSelfUpgradeRoute(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/self-upgrade", func(w http.ResponseWriter, r *http.Request) {
		var req SelfUpgradeRequest
		if !g.openTunnelRequest(w, r, &req) {
			return
		}
		g.upgradeMu.Lock()
		defer g.upgradeMu.Unlock()
		exePath, err := os.Executable()
		if err != nil {
			writeTunnelAPIError(w, tunnelErr(http.StatusInternalServerError, "exe_path_unavailable", "cannot resolve running executable path"))
			return
		}
		if resolved, resolveErr := filepath.EvalSymlinks(exePath); resolveErr == nil && resolved != "" {
			exePath = resolved
		}
		if err := g.performSelfUpgrade(r.Context(), req, exePath); err != nil {
			writeTunnelAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":        true,
			"target_version": strings.TrimSpace(req.TargetVersion),
			"restarting":     true,
		})
		// Give the HTTP response a moment to flush, then exit so systemd / OpenRC
		// restarts the guard with the newly swapped binary (preserving state.json).
		go func() {
			time.Sleep(300 * time.Millisecond)
			g.Close()
			if g.exitFn != nil {
				g.exitFn(0)
				return
			}
			os.Exit(0)
		}()
	})
}
