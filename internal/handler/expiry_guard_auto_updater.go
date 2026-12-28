package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

var (
	guardAutoUpdateWake = make(chan struct{}, 1)
	guardUpgradeMu      sync.Mutex
	guardUpgradeLastTry = make(map[int64]time.Time)
)

// NotifyExpiryGuardAutoUpdate requests an immediate background check of
// connected expiry-guard versions.
func NotifyExpiryGuardAutoUpdate() {
	select {
	case guardAutoUpdateWake <- struct{}{}:
	default:
	}
}

func parseChecksumForAsset(body io.Reader, assetName string) (string, bool) {
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		name = strings.TrimPrefix(name, "./")
		if name == assetName && len(sum) == 64 {
			return sum, true
		}
	}
	return "", false
}

func fetchReleaseGuardChecksums(ctx context.Context, client *http.Client, targetVersion string) (map[string]string, error) {
	tag := "v" + strings.TrimPrefix(strings.TrimSpace(targetVersion), "v")
	url := fmt.Sprintf("https://github.com/violetaini/relaydock/releases/download/%s/checksums.txt", tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "relaydock-guard-auto-updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("checksums.txt returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, name := range []string{"arcway-expiry-guard-linux-amd64", "arcway-expiry-guard-linux-arm64"} {
		if sum, ok := parseChecksumForAsset(strings.NewReader(string(raw)), name); ok {
			out[name] = sum
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no guard checksums found in %s", url)
	}
	return out, nil
}

func shouldAutoUpgradeGuard(currentVersion, targetVersion string, selfUpgradeCapable bool) bool {
	if !selfUpgradeCapable {
		return false
	}
	cur := strings.TrimPrefix(strings.TrimSpace(currentVersion), "v")
	tgt := strings.TrimPrefix(strings.TrimSpace(targetVersion), "v")
	if tgt == "" || cur == tgt {
		return false
	}
	if cur == "" {
		return true
	}
	return isUpgradeAvailable(cur, tgt)
}

func guardUpgradeCooldownPassed(serverID int64, now time.Time) bool {
	guardUpgradeMu.Lock()
	defer guardUpgradeMu.Unlock()
	last, ok := guardUpgradeLastTry[serverID]
	if ok && now.Sub(last) < 10*time.Minute {
		return false
	}
	guardUpgradeLastTry[serverID] = now
	return true
}

// StartExpiryGuardAutoUpdater automatically upgrades connected remote servers'
// expiry-guard binaries whenever they advertise self_upgrade_v1 and run an
// older version than the control plane.
func StartExpiryGuardAutoUpdater(ctx context.Context, managed *ManagedNodesHandler, repo *storage.TrafficRepository) {
	if managed == nil || repo == nil {
		return
	}
	client := &http.Client{Timeout: 20 * time.Second}
	var cachedVer string
	var cachedSums map[string]string

	resolveChecksums := func(targetVersion string) (map[string]string, error) {
		if cachedVer == targetVersion && len(cachedSums) > 0 {
			return cachedSums, nil
		}
		sums, err := fetchReleaseGuardChecksums(ctx, client, targetVersion)
		if err != nil {
			return nil, err
		}
		cachedVer = targetVersion
		cachedSums = sums
		return sums, nil
	}

	runCheck := func() {
		targetVersion := strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
		if targetVersion == "" {
			return
		}
		servers, err := repo.ListRemoteServers(ctx)
		if err != nil {
			return
		}
		var sums map[string]string
		for _, s := range servers {
			if s.Status != storage.RemoteServerStatusConnected || s.IsFederated || s.XrayMode == storage.XrayModeProbe {
				continue
			}
			capBody, capErr := managed.callManagedExpiryGuard(ctx, s.ID, http.MethodGet, "/v1/capabilities", nil)
			if capErr != nil {
				continue
			}
			var caps struct {
				GuardVersion string `json:"guard_version"`
				GuardArch    string `json:"guard_arch"`
				SelfUpgrade  bool   `json:"self_upgrade_v1"`
			}
			if json.Unmarshal(capBody, &caps) != nil {
				continue
			}
			if !shouldAutoUpgradeGuard(caps.GuardVersion, targetVersion, caps.SelfUpgrade) {
				continue
			}
			arch := strings.TrimSpace(caps.GuardArch)
			if arch != "amd64" && arch != "arm64" {
				continue
			}
			if !guardUpgradeCooldownPassed(s.ID, time.Now()) {
				continue
			}
			if sums == nil {
				fetched, fetchErr := resolveChecksums(targetVersion)
				if fetchErr != nil {
					log.Printf("[Guard Auto-Update] failed to fetch v%s checksums.txt: %v", targetVersion, fetchErr)
					return
				}
				sums = fetched
			}
			assetName := "arcway-expiry-guard-linux-" + arch
			expectedSHA := sums[assetName]
			if expectedSHA == "" {
				continue
			}
			dlURL := fmt.Sprintf("https://github.com/violetaini/relaydock/releases/download/v%s/%s", targetVersion, assetName)
			log.Printf("[Guard Auto-Update] Server %d (%s) upgrading expiry-guard v%s -> v%s (%s)", s.ID, s.Name, strings.TrimPrefix(caps.GuardVersion, "v"), targetVersion, arch)
			if _, err := managed.callManagedExpiryGuard(ctx, s.ID, http.MethodPost, "/v1/self-upgrade", map[string]string{
				"download_url":    dlURL,
				"expected_sha256": expectedSHA,
				"target_version":  targetVersion,
			}); err != nil {
				log.Printf("[Guard Auto-Update] Server %d (%s) self-upgrade failed: %v", s.ID, s.Name, err)
				continue
			}
			log.Printf("[Guard Auto-Update] Server %d (%s) accepted self-upgrade to v%s; restarting", s.ID, s.Name, targetVersion)
		}
	}

	initialTimer := time.NewTimer(60 * time.Second)
	defer initialTimer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-initialTimer.C:
		runCheck()
	case <-guardAutoUpdateWake:
		runCheck()
	}

	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCheck()
		case <-guardAutoUpdateWake:
			runCheck()
		}
	}
}
