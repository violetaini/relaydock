package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/violetaini/relaydock/internal/productrelease"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

func TestPanelAutoUpdateDefaultSettingAndHTTPToggle(t *testing.T) {
	dbPath := t.TempDir() + "/panel-auto-update.db"
	repo, err := storage.NewTrafficRepository(dbPath)
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	enabled, err := repo.GetPanelAutoUpdateEnabled(context.Background())
	if err != nil || !enabled {
		t.Fatalf("expected default GetPanelAutoUpdateEnabled = true, got %v err=%v", enabled, err)
	}

	h := NewSystemSettingsHandler(repo, nil)

	// GET defaults to true
	rec := httptest.NewRecorder()
	h.GetPanelAutoUpdateEnabled(rec, httptest.NewRequest(http.MethodGet, "/api/admin/system-settings/panel-auto-update", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auto_update_panel":true`) {
		t.Fatalf("GET unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// PUT invalid JSON -> 400
	badRec := httptest.NewRecorder()
	h.SetPanelAutoUpdateEnabled(badRec, httptest.NewRequest(http.MethodPut, "/api/admin/system-settings/panel-auto-update", strings.NewReader(`{}`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing field, got %d %s", badRec.Code, badRec.Body.String())
	}

	// PUT false -> persisted
	putRec := httptest.NewRecorder()
	h.SetPanelAutoUpdateEnabled(putRec, httptest.NewRequest(http.MethodPut, "/api/admin/system-settings/panel-auto-update", strings.NewReader(`{"auto_update_panel":false}`)))
	if putRec.Code != http.StatusOK || !strings.Contains(putRec.Body.String(), `"auto_update_panel":false`) {
		t.Fatalf("PUT false unexpected: %d %s", putRec.Code, putRec.Body.String())
	}
	reloaded, err := repo.GetPanelAutoUpdateEnabled(context.Background())
	if err != nil || reloaded {
		t.Fatalf("expected persisted false, got %v err=%v", reloaded, err)
	}

	// PUT true -> persisted
	putTrueRec := httptest.NewRecorder()
	h.SetPanelAutoUpdateEnabled(putTrueRec, httptest.NewRequest(http.MethodPut, "/api/admin/system-settings/panel-auto-update", strings.NewReader(`{"auto_update_panel":true}`)))
	if putTrueRec.Code != http.StatusOK {
		t.Fatalf("PUT true unexpected: %d %s", putTrueRec.Code, putTrueRec.Body.String())
	}
	var parsed struct {
		AutoUpdatePanel bool `json:"auto_update_panel"`
	}
	if err := json.Unmarshal(putTrueRec.Body.Bytes(), &parsed); err != nil || !parsed.AutoUpdatePanel {
		t.Fatalf("expected auto_update_panel=true, got %s err=%v", putTrueRec.Body.String(), err)
	}
}

func TestRunPanelAutoUpdateOnceRespectsSettingEnvironmentAndCooldown(t *testing.T) {
	t.Setenv("ARCWAY_INSTALL_LOCK_FILE", filepath.Join(t.TempDir(), "arcway-install.lock"))
	dbPath := t.TempDir() + "/panel-auto-update-runner.db"
	repo, err := storage.NewTrafficRepository(dbPath)
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	origEnv := panelAutoUpdateEnvironment
	origCheck := panelAutoUpdateCheckLatest
	origProduct := panelAutoUpdateApplyProduct
	origStage := panelAutoUpdateStageLegacy
	origRestart := panelAutoUpdateRestartLegacy
	origTx := panelAutoUpdateTxStatusLookup
	t.Cleanup(func() {
		panelAutoUpdateEnvironment = origEnv
		panelAutoUpdateCheckLatest = origCheck
		panelAutoUpdateApplyProduct = origProduct
		panelAutoUpdateStageLegacy = origStage
		panelAutoUpdateRestartLegacy = origRestart
		panelAutoUpdateTxStatusLookup = origTx
	})

	panelAutoUpdateTxStatusLookup = func(updateEnvironment) (string, string, bool, string, []ProductComponentStatus, string) {
		return "", "", false, "", nil, ""
	}
	panelAutoUpdateEnvironment = func() updateEnvironment {
		return updateEnvironment{DeploymentMode: updateDeploymentStandalone, UpdateScope: updateScopeControlPlane, CanApply: true}
	}

	checks := 0
	applies := 0
	var manifestErr error
	targetVersion := "0.99.1"
	panelAutoUpdateCheckLatest = func() (*UpdateInfo, error) {
		checks++
		return &UpdateInfo{
			CurrentVersion: "0.99.0",
			LatestVersion:  targetVersion,
			HasUpdate:      true,
			TargetRelease:  "v" + targetVersion,
			DownloadURL:    "https://github.com/violetaini/relaydock/releases/download/v" + targetVersion + "/arcway-linux-amd64",
			expectedSHA256: strings.Repeat("a", 64),
			productManifest: &productrelease.Manifest{
				Schema:    1,
				ReleaseID: "v" + targetVersion,
				Components: map[string]productrelease.Component{
					productrelease.ComponentControlPlane: {
						Version:     targetVersion,
						APIContract: version.APIContract,
						Changed:     true,
					},
					productrelease.ComponentWeb: {
						Version:     targetVersion,
						APIContract: version.APIContract,
						Changed:     false,
					},
				},
			},
		}, nil
	}
	panelAutoUpdateApplyProduct = func(info *UpdateInfo, _ func(string, int, string)) (productUpdateJob, bool, error) {
		applies++
		if manifestErr != nil {
			return productUpdateJob{}, false, manifestErr
		}
		return productUpdateJob{Phase: "scheduled"}, true, nil
	}

	var state panelAutoUpdaterState
	// 1. Disabled -> skips check completely
	if err := repo.SetPanelAutoUpdateEnabled(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if applied := runPanelAutoUpdateOnce(context.Background(), repo, &state); applied || checks != 0 {
		t.Fatalf("expected skip when disabled, applied=%v checks=%d", applied, checks)
	}

	// 2. Enabled + non-applicable (Docker) -> skips check
	if err := repo.SetPanelAutoUpdateEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	panelAutoUpdateEnvironment = func() updateEnvironment {
		return updateEnvironment{DeploymentMode: updateDeploymentDocker, UpdateScope: updateScopeNone, CanApply: false}
	}
	if applied := runPanelAutoUpdateOnce(context.Background(), repo, &state); applied || checks != 0 {
		t.Fatalf("expected skip in docker, applied=%v checks=%d", applied, checks)
	}

	// 3. Enabled + standalone + failure enters cooldown for same version
	panelAutoUpdateEnvironment = func() updateEnvironment {
		return updateEnvironment{DeploymentMode: updateDeploymentStandalone, UpdateScope: updateScopeControlPlane, CanApply: true}
	}
	manifestErr = errors.New("boom")
	if applied := runPanelAutoUpdateOnce(context.Background(), repo, &state); applied || applies != 1 {
		t.Fatalf("expected failed attempt 1, applied=%v applies=%d", applied, applies)
	}
	// Second run for same target hits cooldown without calling apply again
	if applied := runPanelAutoUpdateOnce(context.Background(), repo, &state); applied || applies != 1 {
		t.Fatalf("expected cooldown skip on retry, applied=%v applies=%d", applied, applies)
	}

	// 4. Newer version bypasses cooldown and succeeds
	manifestErr = nil
	targetVersion = "0.99.2"
	if applied := runPanelAutoUpdateOnce(context.Background(), repo, &state); !applied || applies != 2 {
		t.Fatalf("expected apply for newer release, applied=%v applies=%d", applied, applies)
	}
}

func TestStartPanelAutoUpdaterWakesImmediatelyOnTrigger(t *testing.T) {
	t.Setenv("ARCWAY_INSTALL_LOCK_FILE", filepath.Join(t.TempDir(), "arcway-install.lock"))
	dbPath := t.TempDir() + "/panel-auto-update-wake.db"
	repo, err := storage.NewTrafficRepository(dbPath)
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	origEnv := panelAutoUpdateEnvironment
	origCheck := panelAutoUpdateCheckLatest
	origTx := panelAutoUpdateTxStatusLookup
	t.Cleanup(func() {
		panelAutoUpdateEnvironment = origEnv
		panelAutoUpdateCheckLatest = origCheck
		panelAutoUpdateTxStatusLookup = origTx
	})

	checked := make(chan struct{}, 1)
	panelAutoUpdateEnvironment = func() updateEnvironment {
		return updateEnvironment{DeploymentMode: updateDeploymentStandalone, UpdateScope: updateScopeControlPlane, CanApply: true}
	}
	panelAutoUpdateTxStatusLookup = func(updateEnvironment) (string, string, bool, string, []ProductComponentStatus, string) {
		return "", "", false, "", nil, ""
	}
	panelAutoUpdateCheckLatest = func() (*UpdateInfo, error) {
		select {
		case checked <- struct{}{}:
		default:
		}
		return &UpdateInfo{CurrentVersion: version.Version, LatestVersion: version.Version, HasUpdate: false}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go StartPanelAutoUpdater(ctx, repo)

	TriggerPanelAutoUpdate()

	select {
	case <-checked:
	case <-ctx.Done():
		t.Fatal("context cancelled before wake check")
	}
}

func TestRunPanelAutoUpdateOnceSkipsStaleTargetAndClearsSchedule(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ARCWAY_INSTALL_LOCK_FILE", filepath.Join(root, "arcway-install.lock"))
	stateDir := filepath.Join(root, "update")
	t.Setenv(productUpdateStateDirEnv, stateDir)
	repo, err := storage.NewTrafficRepository(filepath.Join(root, "panel-auto-update-stale.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	// A previously scheduled transaction for the version already running
	// (manual install moved past it) must be cleared, not executed.
	staleRelease := "v" + version.Version
	manifest := productTestManifest(staleRelease, true, false)
	job := productUpdateJob{
		Schema:         productUpdateJobSchema,
		ID:             strings.Repeat("e", 24),
		ReleaseID:      staleRelease,
		Manifest:       manifest,
		InstalledState: productTestInstalledState(staleRelease, manifest),
		StateDir:       stateDir,
		DataDirectory:  filepath.Join(root, "data"),
		ServiceUnit:    "arcway-test",
		HealthURL:      "http://127.0.0.1:1/health",
		HealthToken:    strings.Repeat("f", 64),
		TargetVersion:  version.Version,
		Phase:          "scheduled",
	}
	if err := writeProductUpdateJob(job); err != nil {
		t.Fatal(err)
	}

	origEnv := panelAutoUpdateEnvironment
	origCheck := panelAutoUpdateCheckLatest
	origProduct := panelAutoUpdateApplyProduct
	origTx := panelAutoUpdateTxStatusLookup
	t.Cleanup(func() {
		panelAutoUpdateEnvironment = origEnv
		panelAutoUpdateCheckLatest = origCheck
		panelAutoUpdateApplyProduct = origProduct
		panelAutoUpdateTxStatusLookup = origTx
	})
	panelAutoUpdateEnvironment = func() updateEnvironment {
		return updateEnvironment{DeploymentMode: updateDeploymentStandalone, UpdateScope: updateScopeFull, CanApply: true}
	}
	panelAutoUpdateTxStatusLookup = func(updateEnvironment) (string, string, bool, string, []ProductComponentStatus, string) {
		return "", "", false, "idle", nil, ""
	}
	applies := 0
	panelAutoUpdateApplyProduct = func(info *UpdateInfo, _ func(string, int, string)) (productUpdateJob, bool, error) {
		applies++
		return productUpdateJob{Phase: "scheduled"}, true, nil
	}
	// Latest published release is older than / equal to the running binary
	// but component drift still reports HasUpdate.
	for _, target := range []string{"0.0.1", version.Version} {
		panelAutoUpdateCheckLatest = func() (*UpdateInfo, error) {
			return &UpdateInfo{
				CurrentVersion: version.Version,
				LatestVersion:  target,
				HasUpdate:      true,
				TargetRelease:  "v" + target,
				productManifest: &productrelease.Manifest{
					Schema:    1,
					ReleaseID: "v" + target,
					Components: map[string]productrelease.Component{
						productrelease.ComponentControlPlane: {Version: target, APIContract: version.APIContract, Changed: true},
						productrelease.ComponentWeb:          {Version: target, APIContract: version.APIContract, Changed: false},
					},
				},
			}, nil
		}
		var state panelAutoUpdaterState
		if applied := runPanelAutoUpdateOnce(context.Background(), repo, &state); applied {
			t.Fatalf("target %s: expected skip, got applied", target)
		}
	}
	if applies != 0 {
		t.Fatalf("stale target must never be applied, applies=%d", applies)
	}
	cleared, err := loadProductUpdateJob(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Phase != "failed" {
		t.Fatalf("stale scheduled job phase = %q, want failed (cleared)", cleared.Phase)
	}
}

func TestValidateUpdateForApplyRejectsDowngrade(t *testing.T) {
	legacy := &UpdateInfo{CanApply: true, LatestVersion: "0.0.1", DownloadURL: "https://example.invalid/arcway", expectedSHA256: strings.Repeat("a", 64)}
	if err := validateUpdateForApply(legacy); err == nil {
		t.Fatal("legacy downgrade must be rejected")
	}
	product := &UpdateInfo{
		CanApply:      true,
		TargetRelease: "v0.0.1",
		productManifest: &productrelease.Manifest{
			Schema:    1,
			ReleaseID: "v0.0.1",
			Components: map[string]productrelease.Component{
				productrelease.ComponentControlPlane: {Version: "0.0.1", APIContract: version.APIContract, Changed: true},
				productrelease.ComponentWeb:          {Version: "v0.0.1", APIContract: version.APIContract, Changed: true},
			},
		},
	}
	if err := validateUpdateForApply(product); err == nil {
		t.Fatal("product downgrade must be rejected")
	}
}
