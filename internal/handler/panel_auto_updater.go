package handler

import (
	"context"
	"time"

	"github.com/violetaini/relaydock/internal/logger"
	"github.com/violetaini/relaydock/internal/storage"
)

const (
	panelAutoUpdateInitialDelay = 1 * time.Minute
	panelAutoUpdateInterval     = 5 * time.Minute
	panelAutoUpdateFailCooldown = 15 * time.Minute
)

var panelAutoUpdateWakeCh = make(chan struct{}, 1)

// TriggerPanelAutoUpdate 唤醒后台面板自动更新器立即执行一次检查与升级（并清除临时失败冷却）。
func TriggerPanelAutoUpdate() {
	select {
	case panelAutoUpdateWakeCh <- struct{}{}:
	default:
	}
}

var (
	panelAutoUpdateEnvironment    = currentUpdateEnvironment
	panelAutoUpdateCheckLatest    = checkLatestVersion
	panelAutoUpdateApplyProduct   = applyProductRelease
	panelAutoUpdateStageLegacy    = stageAndInstallLegacyUpdate
	panelAutoUpdateRestartLegacy  = restartWithRollback
	panelAutoUpdateTxStatusLookup = localProductUpdateStatus
)

type panelAutoUpdaterState struct {
	lastFailedTarget string
	cooldownUntil    time.Time
}

func (s *panelAutoUpdaterState) recordFailure(target string, now time.Time) {
	if s == nil || target == "" {
		return
	}
	s.lastFailedTarget = target
	s.cooldownUntil = now.Add(panelAutoUpdateFailCooldown)
}

func (s *panelAutoUpdaterState) isCoolingDown(target string, now time.Time) bool {
	return s != nil && target != "" && s.lastFailedTarget == target && now.Before(s.cooldownUntil)
}

func (s *panelAutoUpdaterState) reset() {
	if s == nil {
		return
	}
	s.lastFailedTarget = ""
	s.cooldownUntil = time.Time{}
}

// StartPanelAutoUpdater 定期检查控制端正式发布，在启用自动更新且运行环境安全时于后台平滑升级面板。
func StartPanelAutoUpdater(ctx context.Context, repo *storage.TrafficRepository) {
	if repo == nil {
		return
	}
	var state panelAutoUpdaterState

	initialTimer := time.NewTimer(panelAutoUpdateInitialDelay)
	defer initialTimer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-panelAutoUpdateWakeCh:
		state.reset()
		_ = runPanelAutoUpdateOnce(ctx, repo, &state)
	case <-initialTimer.C:
		_ = runPanelAutoUpdateOnce(ctx, repo, &state)
	}

	ticker := time.NewTicker(panelAutoUpdateInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-panelAutoUpdateWakeCh:
			state.reset()
			_ = runPanelAutoUpdateOnce(ctx, repo, &state)
		case <-ticker.C:
			_ = runPanelAutoUpdateOnce(ctx, repo, &state)
		}
	}
}

func runPanelAutoUpdateOnce(ctx context.Context, repo *storage.TrafficRepository, state *panelAutoUpdaterState) bool {
	if ctx == nil || ctx.Err() != nil || repo == nil {
		return false
	}
	enabled, err := repo.GetPanelAutoUpdateEnabled(ctx)
	if err != nil || !enabled {
		return false
	}
	environment := panelAutoUpdateEnvironment()
	if !environment.CanApply || updateInProgress.Load() {
		return false
	}
	if _, _, _, txState, _, _ := panelAutoUpdateTxStatusLookup(environment); productTransactionActive(txState) {
		return false
	}
	updateLock, err := beginUpdateSession()
	if err != nil {
		return false
	}
	defer finishUpdateSession(updateLock)

	info, err := panelAutoUpdateCheckLatest()
	if err != nil || info == nil || !info.HasUpdate {
		return false
	}
	populateUpdateEnvironment(info, environment)
	targetKey := info.TargetRelease
	if targetKey == "" {
		targetKey = info.LatestVersion
	}
	now := time.Now()
	if state.isCoolingDown(targetKey, now) {
		return false
	}
	if err := validateUpdateForApply(info); err != nil {
		logger.Warn("[Panel Auto-Update] 跳过不符合自动更新条件的新版本", "target", targetKey, "reason", err)
		state.recordFailure(targetKey, now)
		return false
	}

	if info.productManifest != nil {
		job, scheduled, err := panelAutoUpdateApplyProduct(info, nil)
		if err != nil {
			logger.Warn("[Panel Auto-Update] 应用产品发布失败", "target", targetKey, "error", err)
			state.recordFailure(targetKey, now)
			return false
		}
		logger.Info("[Panel Auto-Update] 已执行产品发布更新", "target", targetKey, "scheduled", scheduled, "phase", job.Phase)
		return true
	}

	targetPath, files, err := panelAutoUpdateStageLegacy(info)
	if err != nil {
		logger.Warn("[Panel Auto-Update] 准备二进制更新失败", "target", targetKey, "error", err)
		state.recordFailure(targetKey, now)
		return false
	}
	logger.Info("[Panel Auto-Update] 新版本二进制已就位，准备重启控制端", "target", targetKey)
	panelAutoUpdateRestartLegacy(targetPath, files)
	return true
}
