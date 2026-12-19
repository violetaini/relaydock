package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"github.com/google/uuid"
)

func (r *TrafficRepository) initializeAPIToken() error {
	// 检查 API token 是否已存在
	var exists bool
	err := r.db.QueryRow("SELECT EXISTS(SELECT 1 FROM system_settings WHERE key = 'api_token')").Scan(&exists)
	if err != nil {
		return fmt.Errorf("检查 api token 是否存在: %w", err)
	}

	if !exists {
		// 生成新的 API token
		token := uuid.New().String()
		_, err = r.db.Exec("INSERT INTO system_settings (key, value) VALUES ('api_token', ?)", token)
		if err != nil {
			return fmt.Errorf("插入 api token: %w", err)
		}
	}

	return nil
}

// 返回当前的 API token
func (r *TrafficRepository) GetAPIToken(ctx context.Context) (string, error) {
	if r == nil || r.db == nil {
		return "", errors.New("流量仓库未初始化")
	}

	var token string
	err := r.db.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key = 'api_token'").Scan(&token)
	if err == sql.ErrNoRows {
		// 如果 token 不存在，初始化它
		if err := r.initializeAPIToken(); err != nil {
			return "", err
		}
		// 重新获取
		err = r.db.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key = 'api_token'").Scan(&token)
	}
	if err != nil {
		return "", fmt.Errorf("获取 api token: %w", err)
	}

	return token, nil
}

// 重新生成 API token
func (r *TrafficRepository) RegenerateAPIToken(ctx context.Context) (string, error) {
	if r == nil || r.db == nil {
		return "", errors.New("流量仓库未初始化")
	}

	token := uuid.New().String()
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('api_token', ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
	`, token)
	if err != nil {
		return "", fmt.Errorf("重新生成 api token: %w", err)
	}

	return token, nil
}

// 获取是否使用 gRPC 的设置
func (r *TrafficRepository) GetUseGRPC(ctx context.Context) (bool, error) {
	if r == nil || r.db == nil {
		return false, errors.New("流量仓库未初始化")
	}

	var value string
	err := r.db.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key = 'use_grpc'").Scan(&value)
	if err == sql.ErrNoRows {
		return false, nil // 默认不使用 gRPC
	}
	if err != nil {
		return false, fmt.Errorf("获取 use_grpc 设置: %w", err)
	}

	return value == "true", nil
}

// 设置是否使用 gRPC
func (r *TrafficRepository) SetUseGRPC(ctx context.Context, useGRPC bool) error {
	if r == nil || r.db == nil {
		return errors.New("流量仓库未初始化")
	}

	value := "false"
	if useGRPC {
		value = "true"
	}

	_, err := r.db.ExecContext(ctx, `
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('use_grpc', ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
	`, value)
	if err != nil {
		return fmt.Errorf("设置 use_grpc: %w", err)
	}

	return nil
}

// 获取系统设置
func (r *TrafficRepository) GetSystemSetting(ctx context.Context, key string) (string, error) {
	if r == nil || r.db == nil {
		return "", errors.New("traffic repository not initialized")
	}
	var value string
	err := r.db.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key = ?", key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("获取系统设置 %s: %w", key, err)
	}
	return value, nil
}

// 设置系统设置
func (r *TrafficRepository) SetSystemSetting(ctx context.Context, key, value string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO system_settings (key, value, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
	`, key, value)
	if err != nil {
		return fmt.Errorf("设置系统设置 %s: %w", key, err)
	}
	return nil
}

// serverNotifyToleranceKey 上下线通知容忍阈值(秒)在 system_settings 里的 key。
const serverNotifyToleranceKey = "notify_server_tolerance_seconds"

// GetServerNotifyToleranceSeconds 读服务器上下线通知的容忍阈值(秒):离线满该秒数才发下线通知,
// 阈值内又上线则一条都不发(压抖动 + 主控升级重启误报)。未设置→默认 120(开);显式 "0"→0(关闭,即时通知)。
func (r *TrafficRepository) GetServerNotifyToleranceSeconds(ctx context.Context) int {
	const def = 120
	if r == nil || r.db == nil {
		return def
	}
	v, err := r.GetSystemSetting(ctx, serverNotifyToleranceKey)
	if err != nil || strings.TrimSpace(v) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return def
	}
	return n
}

// SetServerNotifyToleranceSeconds 写容忍阈值(秒),<0 归 0。
func (r *TrafficRepository) SetServerNotifyToleranceSeconds(ctx context.Context, seconds int) error {
	if seconds < 0 {
		seconds = 0
	}
	return r.SetSystemSetting(ctx, serverNotifyToleranceKey, strconv.Itoa(seconds))
}

const panelAutoUpdateKey = "auto_update_panel"

func (r *TrafficRepository) getBoolSystemSetting(ctx context.Context, key string, defaultVal bool) (bool, error) {
	if r == nil || r.db == nil {
		return defaultVal, errors.New("traffic repository not initialized")
	}
	v, err := r.GetSystemSetting(ctx, key)
	if err != nil {
		return defaultVal, err
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return defaultVal, nil
	case "0", "false", "off", "no":
		return false, nil
	case "1", "true", "on", "yes":
		return true, nil
	default:
		return defaultVal, nil
	}
}

func (r *TrafficRepository) setBoolSystemSetting(ctx context.Context, key string, enabled bool) error {
	val := "0"
	if enabled {
		val = "1"
	}
	return r.SetSystemSetting(ctx, key, val)
}

// GetPanelAutoUpdateEnabled reports whether automatic panel self-updates are enabled (default true).
func (r *TrafficRepository) GetPanelAutoUpdateEnabled(ctx context.Context) (bool, error) {
	return r.getBoolSystemSetting(ctx, panelAutoUpdateKey, true)
}

// SetPanelAutoUpdateEnabled persists the panel auto-update preference.
func (r *TrafficRepository) SetPanelAutoUpdateEnabled(ctx context.Context, enabled bool) error {
	return r.setBoolSystemSetting(ctx, panelAutoUpdateKey, enabled)
}

const (
	serverRecycleRetentionDaysKey     = "server_recycle_retention_days"
	DefaultServerRecycleRetentionDays = 7
	MaxServerRecycleRetentionDays     = 365
)

// NormalizeServerRecycleRetentionDays clamps retention days to [0, 365] (0 = bypass recycle bin).
func NormalizeServerRecycleRetentionDays(days int) int {
	if days < 0 {
		return 0
	}
	if days > MaxServerRecycleRetentionDays {
		return MaxServerRecycleRetentionDays
	}
	return days
}

// GetServerRecycleRetentionDays reads configured recycle bin retention days (default 7, 0 = disabled).
func (r *TrafficRepository) GetServerRecycleRetentionDays(ctx context.Context) int {
	if r == nil || r.db == nil {
		return DefaultServerRecycleRetentionDays
	}
	v, err := r.GetSystemSetting(ctx, serverRecycleRetentionDaysKey)
	if err != nil || strings.TrimSpace(v) == "" {
		return DefaultServerRecycleRetentionDays
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return DefaultServerRecycleRetentionDays
	}
	return NormalizeServerRecycleRetentionDays(n)
}

// SetServerRecycleRetentionDays persists server recycle bin retention days (0..365).
func (r *TrafficRepository) SetServerRecycleRetentionDays(ctx context.Context, days int) error {
	return r.SetSystemSetting(ctx, serverRecycleRetentionDaysKey, strconv.Itoa(NormalizeServerRecycleRetentionDays(days)))
}

func (r *TrafficRepository) CountRemoteServers(ctx context.Context) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	var count int64
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM remote_servers WHERE deleted_at IS NULL`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count remote servers: %w", err)
	}
	return count, nil
}

func (r *TrafficRepository) CountUsers(ctx context.Context) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	var count int64
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return count, nil
}

// CountUserTemplates / CountUserOverrideScripts / CountUserSubscribeFiles
// 统计某用户创建的资源数量,用于"普通用户配额"校验。created_by/username 空串视为 admin 创建。
func (r *TrafficRepository) CountUserTemplates(ctx context.Context, username string) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM templates WHERE created_by = ?`, username).Scan(&n)
	return n, err
}

func (r *TrafficRepository) CountUserOverrideScripts(ctx context.Context, username string) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM override_scripts WHERE username = ?`, username).Scan(&n)
	return n, err
}

func (r *TrafficRepository) CountUserSubscribeFiles(ctx context.Context, username string) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM subscribe_files WHERE created_by = ?`, username).Scan(&n)
	return n, err
}

func (r *TrafficRepository) CountUserCustomRules(ctx context.Context, username string) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM custom_rules WHERE created_by = ?`, username).Scan(&n)
	return n, err
}
