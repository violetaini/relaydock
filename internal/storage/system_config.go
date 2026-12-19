package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// GetSystemConfig 检索全局系统配置。
// 如果该行不存在，则返回空的 SystemConfig（迁移后不应发生）。
func (r *TrafficRepository) GetSystemConfig(ctx context.Context) (SystemConfig, error) {
	const query = `
SELECT proxy_groups_source_url, client_compatibility_mode, COALESCE(enable_short_link, 1),
       COALESCE(speed_collect_interval, 3), COALESCE(traffic_collect_interval, 60),
       COALESCE(traffic_check_interval, 120), COALESCE(heartbeat_interval, 30),
       COALESCE(agent_log_enabled, 0),
       COALESCE(notify_enabled, 0), COALESCE(telegram_bot_token, ''), COALESCE(telegram_chat_id, ''),
       COALESCE(notify_login, 0), COALESCE(notify_subscribe_fetch, 0), COALESCE(notify_daily_traffic, 0),
       COALESCE(notify_server_offline, 0), COALESCE(notify_server_online, 0), COALESCE(notify_traffic_threshold, 0),
       COALESCE(notify_daily_traffic_time, '08:00'), COALESCE(notify_traffic_threshold_percent, 80),
       COALESCE(enable_override_scripts, 0),
       COALESCE(subscription_output_format, 'yaml'),
       COALESCE(silent_mode, 0), COALESCE(silent_mode_timeout, 15),
       COALESCE(enable_management_features, 1), COALESCE(default_template_filename, ''),
		COALESCE(enable_root_short_links, 0),
       COALESCE(node_name_multiplier_prefix_enabled, 0),
       COALESCE(node_name_multiplier_left, '「'),
       COALESCE(node_name_multiplier_right, '」'),
       COALESCE(notify_traffic_threshold_80, 0),
       COALESCE(notify_over_limit, 0),
       COALESCE(notify_package_expiring, 0),
       COALESCE(notify_package_expiring_days, 3),
       COALESCE(notify_package_expired, 0),
       COALESCE(notify_user_registered, 0),
       COALESCE(notify_telegram_bound, 0),
       COALESCE(notify_cert_result, 0),
       COALESCE(notify_agent_long_offline, 0),
       COALESCE(notify_agent_long_offline_minutes, 30),
       COALESCE(notify_device_limit_exceeded, 0)
FROM system_config
WHERE id = 1
`

	var cfg SystemConfig
	var compatibilityMode, enableShortLink, agentLogEnabled int
	var notifyEnabled, notifyLogin, notifySubFetch, notifyDailyTraffic int
	var notifyServerOffline, notifyServerOnline, notifyTrafficThreshold int
	var enableOverrideScripts, silentMode, silentModeTimeout int
	var enableManagementFeatures, enableRootShortLinks int
	var nodeNameMultPrefixEnabled int
	var notifyTH80, notifyOverLimit, notifyPkgExpiring, notifyPkgExpired int
	var notifyUserReg, notifyTGBound, notifyCert, notifyAgentLO, notifyDeviceLimit int
	err := r.db.QueryRowContext(ctx, query).Scan(
		&cfg.ProxyGroupsSourceURL, &compatibilityMode, &enableShortLink,
		&cfg.SpeedCollectInterval, &cfg.TrafficCollectInterval,
		&cfg.TrafficCheckInterval, &cfg.HeartbeatInterval,
		&agentLogEnabled,
		&notifyEnabled, &cfg.TelegramBotToken, &cfg.TelegramChatID,
		&notifyLogin, &notifySubFetch, &notifyDailyTraffic,
		&notifyServerOffline, &notifyServerOnline, &notifyTrafficThreshold,
		&cfg.NotifyDailyTrafficTime, &cfg.NotifyTrafficThresholdPercent,
		&enableOverrideScripts,
		&cfg.SubscriptionOutputFormat,
		&silentMode, &silentModeTimeout,
		&enableManagementFeatures, &cfg.DefaultTemplateFilename,
		&enableRootShortLinks,
		&nodeNameMultPrefixEnabled, &cfg.NodeNameMultiplierLeft, &cfg.NodeNameMultiplierRight,
		&notifyTH80, &notifyOverLimit, &notifyPkgExpiring, &cfg.NotifyPackageExpiringDays,
		&notifyPkgExpired, &notifyUserReg, &notifyTGBound, &notifyCert, &notifyAgentLO,
		&cfg.NotifyAgentLongOfflineMinutes, &notifyDeviceLimit,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SystemConfig{EnableShortLink: true, SpeedCollectInterval: 3, TrafficCollectInterval: 60, TrafficCheckInterval: 120, HeartbeatInterval: 30, NotifyDailyTrafficTime: "08:00", NotifyTrafficThresholdPercent: 80, SubscriptionOutputFormat: "yaml", SilentModeTimeout: 15, EnableManagementFeatures: true}, nil
		}
		return SystemConfig{}, fmt.Errorf("query system config: %w", err)
	}

	cfg.ClientCompatibilityMode = compatibilityMode != 0
	cfg.EnableShortLink = enableShortLink != 0
	cfg.AgentLogEnabled = agentLogEnabled != 0
	cfg.NotifyEnabled = notifyEnabled != 0
	cfg.NotifyLogin = notifyLogin != 0
	cfg.NotifySubscribeFetch = notifySubFetch != 0
	cfg.NotifyDailyTraffic = notifyDailyTraffic != 0
	cfg.NotifyServerOffline = notifyServerOffline != 0
	cfg.NotifyServerOnline = notifyServerOnline != 0
	cfg.NotifyTrafficThreshold = notifyTrafficThreshold != 0
	cfg.EnableOverrideScripts = enableOverrideScripts != 0
	if cfg.SubscriptionOutputFormat == "" {
		cfg.SubscriptionOutputFormat = "yaml"
	}
	cfg.SilentMode = silentMode != 0
	cfg.SilentModeTimeout = silentModeTimeout
	if cfg.SilentModeTimeout <= 0 {
		cfg.SilentModeTimeout = 15
	}
	cfg.EnableManagementFeatures = enableManagementFeatures != 0
	cfg.EnableRootShortLinks = enableRootShortLinks != 0
	cfg.NodeNameMultiplierPrefixEnabled = nodeNameMultPrefixEnabled != 0
	cfg.NotifyTrafficThreshold80 = notifyTH80 != 0
	cfg.NotifyOverLimit = notifyOverLimit != 0
	cfg.NotifyPackageExpiring = notifyPkgExpiring != 0
	cfg.NotifyPackageExpired = notifyPkgExpired != 0
	cfg.NotifyUserRegistered = notifyUserReg != 0
	cfg.NotifyTelegramBound = notifyTGBound != 0
	cfg.NotifyCertResult = notifyCert != 0
	cfg.NotifyAgentLongOffline = notifyAgentLO != 0
	cfg.NotifyDeviceLimitExceeded = notifyDeviceLimit != 0
	if cfg.NotifyPackageExpiringDays <= 0 {
		cfg.NotifyPackageExpiringDays = 3
	}
	if cfg.NotifyAgentLongOfflineMinutes <= 0 {
		cfg.NotifyAgentLongOfflineMinutes = 30
	}
	return cfg, nil
}

// UpdateSystemConfig 更新全局系统配置。
// 如果单例行不存在则创建它（防御性）。
func (r *TrafficRepository) UpdateSystemConfig(ctx context.Context, cfg SystemConfig) error {
	const updateStmt = `
UPDATE system_config
SET proxy_groups_source_url = ?,
    client_compatibility_mode = ?,
    enable_short_link = ?,
    speed_collect_interval = ?,
    traffic_collect_interval = ?,
    traffic_check_interval = ?,
    heartbeat_interval = ?,
    agent_log_enabled = ?,
    notify_enabled = ?,
    telegram_bot_token = ?,
    telegram_chat_id = ?,
    notify_login = ?,
    notify_subscribe_fetch = ?,
    notify_daily_traffic = ?,
    notify_server_offline = ?,
    notify_server_online = ?,
    notify_traffic_threshold = ?,
    notify_daily_traffic_time = ?,
    notify_traffic_threshold_percent = ?,
    enable_override_scripts = ?,
    subscription_output_format = ?,
    silent_mode = ?,
    silent_mode_timeout = ?,
    enable_management_features = ?,
    default_template_filename = ?,
    enable_root_short_links = ?,
    node_name_multiplier_prefix_enabled = ?,
    node_name_multiplier_left = ?,
    node_name_multiplier_right = ?,
    notify_traffic_threshold_80 = ?,
    notify_over_limit = ?,
    notify_package_expiring = ?,
    notify_package_expiring_days = ?,
    notify_package_expired = ?,
    notify_user_registered = ?,
    notify_telegram_bound = ?,
    notify_cert_result = ?,
    notify_agent_long_offline = ?,
    notify_agent_long_offline_minutes = ?,
    notify_device_limit_exceeded = ?,
    updated_at = CURRENT_TIMESTAMP
WHERE id = 1
`

	compatibilityMode := 0
	if cfg.ClientCompatibilityMode {
		compatibilityMode = 1
	}
	enableShortLink := 0
	if cfg.EnableShortLink {
		enableShortLink = 1
	}
	agentLogEnabled := 0
	if cfg.AgentLogEnabled {
		agentLogEnabled = 1
	}

	boolToInt := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}

	silentModeTimeout := cfg.SilentModeTimeout
	if silentModeTimeout <= 0 {
		silentModeTimeout = 15
	}

	// 仅接受 yaml / json 二值,其他兜底 yaml(避免老配置 / 入参错乱触发 CHECK 或后端误判)
	subOutFmt := cfg.SubscriptionOutputFormat
	if subOutFmt != "json" {
		subOutFmt = "yaml"
	}

	// 默认分隔符兜底(老配置可能 nil/空)
	nnmLeft := cfg.NodeNameMultiplierLeft
	if nnmLeft == "" {
		nnmLeft = "「"
	}
	nnmRight := cfg.NodeNameMultiplierRight
	if nnmRight == "" {
		nnmRight = "」"
	}

	// Phase 2 默认值兜底:0 表示用户从未设过,落库时给个合理初值
	pkgExpiringDays := cfg.NotifyPackageExpiringDays
	if pkgExpiringDays <= 0 {
		pkgExpiringDays = 3
	}
	agentLOMinutes := cfg.NotifyAgentLongOfflineMinutes
	if agentLOMinutes <= 0 {
		agentLOMinutes = 30
	}

	result, err := r.db.ExecContext(ctx, updateStmt, cfg.ProxyGroupsSourceURL, compatibilityMode, enableShortLink,
		cfg.SpeedCollectInterval, cfg.TrafficCollectInterval, cfg.TrafficCheckInterval, cfg.HeartbeatInterval,
		agentLogEnabled,
		boolToInt(cfg.NotifyEnabled), cfg.TelegramBotToken, cfg.TelegramChatID,
		boolToInt(cfg.NotifyLogin), boolToInt(cfg.NotifySubscribeFetch), boolToInt(cfg.NotifyDailyTraffic),
		boolToInt(cfg.NotifyServerOffline), boolToInt(cfg.NotifyServerOnline), boolToInt(cfg.NotifyTrafficThreshold),
		cfg.NotifyDailyTrafficTime, cfg.NotifyTrafficThresholdPercent,
		boolToInt(cfg.EnableOverrideScripts),
		subOutFmt,
		boolToInt(cfg.SilentMode), silentModeTimeout,
		boolToInt(cfg.EnableManagementFeatures), cfg.DefaultTemplateFilename,
		boolToInt(cfg.EnableRootShortLinks),
		boolToInt(cfg.NodeNameMultiplierPrefixEnabled), nnmLeft, nnmRight,
		boolToInt(cfg.NotifyTrafficThreshold80), boolToInt(cfg.NotifyOverLimit),
		boolToInt(cfg.NotifyPackageExpiring), pkgExpiringDays,
		boolToInt(cfg.NotifyPackageExpired), boolToInt(cfg.NotifyUserRegistered),
		boolToInt(cfg.NotifyTelegramBound), boolToInt(cfg.NotifyCertResult),
		boolToInt(cfg.NotifyAgentLongOffline), agentLOMinutes,
		boolToInt(cfg.NotifyDeviceLimitExceeded))
	if err != nil {
		return fmt.Errorf("update system config: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		const insertStmt = `
INSERT INTO system_config (id, proxy_groups_source_url, client_compatibility_mode, enable_short_link,
    speed_collect_interval, traffic_collect_interval, traffic_check_interval, heartbeat_interval, agent_log_enabled,
    notify_enabled, telegram_bot_token, telegram_chat_id, notify_login, notify_subscribe_fetch,
    notify_daily_traffic, notify_server_offline, notify_server_online, notify_traffic_threshold,
    notify_daily_traffic_time, notify_traffic_threshold_percent, enable_override_scripts,
    subscription_output_format,
    silent_mode, silent_mode_timeout, enable_management_features, default_template_filename, enable_root_short_links,
    node_name_multiplier_prefix_enabled, node_name_multiplier_left, node_name_multiplier_right,
    notify_traffic_threshold_80, notify_over_limit, notify_package_expiring, notify_package_expiring_days,
    notify_package_expired, notify_user_registered, notify_telegram_bound, notify_cert_result,
    notify_agent_long_offline, notify_agent_long_offline_minutes, notify_device_limit_exceeded)
VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
		if _, err := r.db.ExecContext(ctx, insertStmt, cfg.ProxyGroupsSourceURL, compatibilityMode, enableShortLink,
			cfg.SpeedCollectInterval, cfg.TrafficCollectInterval, cfg.TrafficCheckInterval, cfg.HeartbeatInterval, agentLogEnabled,
			boolToInt(cfg.NotifyEnabled), cfg.TelegramBotToken, cfg.TelegramChatID,
			boolToInt(cfg.NotifyLogin), boolToInt(cfg.NotifySubscribeFetch), boolToInt(cfg.NotifyDailyTraffic),
			boolToInt(cfg.NotifyServerOffline), boolToInt(cfg.NotifyServerOnline), boolToInt(cfg.NotifyTrafficThreshold),
			cfg.NotifyDailyTrafficTime, cfg.NotifyTrafficThresholdPercent,
			boolToInt(cfg.EnableOverrideScripts),
			subOutFmt,
			boolToInt(cfg.SilentMode), silentModeTimeout,
			boolToInt(cfg.EnableManagementFeatures), cfg.DefaultTemplateFilename,
			boolToInt(cfg.EnableRootShortLinks),
			boolToInt(cfg.NodeNameMultiplierPrefixEnabled), nnmLeft, nnmRight,
			boolToInt(cfg.NotifyTrafficThreshold80), boolToInt(cfg.NotifyOverLimit),
			boolToInt(cfg.NotifyPackageExpiring), pkgExpiringDays,
			boolToInt(cfg.NotifyPackageExpired), boolToInt(cfg.NotifyUserRegistered),
			boolToInt(cfg.NotifyTelegramBound), boolToInt(cfg.NotifyCertResult),
			boolToInt(cfg.NotifyAgentLongOffline), agentLOMinutes,
			boolToInt(cfg.NotifyDeviceLimitExceeded)); err != nil {
			return fmt.Errorf("insert system config: %w", err)
		}
	}

	return nil
}
