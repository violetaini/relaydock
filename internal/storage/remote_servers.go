package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
	"github.com/google/uuid"
)

// 返回所有远程服务器。
func (r *TrafficRepository) ListRemoteServers(ctx context.Context) ([]RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `SELECT id, name, token, status, last_heartbeat, COALESCE(ip_address, ''), COALESCE(ip_address_v6, ''), COALESCE(ipv6_enabled, 1), COALESCE(offline_notified, 0), COALESCE(domain, ''),
		boot_time, xray_boot_time, COALESCE(boot_count, 0), COALESCE(xray_boot_count, 0),
		token_expires_at, last_token_refresh,
		COALESCE(connection_mode, 'push'), COALESCE(pull_address, ''), COALESCE(pull_port, 0), COALESCE(pull_token, ''), last_pull_at,
		COALESCE(push_fail_count, 0), last_push_fail, COALESCE(fallback_to_pull, 0), fallback_at,
		COALESCE(current_upload_speed, 0), COALESCE(current_download_speed, 0), speed_updated_at,
		COALESCE(xray_running, 0), COALESCE(xray_version, ''), xray_scanned_at,
		COALESCE(listen_port, 0), COALESCE(traffic_limit, 0), COALESCE(traffic_reset_day, 0),
		COALESCE(agent_token, ''), agent_token_expires_at, last_agent_token_refresh,
		COALESCE(use_443, 0), COALESCE(steal_self, 0), COALESCE(steal_mode, 'tunnel'), COALESCE(nginx_mode, 'managed'),
		COALESCE(site_type, ''), COALESCE(site_value, ''),
		COALESCE(xray_mode, 'external'), COALESCE(install_platform, ''),
		COALESCE(time_offset_seconds, 0),
		COALESCE(traffic_used_offset, 0),
		COALESCE(traffic_stats_mode, 'both'),
		COALESCE(traffic_source, 'xray'),
		COALESCE(country_code, ''),
		COALESCE(system_rx_cycle, 0),
		COALESCE(system_tx_cycle, 0),
		COALESCE(warp_installed, 0),
		COALESCE(ddns_enabled, 0), COALESCE(ddns_provider_id, 0), ddns_last_synced_at, COALESCE(ddns_last_error, ''), COALESCE(ddns_pending, 0),
		last_traffic_reset_at,
		COALESCE(auto_update_agent, 1),
		EXISTS(SELECT 1 FROM federated_servers fs WHERE fs.server_id = remote_servers.id),
		COALESCE((SELECT prefix FROM federated_servers fs WHERE fs.server_id = remote_servers.id), ''),
		created_at, updated_at
		FROM remote_servers WHERE deleted_at IS NULL ORDER BY sort_order ASC, id ASC`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list remote servers: %w", err)
	}
	defer rows.Close()

	var servers []RemoteServer
	for rows.Next() {
		var server RemoteServer
		var lastHeartbeat, tokenExpiresAt, lastTokenRefresh, lastPullAt, lastPushFail, fallbackAt, speedUpdatedAt, xrayScannedAt sql.NullTime
		var bootTime, xrayBootTime sql.NullString
		var agentTokenExpiresAt, lastAgentTokenRefresh sql.NullTime
		var fallbackToPull, xrayRunning, warpInstalledInt int
		var timeOffsetSeconds int64
		var ddnsEnabledInt, ddnsPendingInt int
		var ddnsLastSyncedAt sql.NullTime
		var lastTrafficResetAt sql.NullTime
		var autoUpdateAgentInt int
		if err := rows.Scan(&server.ID, &server.Name, &server.Token, &server.Status, &lastHeartbeat, &server.IPAddress, &server.IPAddressV6, &server.IPv6Enabled, &server.OfflineNotified, &server.Domain,
			&bootTime, &xrayBootTime, &server.BootCount, &server.XrayBootCount,
			&tokenExpiresAt, &lastTokenRefresh,
			&server.ConnectionMode, &server.PullAddress, &server.PullPort, &server.PullToken, &lastPullAt,
			&server.PushFailCount, &lastPushFail, &fallbackToPull, &fallbackAt,
			&server.CurrentUploadSpeed, &server.CurrentDownloadSpeed, &speedUpdatedAt,
			&xrayRunning, &server.XrayVersion, &xrayScannedAt,
			&server.ListenPort, &server.TrafficLimit, &server.TrafficResetDay,
			&server.AgentToken, &agentTokenExpiresAt, &lastAgentTokenRefresh,
			&server.Use443, &server.StealSelf, &server.StealMode, &server.NginxMode,
			&server.SiteType, &server.SiteValue,
			&server.XrayMode, &server.InstallPlatform,
			&timeOffsetSeconds,
			&server.TrafficUsedOffset,
			&server.TrafficStatsMode,
			&server.TrafficSource,
			&server.CountryCode,
			&server.SystemRxCycle,
			&server.SystemTxCycle,
			&warpInstalledInt,
			&ddnsEnabledInt, &server.DDNSProviderID, &ddnsLastSyncedAt, &server.DDNSLastError, &ddnsPendingInt,
			&lastTrafficResetAt,
			&autoUpdateAgentInt,
			&server.IsFederated,
			&server.FederationPrefix,
			&server.CreatedAt, &server.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan remote server: %w", err)
		}
		server.DDNSEnabled = ddnsEnabledInt != 0
		server.DDNSPending = ddnsPendingInt != 0
		if ddnsLastSyncedAt.Valid {
			server.DDNSLastSyncedAt = &ddnsLastSyncedAt.Time
		}
		if lastTrafficResetAt.Valid {
			server.LastTrafficResetAt = &lastTrafficResetAt.Time
		}
		if lastHeartbeat.Valid {
			server.LastHeartbeat = &lastHeartbeat.Time
		}
		server.BootTime = parseNullTimeString(bootTime)
		server.XrayBootTime = parseNullTimeString(xrayBootTime)
		if tokenExpiresAt.Valid {
			server.TokenExpiresAt = &tokenExpiresAt.Time
		}
		if lastTokenRefresh.Valid {
			server.LastTokenRefresh = &lastTokenRefresh.Time
		}
		if lastPullAt.Valid {
			server.LastPullAt = &lastPullAt.Time
		}
		if lastPushFail.Valid {
			server.LastPushFail = &lastPushFail.Time
		}
		if fallbackAt.Valid {
			server.FallbackAt = &fallbackAt.Time
		}
		if speedUpdatedAt.Valid {
			server.SpeedUpdatedAt = &speedUpdatedAt.Time
		}
		if xrayScannedAt.Valid {
			server.XrayScannedAt = &xrayScannedAt.Time
		}
		if agentTokenExpiresAt.Valid {
			server.AgentTokenExpiresAt = &agentTokenExpiresAt.Time
		}
		if lastAgentTokenRefresh.Valid {
			server.LastAgentTokenRefresh = &lastAgentTokenRefresh.Time
		}
		server.FallbackToPull = fallbackToPull != 0
		server.XrayRunning = xrayRunning != 0
		server.WarpInstalled = warpInstalledInt != 0
		server.AutoUpdateAgent = autoUpdateAgentInt != 0
		if timeOffsetSeconds != 0 {
			server.TimeOffsetSeconds = &timeOffsetSeconds
		}
		servers = append(servers, server)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate remote servers: %w", err)
	}

	return servers, nil
}

// 按 ID 返回远程服务器。
func (r *TrafficRepository) GetRemoteServer(ctx context.Context, id int64) (*RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return nil, errors.New("remote server id is required")
	}

	const query = `SELECT id, name, token, status, last_heartbeat, COALESCE(ip_address, ''), COALESCE(ip_address_v6, ''), COALESCE(ipv6_enabled, 1), COALESCE(offline_notified, 0), COALESCE(domain, ''),
		boot_time, xray_boot_time, COALESCE(boot_count, 0), COALESCE(xray_boot_count, 0),
		token_expires_at, last_token_refresh,
		COALESCE(connection_mode, 'push'), COALESCE(pull_address, ''), COALESCE(pull_port, 0), COALESCE(pull_token, ''), last_pull_at,
		COALESCE(listen_port, 0),
		COALESCE(agent_token, ''), agent_token_expires_at, last_agent_token_refresh,
		COALESCE(use_443, 0), COALESCE(steal_self, 0), COALESCE(steal_mode, 'tunnel'), COALESCE(nginx_mode, 'managed'),
		COALESCE(site_type, ''), COALESCE(site_value, ''),
		COALESCE(xray_mode, 'external'), COALESCE(install_platform, ''),
		COALESCE(traffic_limit, 0), COALESCE(traffic_reset_day, 0),
		COALESCE(current_upload_speed, 0), COALESCE(current_download_speed, 0),
		COALESCE(xray_running, 0), COALESCE(xray_version, ''),
		COALESCE(traffic_used_offset, 0),
		COALESCE(traffic_stats_mode, 'both'),
		COALESCE(traffic_source, 'xray'),
		COALESCE(country_code, ''),
		COALESCE(system_rx_cycle, 0),
		COALESCE(system_tx_cycle, 0),
		COALESCE(warp_installed, 0),
		COALESCE(ddns_enabled, 0), COALESCE(ddns_provider_id, 0), ddns_last_synced_at, COALESCE(ddns_last_error, ''), COALESCE(ddns_pending, 0),
		last_traffic_reset_at,
		COALESCE(auto_update_agent, 1),
		created_at, updated_at
		FROM remote_servers WHERE id = ? AND deleted_at IS NULL`

	var server RemoteServer
	var lastHeartbeat, tokenExpiresAt, lastTokenRefresh, lastPullAt sql.NullTime
	var bootTime, xrayBootTime sql.NullString
	var agentTokenExpiresAt, lastAgentTokenRefresh sql.NullTime
	var xrayRunningInt, warpInstalledInt int
	var ddnsEnabledInt, ddnsPendingInt int
	var ddnsLastSyncedAt sql.NullTime
	var lastTrafficResetAt sql.NullTime
	var autoUpdateAgentInt int
	err := r.db.QueryRowContext(ctx, query, id).Scan(&server.ID, &server.Name, &server.Token, &server.Status, &lastHeartbeat, &server.IPAddress, &server.IPAddressV6, &server.IPv6Enabled, &server.OfflineNotified, &server.Domain,
		&bootTime, &xrayBootTime, &server.BootCount, &server.XrayBootCount,
		&tokenExpiresAt, &lastTokenRefresh,
		&server.ConnectionMode, &server.PullAddress, &server.PullPort, &server.PullToken, &lastPullAt,
		&server.ListenPort,
		&server.AgentToken, &agentTokenExpiresAt, &lastAgentTokenRefresh,
		&server.Use443, &server.StealSelf, &server.StealMode, &server.NginxMode,
		&server.SiteType, &server.SiteValue,
		&server.XrayMode, &server.InstallPlatform,
		&server.TrafficLimit, &server.TrafficResetDay,
		&server.CurrentUploadSpeed, &server.CurrentDownloadSpeed,
		&xrayRunningInt, &server.XrayVersion,
		&server.TrafficUsedOffset,
		&server.TrafficStatsMode,
		&server.TrafficSource,
		&server.CountryCode,
		&server.SystemRxCycle,
		&server.SystemTxCycle,
		&warpInstalledInt,
		&ddnsEnabledInt, &server.DDNSProviderID, &ddnsLastSyncedAt, &server.DDNSLastError, &ddnsPendingInt,
		&lastTrafficResetAt,
		&autoUpdateAgentInt,
		&server.CreatedAt, &server.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRemoteServerNotFound
		}
		return nil, fmt.Errorf("get remote server: %w", err)
	}

	server.XrayRunning = xrayRunningInt != 0
	server.WarpInstalled = warpInstalledInt != 0
	server.DDNSEnabled = ddnsEnabledInt != 0
	server.DDNSPending = ddnsPendingInt != 0
	if ddnsLastSyncedAt.Valid {
		server.DDNSLastSyncedAt = &ddnsLastSyncedAt.Time
	}
	if lastTrafficResetAt.Valid {
		server.LastTrafficResetAt = &lastTrafficResetAt.Time
	}
	if lastHeartbeat.Valid {
		server.LastHeartbeat = &lastHeartbeat.Time
	}
	server.BootTime = parseNullTimeString(bootTime)
	server.XrayBootTime = parseNullTimeString(xrayBootTime)
	if tokenExpiresAt.Valid {
		server.TokenExpiresAt = &tokenExpiresAt.Time
	}
	if lastTokenRefresh.Valid {
		server.LastTokenRefresh = &lastTokenRefresh.Time
	}
	if lastPullAt.Valid {
		server.LastPullAt = &lastPullAt.Time
	}
	if agentTokenExpiresAt.Valid {
		server.AgentTokenExpiresAt = &agentTokenExpiresAt.Time
	}
	if lastAgentTokenRefresh.Valid {
		server.LastAgentTokenRefresh = &lastAgentTokenRefresh.Time
	}
	server.AutoUpdateAgent = autoUpdateAgentInt != 0
	return &server, nil
}

// 通过其令牌返回远程服务器。
func (r *TrafficRepository) GetRemoteServerByToken(ctx context.Context, token string) (*RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("remote server token is required")
	}

	const query = `SELECT id, name, token, status, last_heartbeat, COALESCE(ip_address, ''), COALESCE(ip_address_v6, ''), COALESCE(ipv6_enabled, 1), COALESCE(offline_notified, 0), COALESCE(domain, ''),
		boot_time, xray_boot_time, COALESCE(boot_count, 0), COALESCE(xray_boot_count, 0),
		token_expires_at, last_token_refresh,
		COALESCE(connection_mode, 'push'), COALESCE(pull_address, ''), COALESCE(pull_port, 0), COALESCE(pull_token, ''), last_pull_at,
		COALESCE(listen_port, 0),
		COALESCE(agent_token, ''), agent_token_expires_at, last_agent_token_refresh,
		COALESCE(use_443, 0), COALESCE(steal_self, 0), COALESCE(steal_mode, 'tunnel'), COALESCE(nginx_mode, 'managed'),
		COALESCE(site_type, ''), COALESCE(site_value, ''),
		COALESCE(xray_mode, 'external'), COALESCE(install_platform, ''),
		COALESCE(country_code, ''),
		COALESCE(ddns_enabled, 0), COALESCE(ddns_provider_id, 0), ddns_last_synced_at, COALESCE(ddns_last_error, ''), COALESCE(ddns_pending, 0),
		COALESCE(auto_update_agent, 1),
		created_at, updated_at
		FROM remote_servers WHERE token = ? AND deleted_at IS NULL`

	var server RemoteServer
	var lastHeartbeat, tokenExpiresAt, lastTokenRefresh, lastPullAt sql.NullTime
	var bootTime, xrayBootTime sql.NullString
	var agentTokenExpiresAt, lastAgentTokenRefresh sql.NullTime
	var ddnsEnabledInt, ddnsPendingInt int
	var ddnsLastSyncedAt sql.NullTime
	var autoUpdateAgentInt int
	err := r.db.QueryRowContext(ctx, query, token).Scan(&server.ID, &server.Name, &server.Token, &server.Status, &lastHeartbeat, &server.IPAddress, &server.IPAddressV6, &server.IPv6Enabled, &server.OfflineNotified, &server.Domain,
		&bootTime, &xrayBootTime, &server.BootCount, &server.XrayBootCount,
		&tokenExpiresAt, &lastTokenRefresh,
		&server.ConnectionMode, &server.PullAddress, &server.PullPort, &server.PullToken, &lastPullAt,
		&server.ListenPort,
		&server.AgentToken, &agentTokenExpiresAt, &lastAgentTokenRefresh,
		&server.Use443, &server.StealSelf, &server.StealMode, &server.NginxMode,
		&server.SiteType, &server.SiteValue,
		&server.XrayMode, &server.InstallPlatform,
		&server.CountryCode,
		&ddnsEnabledInt, &server.DDNSProviderID, &ddnsLastSyncedAt, &server.DDNSLastError, &ddnsPendingInt,
		&autoUpdateAgentInt,
		&server.CreatedAt, &server.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRemoteServerNotFound
		}
		return nil, fmt.Errorf("get remote server by token: %w", err)
	}

	if lastHeartbeat.Valid {
		server.LastHeartbeat = &lastHeartbeat.Time
	}
	server.BootTime = parseNullTimeString(bootTime)
	server.XrayBootTime = parseNullTimeString(xrayBootTime)
	if tokenExpiresAt.Valid {
		server.TokenExpiresAt = &tokenExpiresAt.Time
	}
	if lastTokenRefresh.Valid {
		server.LastTokenRefresh = &lastTokenRefresh.Time
	}
	if lastPullAt.Valid {
		server.LastPullAt = &lastPullAt.Time
	}
	if agentTokenExpiresAt.Valid {
		server.AgentTokenExpiresAt = &agentTokenExpiresAt.Time
	}
	if lastAgentTokenRefresh.Valid {
		server.LastAgentTokenRefresh = &lastAgentTokenRefresh.Time
	}
	server.AutoUpdateAgent = autoUpdateAgentInt != 0
	server.DDNSEnabled = ddnsEnabledInt != 0
	server.DDNSPending = ddnsPendingInt != 0
	if ddnsLastSyncedAt.Valid {
		server.DDNSLastSyncedAt = &ddnsLastSyncedAt.Time
	}
	return &server, nil
}

// 按名称返回远程服务器。
func (r *TrafficRepository) GetRemoteServerByName(ctx context.Context, name string) (*RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("remote server name is required")
	}

	const query = `SELECT id, name, token, status, last_heartbeat, COALESCE(ip_address, ''), COALESCE(ip_address_v6, ''), COALESCE(ipv6_enabled, 1), COALESCE(offline_notified, 0), COALESCE(domain, ''),
		boot_time, xray_boot_time, COALESCE(boot_count, 0), COALESCE(xray_boot_count, 0),
		token_expires_at, last_token_refresh,
		COALESCE(connection_mode, 'push'), COALESCE(pull_address, ''), COALESCE(pull_port, 0), COALESCE(pull_token, ''), last_pull_at,
		COALESCE(listen_port, 0),
		COALESCE(agent_token, ''), agent_token_expires_at, last_agent_token_refresh,
		COALESCE(use_443, 0), COALESCE(steal_self, 0), COALESCE(steal_mode, 'tunnel'), COALESCE(nginx_mode, 'managed'),
		COALESCE(site_type, ''), COALESCE(site_value, ''),
		COALESCE(xray_mode, 'external'), COALESCE(install_platform, ''),
		COALESCE(country_code, ''),
		COALESCE(ddns_enabled, 0), COALESCE(ddns_provider_id, 0), ddns_last_synced_at, COALESCE(ddns_last_error, ''), COALESCE(ddns_pending, 0),
		COALESCE(auto_update_agent, 1),
		created_at, updated_at
		FROM remote_servers WHERE name = ? AND deleted_at IS NULL`

	var server RemoteServer
	var lastHeartbeat, tokenExpiresAt, lastTokenRefresh, lastPullAt sql.NullTime
	var bootTime, xrayBootTime sql.NullString
	var agentTokenExpiresAt, lastAgentTokenRefresh sql.NullTime
	var ddnsEnabledInt, ddnsPendingInt int
	var ddnsLastSyncedAt sql.NullTime
	var autoUpdateAgentInt int
	err := r.db.QueryRowContext(ctx, query, name).Scan(&server.ID, &server.Name, &server.Token, &server.Status, &lastHeartbeat, &server.IPAddress, &server.IPAddressV6, &server.IPv6Enabled, &server.OfflineNotified, &server.Domain,
		&bootTime, &xrayBootTime, &server.BootCount, &server.XrayBootCount,
		&tokenExpiresAt, &lastTokenRefresh,
		&server.ConnectionMode, &server.PullAddress, &server.PullPort, &server.PullToken, &lastPullAt,
		&server.ListenPort,
		&server.AgentToken, &agentTokenExpiresAt, &lastAgentTokenRefresh,
		&server.Use443, &server.StealSelf, &server.StealMode, &server.NginxMode,
		&server.SiteType, &server.SiteValue,
		&server.XrayMode, &server.InstallPlatform,
		&server.CountryCode,
		&ddnsEnabledInt, &server.DDNSProviderID, &ddnsLastSyncedAt, &server.DDNSLastError, &ddnsPendingInt,
		&autoUpdateAgentInt,
		&server.CreatedAt, &server.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRemoteServerNotFound
		}
		return nil, fmt.Errorf("get remote server by name: %w", err)
	}
	server.DDNSEnabled = ddnsEnabledInt != 0
	server.DDNSPending = ddnsPendingInt != 0
	if ddnsLastSyncedAt.Valid {
		server.DDNSLastSyncedAt = &ddnsLastSyncedAt.Time
	}

	if lastHeartbeat.Valid {
		server.LastHeartbeat = &lastHeartbeat.Time
	}
	server.BootTime = parseNullTimeString(bootTime)
	server.XrayBootTime = parseNullTimeString(xrayBootTime)
	if tokenExpiresAt.Valid {
		server.TokenExpiresAt = &tokenExpiresAt.Time
	}
	if lastTokenRefresh.Valid {
		server.LastTokenRefresh = &lastTokenRefresh.Time
	}
	if lastPullAt.Valid {
		server.LastPullAt = &lastPullAt.Time
	}
	if agentTokenExpiresAt.Valid {
		server.AgentTokenExpiresAt = &agentTokenExpiresAt.Time
	}
	if lastAgentTokenRefresh.Valid {
		server.LastAgentTokenRefresh = &lastAgentTokenRefresh.Time
	}
	server.AutoUpdateAgent = autoUpdateAgentInt != 0
	return &server, nil
}

// 创建一个新的远程服务器。
func (r *TrafficRepository) CreateRemoteServer(ctx context.Context, server *RemoteServer) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if server == nil {
		return errors.New("remote server is required")
	}

	server.Name = strings.TrimSpace(server.Name)
	if server.Name == "" {
		return errors.New("remote server name is required")
	}
	var existingID int64
	var deletedAt sql.NullTime
	if err := r.db.QueryRowContext(ctx, `SELECT id, deleted_at FROM remote_servers WHERE name = ? LIMIT 1`, server.Name).Scan(&existingID, &deletedAt); err == nil {
		if deletedAt.Valid {
			return ErrRemoteServerRecycledExists
		}
		return ErrRemoteServerExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check remote server name: %w", err)
	}

	server.Token = strings.TrimSpace(server.Token)
	if server.Token == "" {
		return errors.New("remote server token is required")
	}

	if server.Status == "" {
		server.Status = RemoteServerStatusPending
	}

	// 设置默认连接模式
	if server.ConnectionMode == "" {
		server.ConnectionMode = ConnectionModePush
	}

	// 将令牌有效期设置为从现在起 7 天
	tokenExpiresAt := time.Now().Add(7 * 24 * time.Hour)

	const stmt = `INSERT INTO remote_servers (name, token, status, ip_address, ip_address_v6, ipv6_enabled, auto_update_agent, domain, token_expires_at, last_token_refresh, connection_mode, listen_port, pull_address, pull_port, pull_token, use_443, steal_self, steal_mode, nginx_mode, site_type, site_value, xray_mode, install_platform, traffic_limit, traffic_used_offset, traffic_reset_day, traffic_stats_mode, traffic_source, ddns_enabled, ddns_provider_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`

	stealMode := server.StealMode
	if stealMode == "" {
		// 历史默认 "tunnel" 改为 "default" — 没显式选 tunnel/fallback 的就是"默认部署模式",
		// 跟 handler 那里的默认保持一致
		stealMode = "default"
	}
	nginxMode := strings.TrimSpace(server.NginxMode)
	if nginxMode != "reuse_existing" {
		nginxMode = "managed"
	}
	xrayMode := strings.TrimSpace(server.XrayMode)
	if xrayMode != "external" && xrayMode != XrayModeProbe {
		xrayMode = "embedded"
	}
	statsMode := strings.TrimSpace(server.TrafficStatsMode)
	if statsMode != "upload" && statsMode != "download" {
		statsMode = "both"
	}
	trafficSource := strings.TrimSpace(server.TrafficSource)
	if trafficSource != "system" {
		trafficSource = "xray"
	}
	if xrayMode == XrayModeProbe {
		server.ConnectionMode = ConnectionModeWebSocket
		server.ListenPort = 0
		server.StealSelf, server.Use443 = false, false
		server.DDNSEnabled = false
		if !server.UsesPortableAgent() {
			server.AutoUpdateAgent = false
		}
		trafficSource = "system"
	}
	ddnsEnabledInt := 0
	if server.DDNSEnabled {
		ddnsEnabledInt = 1
	}
	autoUpdateVal := 1
	if !server.AutoUpdateAgent {
		autoUpdateVal = 0
	}
	result, err := r.db.ExecContext(ctx, stmt, server.Name, server.Token, server.Status, server.IPAddress, server.IPAddressV6, server.IPv6Enabled, autoUpdateVal, server.Domain, tokenExpiresAt, server.ConnectionMode, server.ListenPort, server.PullAddress, server.PullPort, server.PullToken, server.Use443, server.StealSelf, stealMode, nginxMode, server.SiteType, server.SiteValue, xrayMode, server.InstallPlatform, server.TrafficLimit, server.TrafficUsedOffset, server.TrafficResetDay, statsMode, trafficSource, ddnsEnabledInt, server.DDNSProviderID)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrRemoteServerExists
		}
		return fmt.Errorf("create remote server: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("get last insert id: %w", err)
	}

	server.ID = id
	server.TokenExpiresAt = &tokenExpiresAt
	if !server.IsFederated {
		_ = r.AttachDefaultMonitoringPingTasks(ctx, id)
	}
	return nil
}

// HeartbeatUpdate 包含用于更新远程服务器心跳的数据。
type HeartbeatUpdate struct {
	Token             string
	IPAddress         string
	IPAddressV6       string // dual-stack v6,可空(老 agent 不发)
	BootTime          *time.Time
	XrayBootTime      *time.Time
	ListenPort        int
	TimeOffsetSeconds *int64
}

// HeartbeatResult 包含心跳更新的结果，包括重新启动检测。
type HeartbeatResult struct {
	ServerID           int64
	ServerName         string
	PreviousStatus     string
	RelayDockRestarted bool
	XrayRestarted      bool
	BootCount          int
	XrayBootCount      int
	TokenExpiresSoon   bool
	TokenExpiresAt     *time.Time
	// IPChanged:本次心跳让 ip_address 或 ip_address_v6 字段发生变化。调用方据此触发 RefreshNodesServerAddress
	// 同步已存在节点的 clash_config.server,避免小鸡换 IP 后旧节点配置还是旧 IP。
	IPChanged bool
	// Server:UPDATE 后的最新 RemoteServer(IP/PullAddress 已应用 update)。
	// IPChanged=true 时非 nil;调用方拿它喂给 chooseClashServerHost 算最新的 effective host。
	Server *RemoteServer
}

// UpdateRemoteServerWarpInstalled 单独同步 warp_installed 字段(auth/heartbeat 上报后调)。
// 跟主 heartbeat UPDATE 分开是为了不破坏 UpdateRemoteServerHeartbeat 签名,所有老调用方继续工作。
// 老 agent 不上报 warp_installed → handler 不调本方法 → db 保留旧值(默认 0 / 上次值)。
func (r *TrafficRepository) UpdateRemoteServerWarpInstalled(ctx context.Context, token string, installed bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("remote server token is required")
	}
	installedInt := 0
	if installed {
		installedInt = 1
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE remote_servers SET warp_installed = ?, updated_at = CURRENT_TIMESTAMP WHERE token = ? AND deleted_at IS NULL`,
		installedInt, token)
	return err
}

// 更新远程服务器的检测信号和状态。
// ipAddressV6 为空时保留 db 现有值(老 agent 兼容)。
// 返回 (ipChanged, latestServer, err):IP 漂移时 ipChanged=true + latestServer 是 UPDATE 后状态,
// 调用方据此触发 RefreshNodesServerAddress 同步节点 clash_config.server。
func (r *TrafficRepository) UpdateRemoteServerHeartbeat(ctx context.Context, token string, ipAddress string, ipAddressV6 string) (bool, *RemoteServer, error) {
	if r == nil || r.db == nil {
		return false, nil, errors.New("traffic repository not initialized")
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return false, nil, errors.New("remote server token is required")
	}

	// 拿 UPDATE 前的 server 状态,用于 IP 漂移检测
	server, err := r.GetRemoteServerByToken(ctx, token)
	if err != nil {
		return false, nil, err
	}

	// 空 ipAddress / ipAddressV6 都不覆盖 db 旧值 — 老 agent + v4-only / v6-only 网络抖动场景下,
	// agent 端 detectPublicIPv4 偶发失败上报空字段时,保留上次正确的 v4/v6 值,避免 master 反向连接断链。
	const stmt = `UPDATE remote_servers SET
		status = ?,
		last_heartbeat = CURRENT_TIMESTAMP,
		ip_address = COALESCE(NULLIF(?, ''), ip_address),
		ip_address_v6 = COALESCE(NULLIF(?, ''), ip_address_v6),
		ipv6_enabled = CASE WHEN COALESCE(NULLIF(?, ''), ip_address_v6, '') != '' THEN 1 ELSE ipv6_enabled END,
		offline_since = NULL,
		offline_notified = 0,
		updated_at = CURRENT_TIMESTAMP
		WHERE token = ? AND deleted_at IS NULL`

	res, err := r.db.ExecContext(ctx, stmt, RemoteServerStatusConnected, ipAddress, ipAddressV6, ipAddressV6, token)
	if err != nil {
		return false, nil, fmt.Errorf("update remote server heartbeat: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return false, nil, fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return false, nil, ErrRemoteServerNotFound
	}

	v4Changed := ipAddress != "" && ipAddress != server.IPAddress
	v6Changed := ipAddressV6 != "" && ipAddressV6 != server.IPAddressV6
	if v4Changed || v6Changed {
		latest := *server
		if v4Changed {
			latest.IPAddress = ipAddress
		}
		if v6Changed {
			latest.IPAddressV6 = ipAddressV6
		}
		return true, &latest, nil
	}
	return false, nil, nil
}

// MarkRemoteServerOfflineByID 立即把指定服务器标记为离线(不等 60s 心跳超时)。
// 返回 (prevStatus, name, ip, err);如果 prev == connected 才算"真的下线",调用方据此决定要不要发通知。
// 用途:WS 断开时立刻下推下线状态(不然要等 traffic collector 下一轮才检测,可能 60s+)。
func (r *TrafficRepository) MarkRemoteServerOfflineByID(ctx context.Context, serverID int64) (string, string, string, error) {
	if r == nil || r.db == nil {
		return "", "", "", errors.New("traffic repository not initialized")
	}
	var prevStatus, name, ip string
	checkStmt := `SELECT name, status, COALESCE(ip_address, '') FROM remote_servers WHERE id = ? AND deleted_at IS NULL`
	if err := r.db.QueryRowContext(ctx, checkStmt, serverID).Scan(&name, &prevStatus, &ip); err != nil {
		return "", "", "", fmt.Errorf("check server status: %w", err)
	}
	if prevStatus != RemoteServerStatusConnected {
		// 已经不是 connected 就不动 — 避免重复发下线通知(比如已经被 collector 标过了)
		return prevStatus, name, ip, nil
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE remote_servers SET status = ?, offline_since = CURRENT_TIMESTAMP, offline_notified = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = ? AND deleted_at IS NULL`,
		RemoteServerStatusOffline, serverID, RemoteServerStatusConnected,
	)
	if err != nil {
		return prevStatus, name, ip, fmt.Errorf("mark server offline: %w", err)
	}
	return prevStatus, name, ip, nil
}

// UpdateRemoteServerLastActivity 通过服务器 ID 更新 last_heartbeat。
// 当收到流量数据时会调用此方法，从而无需单独的心跳。
// 返回 (prevStatus, serverName, ipAddress, prevOfflineNotified, err);调用方比对 prev 决定要不要发上线通知
// (容忍阈值下:只有 prevOfflineNotified=1,即下线通知已发过,恢复时才补发上线通知)。
func (r *TrafficRepository) UpdateRemoteServerLastActivity(ctx context.Context, serverID int64) (string, string, string, bool, error) {
	if r == nil || r.db == nil {
		return "", "", "", false, errors.New("traffic repository not initialized")
	}

	// 首先检查当前状态以记录状态更改
	var currentStatus, serverName, ipAddress string
	var prevOfflineNotified bool
	checkStmt := `SELECT name, status, COALESCE(ip_address, ''), COALESCE(offline_notified, 0) FROM remote_servers WHERE id = ? AND deleted_at IS NULL`
	if err := r.db.QueryRowContext(ctx, checkStmt, serverID).Scan(&serverName, &currentStatus, &ipAddress, &prevOfflineNotified); err == nil {
		if currentStatus == RemoteServerStatusOffline {
			log.Printf("[Online Detection] Server %s (ID=%d) status changing: OFFLINE -> CONNECTED (received traffic data)",
				serverName, serverID)
		}
	}

	const stmt = `UPDATE remote_servers SET status = ?, last_heartbeat = CURRENT_TIMESTAMP, offline_since = NULL, offline_notified = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`

	_, err := r.db.ExecContext(ctx, stmt, RemoteServerStatusConnected, serverID)
	if err != nil {
		return currentStatus, serverName, ipAddress, prevOfflineNotified, fmt.Errorf("update remote server last activity: %w", err)
	}

	return currentStatus, serverName, ipAddress, prevOfflineNotified, nil
}

// UpdateRemoteServerHeartbeatWithRestart 通过重新启动检测来更新心跳。
// 返回 HeartbeatResult 指示 RelayDock Agent 或 Xray 是否已重新启动。
func (r *TrafficRepository) UpdateRemoteServerHeartbeatWithRestart(ctx context.Context, update HeartbeatUpdate) (*HeartbeatResult, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	token := strings.TrimSpace(update.Token)
	if token == "" {
		return nil, errors.New("remote server token is required")
	}

	// 获取当前服务器状态
	server, err := r.GetRemoteServerByToken(ctx, token)
	if err != nil {
		return nil, err
	}
	reportedListenPort := update.ListenPort
	if !IsValidRemoteManagementListenPort(reportedListenPort) {
		return nil, fmt.Errorf("invalid Agent listen port %d", reportedListenPort)
	}
	effectiveListenPort := server.ListenPort
	if effectiveListenPort <= 0 {
		effectiveListenPort = reportedListenPort
	} else if reportedListenPort > 0 && reportedListenPort != effectiveListenPort {
		return nil, fmt.Errorf("%w: reported %d, provisioned %d", ErrRemoteListenPortMismatch, reportedListenPort, effectiveListenPort)
	}

	result := &HeartbeatResult{
		ServerID:       server.ID,
		ServerName:     server.Name,
		PreviousStatus: server.Status,
		BootCount:      server.BootCount,
		XrayBootCount:  server.XrayBootCount,
	}

	// 检测 RelayDock Agent 重启。
	if update.BootTime != nil {
		if server.BootTime != nil && !update.BootTime.Equal(*server.BootTime) {
			result.RelayDockRestarted = true
			result.BootCount++
		}
	}

	// 检测 X 射线重启
	if update.XrayBootTime != nil {
		if server.XrayBootTime != nil && !update.XrayBootTime.Equal(*server.XrayBootTime) {
			result.XrayRestarted = true
			result.XrayBootCount++
		}
	}

	// 检查令牌过期（如果在 24 小时内过期则发出警告）
	if server.TokenExpiresAt != nil {
		result.TokenExpiresAt = server.TokenExpiresAt
		if time.Until(*server.TokenExpiresAt) < 24*time.Hour {
			result.TokenExpiresSoon = true
		}
	}

	// 确定 pull_address：如果为空或与旧 ip_​​address 相同，则与 ip_address 同步
	pullAddress := server.PullAddress
	if pullAddress == "" || pullAddress == server.IPAddress {
		pullAddress = update.IPAddress
	}

	// 更新服务器记录。ip_address / ip_address_v6 都用 COALESCE(NULLIF(?, ''), 旧值):
	// agent 字段为空(detect 失败 / 老 agent 不发) → 保留 db 旧值,不覆盖。
	// 防止 agent 端 detectPublicIPv4 偶发失败(空字段)导致 db 里上一次正确的 v4 被清空。
	const stmt = `UPDATE remote_servers SET
		status = ?,
		last_heartbeat = CURRENT_TIMESTAMP,
		ip_address = COALESCE(NULLIF(?, ''), ip_address),
		ip_address_v6 = COALESCE(NULLIF(?, ''), ip_address_v6),
		ipv6_enabled = CASE WHEN COALESCE(NULLIF(?, ''), ip_address_v6, '') != '' THEN 1 ELSE ipv6_enabled END,
		boot_time = ?,
		xray_boot_time = ?,
		boot_count = ?,
		xray_boot_count = ?,
		listen_port = ?,
		pull_address = ?,
		time_offset_seconds = ?,
		offline_since = NULL,
		offline_notified = 0,
		updated_at = CURRENT_TIMESTAMP
		WHERE token = ? AND deleted_at IS NULL`

	_, err = r.db.ExecContext(ctx, stmt,
		RemoteServerStatusConnected,
		update.IPAddress,
		update.IPAddressV6,
		update.IPAddressV6,
		update.BootTime,
		update.XrayBootTime,
		result.BootCount,
		result.XrayBootCount,
		effectiveListenPort,
		pullAddress,
		update.TimeOffsetSeconds,
		token)
	if err != nil {
		return nil, fmt.Errorf("update remote server heartbeat: %w", err)
	}

	// 检测 IP 漂移并把 UPDATE 后的最新 server 塞进 result,
	// 由 handler 层据此触发 RefreshNodesServerAddress 同步已存在节点的 clash_config.server。
	// COALESCE(NULLIF) 模式下:update.IP 为空时 DB 不动 → 视为「未变化」;非空且跟旧值不同才算「漂移」
	v4Changed := update.IPAddress != "" && update.IPAddress != server.IPAddress
	v6Changed := update.IPAddressV6 != "" && update.IPAddressV6 != server.IPAddressV6
	if v4Changed || v6Changed {
		latest := *server
		if v4Changed {
			latest.IPAddress = update.IPAddress
		}
		if v6Changed {
			latest.IPAddressV6 = update.IPAddressV6
		}
		latest.ListenPort = effectiveListenPort
		latest.PullAddress = pullAddress
		result.IPChanged = true
		result.Server = &latest
	}

	return result, nil
}

// RefreshRemoteServerToken 为远程服务器生成新令牌。
// 如果成功则返回新令牌。
func (r *TrafficRepository) RefreshRemoteServerToken(ctx context.Context, oldToken string) (string, *time.Time, error) {
	if r == nil || r.db == nil {
		return "", nil, errors.New("traffic repository not initialized")
	}

	oldToken = strings.TrimSpace(oldToken)
	if oldToken == "" {
		return "", nil, errors.New("remote server token is required")
	}

	// 验证旧令牌是否存在并检查是否允许刷新
	server, err := r.GetRemoteServerByToken(ctx, oldToken)
	if err != nil {
		return "", nil, err
	}

	// 检查token是否可以刷新（必须是过期24小时内或者已经过期）
	if server.TokenExpiresAt != nil {
		timeUntilExpiry := time.Until(*server.TokenExpiresAt)
		if timeUntilExpiry > 24*time.Hour {
			return "", nil, errors.New("token can only be refreshed within 24 hours of expiration")
		}
	}

	// 生成新令牌
	newToken := uuid.New().String()
	newExpiresAt := time.Now().Add(7 * 24 * time.Hour)

	const stmt = `UPDATE remote_servers SET
		token = ?,
		token_expires_at = ?,
		last_token_refresh = CURRENT_TIMESTAMP,
		updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, newToken, newExpiresAt, server.ID)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return "", nil, errors.New("failed to generate unique token, please try again")
		}
		return "", nil, fmt.Errorf("refresh remote server token: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return "", nil, fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return "", nil, ErrRemoteServerNotFound
	}

	return newToken, &newExpiresAt, nil
}

// ResetServerToken 强制重置服务器令牌（代理用于推送到服务器）。
// 无论令牌是否过期，管理员都可以随时调用它。
func (r *TrafficRepository) ResetServerToken(ctx context.Context, serverID int64) (string, *time.Time, error) {
	if r == nil || r.db == nil {
		return "", nil, errors.New("traffic repository not initialized")
	}

	if serverID <= 0 {
		return "", nil, errors.New("remote server id is required")
	}

	// 生成新令牌
	newToken := uuid.New().String()
	newExpiresAt := time.Now().Add(7 * 24 * time.Hour)

	const stmt = `UPDATE remote_servers SET
		token = ?,
		token_expires_at = ?,
		last_token_refresh = CURRENT_TIMESTAMP,
		updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, newToken, newExpiresAt, serverID)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return "", nil, errors.New("failed to generate unique token, please try again")
		}
		return "", nil, fmt.Errorf("reset server token: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return "", nil, fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return "", nil, ErrRemoteServerNotFound
	}

	return newToken, &newExpiresAt, nil
}

// ResetAgentToken 强制重置代理令牌（服务器使用该令牌从代理中提取）。
// 管理员可以随时调用此功能。
func (r *TrafficRepository) ResetAgentToken(ctx context.Context, serverID int64) (string, *time.Time, error) {
	if r == nil || r.db == nil {
		return "", nil, errors.New("traffic repository not initialized")
	}

	if serverID <= 0 {
		return "", nil, errors.New("remote server id is required")
	}

	// 生成新令牌
	newToken := uuid.New().String()
	newExpiresAt := time.Now().Add(7 * 24 * time.Hour)

	const stmt = `UPDATE remote_servers SET
		agent_token = ?,
		agent_token_expires_at = ?,
		last_agent_token_refresh = CURRENT_TIMESTAMP,
		updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, newToken, newExpiresAt, serverID)
	if err != nil {
		return "", nil, fmt.Errorf("reset agent token: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return "", nil, fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return "", nil, ErrRemoteServerNotFound
	}

	return newToken, &newExpiresAt, nil
}

// 强制重置服务器令牌和代理令牌。
func (r *TrafficRepository) ResetAllTokens(ctx context.Context, serverID int64) (serverToken string, serverTokenExpiresAt *time.Time, agentToken string, agentTokenExpiresAt *time.Time, err error) {
	if r == nil || r.db == nil {
		return "", nil, "", nil, errors.New("traffic repository not initialized")
	}

	if serverID <= 0 {
		return "", nil, "", nil, errors.New("remote server id is required")
	}

	// 生成新的代币
	newServerToken := uuid.New().String()
	newAgentToken := uuid.New().String()
	newExpiresAt := time.Now().Add(7 * 24 * time.Hour)

	const stmt = `UPDATE remote_servers SET
		token = ?,
		token_expires_at = ?,
		last_token_refresh = CURRENT_TIMESTAMP,
		agent_token = ?,
		agent_token_expires_at = ?,
		last_agent_token_refresh = CURRENT_TIMESTAMP,
		updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, newServerToken, newExpiresAt, newAgentToken, newExpiresAt, serverID)
	if err != nil {
		return "", nil, "", nil, fmt.Errorf("reset all tokens: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return "", nil, "", nil, fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return "", nil, "", nil, ErrRemoteServerNotFound
	}

	return newServerToken, &newExpiresAt, newAgentToken, &newExpiresAt, nil
}

// 更新远程服务器的配置（连接模式、拉取设置等）。
func (r *TrafficRepository) UpdateRemoteServerConfig(ctx context.Context, id int64, connectionMode, pullAddress string, pullPort int, pullToken string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return errors.New("remote server id is required")
	}

	// 验证连接模式 — push/pull/websocket/auto 都合法。
	// 漏 "auto" 历史 bug:add server 路径写入 connection_mode='auto',update 时这里
	// 报"invalid connection mode",handler 吞错只 log → 前端看到 success 实际 pull_address 没更新。
	if connectionMode != "" && connectionMode != ConnectionModePush && connectionMode != ConnectionModePull && connectionMode != ConnectionModeWebSocket && connectionMode != ConnectionModeAuto {
		return errors.New("invalid connection mode")
	}

	const stmt = `UPDATE remote_servers SET connection_mode = ?, pull_address = ?, pull_port = ?, pull_token = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, connectionMode, pullAddress, pullPort, pullToken, id)
	if err != nil {
		return fmt.Errorf("update remote server config: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return ErrRemoteServerNotFound
	}

	return nil
}

// 更新远程服务器的上次拉取时间戳。
func (r *TrafficRepository) UpdateRemoteServerLastPull(ctx context.Context, id int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return errors.New("remote server id is required")
	}

	const stmt = `UPDATE remote_servers SET last_pull_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, id)
	if err != nil {
		return fmt.Errorf("update remote server last pull: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return ErrRemoteServerNotFound
	}

	return nil
}

// 更新远程服务器的实时速度。
func (r *TrafficRepository) UpdateRemoteServerSpeed(ctx context.Context, id int64, uploadSpeed, downloadSpeed int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return errors.New("remote server id is required")
	}

	const stmt = `UPDATE remote_servers SET current_upload_speed = ?, current_download_speed = ?, speed_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, uploadSpeed, downloadSpeed, id)
	if err != nil {
		return fmt.Errorf("update remote server speed: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return ErrRemoteServerNotFound
	}

	return nil
}

// 通过令牌更新远程服务器的实时速度。
func (r *TrafficRepository) UpdateRemoteServerSpeedByToken(ctx context.Context, token string, uploadSpeed, downloadSpeed int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if token == "" {
		return errors.New("token is required")
	}

	const stmt = `UPDATE remote_servers SET current_upload_speed = ?, current_download_speed = ?, speed_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE token = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, uploadSpeed, downloadSpeed, token)
	if err != nil {
		return fmt.Errorf("update remote server speed by token: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return ErrRemoteServerNotFound
	}

	return nil
}

// 在扫描后更新 X 射线状态。
// UpdateRemoteServerXrayStatus 更新 xray 运行状态,并返回更新前的 xray_running 值,
// 供调用方比对变化(主控会在状态翻转时发 TG 通知)。
func (r *TrafficRepository) UpdateRemoteServerXrayStatus(ctx context.Context, id int64, running bool, version string) (prevRunning bool, err error) {
	if r == nil || r.db == nil {
		return false, errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return false, errors.New("remote server id is required")
	}

	// 先读旧值用于判断状态翻转
	var prev int
	if scanErr := r.db.QueryRowContext(ctx, `SELECT COALESCE(xray_running, 0) FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, id).Scan(&prev); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return false, ErrRemoteServerNotFound
		}
		return false, fmt.Errorf("read prev xray status: %w", scanErr)
	}

	runningVal := 0
	if running {
		runningVal = 1
	}

	const stmt = `UPDATE remote_servers SET xray_running = ?, xray_version = ?, xray_scanned_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`

	result, execErr := r.db.ExecContext(ctx, stmt, runningVal, version, id)
	if execErr != nil {
		return false, fmt.Errorf("update remote server xray status: %w", execErr)
	}

	affected, rErr := result.RowsAffected()
	if rErr != nil {
		return false, fmt.Errorf("get rows affected: %w", rErr)
	}

	if affected == 0 {
		return false, ErrRemoteServerNotFound
	}
	log.Printf("[Remote Server] Updated Xray status for server ID=%d: running=%v, version=%s", id, running, version)
	return prev != 0, nil
}

// UpdateRemoteServerListenPort updates the provisioned Agent port for initial
// migration/setup helpers. Runtime edits must reinstall the remote server.
func (r *TrafficRepository) UpdateRemoteServerListenPort(ctx context.Context, id int64, port int) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}
	if !IsValidRemoteManagementListenPort(port) {
		return errors.New("listen_port out of range")
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE remote_servers SET listen_port = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, port, id)
	if err != nil {
		return fmt.Errorf("update remote server listen_port: %w", err)
	}
	return nil
}

// UpdateRemoteServerXrayMode 仅更新 xray_mode 字段(联邦同步用,不动 name/domain 等)。mode 非 embedded/external 视为空,跳过。
func (r *TrafficRepository) UpdateRemoteServerXrayMode(ctx context.Context, id int64, mode string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}
	if mode != "embedded" && mode != "external" {
		return nil
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE remote_servers SET xray_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, mode, id)
	if err != nil {
		return fmt.Errorf("update remote server xray_mode: %w", err)
	}
	return nil
}

func (r *TrafficRepository) RemoteServerXrayBootstrapPending(ctx context.Context, id int64) (bool, error) {
	if r == nil || r.db == nil {
		return false, errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return false, errors.New("remote server id is required")
	}
	var pending int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(xray_bootstrap_pending, 0) FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, id,
	).Scan(&pending); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrRemoteServerNotFound
		}
		return false, fmt.Errorf("read remote server Xray bootstrap state: %w", err)
	}
	return pending != 0, nil
}

func (r *TrafficRepository) SetRemoteServerXrayBootstrapPending(ctx context.Context, id int64, pending bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}
	value := 0
	if pending {
		value = 1
	}
	result, err := r.db.ExecContext(ctx,
		`UPDATE remote_servers SET xray_bootstrap_pending = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, value, id)
	if err != nil {
		return fmt.Errorf("update remote server Xray bootstrap state: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read remote server Xray bootstrap update result: %w", err)
	}
	if affected != 1 {
		return ErrRemoteServerNotFound
	}
	return nil
}

// IncrementRemoteServerPushFailCount 增加推送失败计数并记录时间。
// 如果失败计数超过阈值，它将触发回退到拉模式。
func (r *TrafficRepository) IncrementRemoteServerPushFailCount(ctx context.Context, id int64, failThreshold int) (bool, error) {
	if r == nil || r.db == nil {
		return false, errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return false, errors.New("remote server id is required")
	}

	// 首先，增加失败计数
	const updateStmt = `UPDATE remote_servers SET
		push_fail_count = push_fail_count + 1,
		last_push_fail = CURRENT_TIMESTAMP,
		updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`

	if _, err := r.db.ExecContext(ctx, updateStmt, id); err != nil {
		return false, fmt.Errorf("increment push fail count: %w", err)
	}

	// 检查我们是否应该后退
	var failCount int
	var fallbackToPull bool
	const selectStmt = `SELECT push_fail_count, fallback_to_pull FROM remote_servers WHERE id = ? AND deleted_at IS NULL`
	if err := r.db.QueryRowContext(ctx, selectStmt, id).Scan(&failCount, &fallbackToPull); err != nil {
		return false, fmt.Errorf("get push fail count: %w", err)
	}

	// 如果已经处于后备模式，则返回 true
	if fallbackToPull {
		return true, nil
	}

	// 检查阈值并在超出时触发回退
	if failCount >= failThreshold {
		const fallbackStmt = `UPDATE remote_servers SET
			fallback_to_pull = 1,
			fallback_at = CURRENT_TIMESTAMP,
			updated_at = CURRENT_TIMESTAMP
			WHERE id = ? AND deleted_at IS NULL`
		if _, err := r.db.ExecContext(ctx, fallbackStmt, id); err != nil {
			return false, fmt.Errorf("set fallback to pull: %w", err)
		}
		return true, nil
	}

	return false, nil
}

// 在推送成功时重置推送失败计数。
func (r *TrafficRepository) ResetRemoteServerPushFailCount(ctx context.Context, id int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return errors.New("remote server id is required")
	}

	const stmt = `UPDATE remote_servers SET
		push_fail_count = 0,
		fallback_to_pull = 0,
		fallback_at = NULL,
		updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`

	_, err := r.db.ExecContext(ctx, stmt, id)
	if err != nil {
		return fmt.Errorf("reset push fail count: %w", err)
	}

	return nil
}

// 根据连接模式和回退状态确定远程服务器是否应使用拉模式。
func (r *TrafficRepository) ShouldUsePullMode(server RemoteServer) bool {
	if server.UsesPortableAgent() {
		return false
	}
	// 显式拉模式
	if server.ConnectionMode == ConnectionModePull {
		return true
	}
	// 触发回退的自动模式
	if server.ConnectionMode == ConnectionModeAuto && server.FallbackToPull {
		return true
	}
	// 默认推送/Websocket 模式，触发回退
	if server.FallbackToPull && server.PullAddress != "" && server.PullPort > 0 {
		return true
	}
	return false
}
