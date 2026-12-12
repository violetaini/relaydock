package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"time"
)

// RecycledRemoteServer describes a soft-deleted server kept in the recycle bin
// along with its preserved node/inbound/traffic summary.
type RecycledRemoteServer struct {
	RemoteServer
	TrafficUsed     int64 `json:"traffic_used"`
	NodesCount      int64 `json:"nodes_count"`
	InboundsCount   int64 `json:"inbounds_count"`
	HasXraySnapshot bool  `json:"has_xray_snapshot"`
}

// ListRecycledRemoteServerSets returns lookup sets for all servers currently in
// the recycle bin (by both ID and Name) so delivery/visibility/reconciler paths
// can hide recycled servers without mutating nodes.enabled triggers.
func (r *TrafficRepository) ListRecycledRemoteServerSets(ctx context.Context) (map[int64]bool, map[string]bool, error) {
	ids := make(map[int64]bool)
	names := make(map[string]bool)
	if r == nil || r.db == nil {
		return ids, names, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id, name FROM remote_servers WHERE deleted_at IS NOT NULL`)
	if err != nil {
		return nil, nil, fmt.Errorf("list recycled remote server sets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, nil, err
		}
		ids[id] = true
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			names[trimmed] = true
		}
	}
	return ids, names, rows.Err()
}

// IsRemoteServerRecycled reports whether serverID exists and is currently in
// the recycle bin.
func (r *TrafficRepository) IsRemoteServerRecycled(ctx context.Context, serverID int64) (bool, error) {
	if r == nil || r.db == nil || serverID <= 0 {
		return false, nil
	}
	var recycled int
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM remote_servers WHERE id = ? AND deleted_at IS NOT NULL)`, serverID).Scan(&recycled); err != nil {
		return false, fmt.Errorf("check recycled server: %w", err)
	}
	return recycled != 0, nil
}

// CountRecycledRemoteServers returns the number of servers currently in the recycle bin.
func (r *TrafficRepository) CountRecycledRemoteServers(ctx context.Context) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	var count int64
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM remote_servers WHERE deleted_at IS NOT NULL`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count recycled remote servers: %w", err)
	}
	return count, nil
}

// ListRecycledRemoteServers returns all servers currently in the recycle bin,
// ordered newest deletion first.
func (r *TrafficRepository) ListRecycledRemoteServers(ctx context.Context) ([]RecycledRemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	const query = `SELECT id, name, token, status, last_heartbeat, COALESCE(ip_address, ''), COALESCE(ip_address_v6, ''), COALESCE(ipv6_enabled, 1), COALESCE(offline_notified, 0), COALESCE(domain, ''),
		boot_time, xray_boot_time, COALESCE(boot_count, 0), COALESCE(xray_boot_count, 0),
		token_expires_at, last_token_refresh,
		COALESCE(connection_mode, 'push'), COALESCE(pull_address, ''), COALESCE(pull_port, 0), COALESCE(pull_token, ''), last_pull_at,
		COALESCE(listen_port, 0), COALESCE(traffic_limit, 0), COALESCE(traffic_reset_day, 0),
		COALESCE(agent_token, ''), agent_token_expires_at, last_agent_token_refresh,
		COALESCE(use_443, 0), COALESCE(steal_self, 0), COALESCE(steal_mode, 'tunnel'), COALESCE(nginx_mode, 'managed'),
		COALESCE(site_type, ''), COALESCE(site_value, ''),
		COALESCE(xray_mode, 'external'), COALESCE(install_platform, ''),
		COALESCE(traffic_used_offset, 0),
		COALESCE(traffic_stats_mode, 'both'),
		COALESCE(traffic_source, 'xray'),
		COALESCE(country_code, ''),
		COALESCE(system_rx_cycle, 0),
		COALESCE(system_tx_cycle, 0),
		COALESCE(ddns_enabled, 0), COALESCE(ddns_provider_id, 0), ddns_last_synced_at, COALESCE(ddns_last_error, ''), COALESCE(ddns_pending, 0),
		last_traffic_reset_at,
		COALESCE(auto_update_agent, 1),
		deleted_at, purge_after, COALESCE(delete_reason, ''),
		created_at, updated_at,
		(SELECT COUNT(1) FROM nodes n WHERE n.original_server = remote_servers.name),
		(SELECT COUNT(1) FROM user_inbound_configs c WHERE c.server_id = remote_servers.id),
		EXISTS(SELECT 1 FROM server_xray_config_snapshots s WHERE s.server_id = remote_servers.id)
		FROM remote_servers
		WHERE deleted_at IS NOT NULL
		ORDER BY deleted_at DESC, id DESC`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list recycled remote servers: %w", err)
	}
	defer rows.Close()

	var result []RecycledRemoteServer
	for rows.Next() {
		var item RecycledRemoteServer
		var lastHeartbeat, tokenExpiresAt, lastTokenRefresh, lastPullAt sql.NullTime
		var agentTokenExpiresAt, lastAgentTokenRefresh, ddnsLastSyncedAt, lastTrafficResetAt sql.NullTime
		var deletedAt, purgeAfter sql.NullTime
		var bootTime, xrayBootTime sql.NullString
		var ddnsEnabledInt, ddnsPendingInt, autoUpdateAgentInt, hasSnapshotInt int

		if err := rows.Scan(
			&item.ID, &item.Name, &item.Token, &item.Status, &lastHeartbeat, &item.IPAddress, &item.IPAddressV6, &item.IPv6Enabled, &item.OfflineNotified, &item.Domain,
			&bootTime, &xrayBootTime, &item.BootCount, &item.XrayBootCount,
			&tokenExpiresAt, &lastTokenRefresh,
			&item.ConnectionMode, &item.PullAddress, &item.PullPort, &item.PullToken, &lastPullAt,
			&item.ListenPort, &item.TrafficLimit, &item.TrafficResetDay,
			&item.AgentToken, &agentTokenExpiresAt, &lastAgentTokenRefresh,
			&item.Use443, &item.StealSelf, &item.StealMode, &item.NginxMode,
			&item.SiteType, &item.SiteValue,
			&item.XrayMode, &item.InstallPlatform,
			&item.TrafficUsedOffset,
			&item.TrafficStatsMode,
			&item.TrafficSource,
			&item.CountryCode,
			&item.SystemRxCycle,
			&item.SystemTxCycle,
			&ddnsEnabledInt, &item.DDNSProviderID, &ddnsLastSyncedAt, &item.DDNSLastError, &ddnsPendingInt,
			&lastTrafficResetAt,
			&autoUpdateAgentInt,
			&deletedAt, &purgeAfter, &item.DeleteReason,
			&item.CreatedAt, &item.UpdatedAt,
			&item.NodesCount, &item.InboundsCount, &hasSnapshotInt,
		); err != nil {
			return nil, fmt.Errorf("scan recycled remote server: %w", err)
		}
		item.DDNSEnabled = ddnsEnabledInt != 0
		item.DDNSPending = ddnsPendingInt != 0
		item.AutoUpdateAgent = autoUpdateAgentInt != 0
		item.HasXraySnapshot = hasSnapshotInt != 0
		if lastHeartbeat.Valid {
			item.LastHeartbeat = &lastHeartbeat.Time
		}
		item.BootTime = parseNullTimeString(bootTime)
		item.XrayBootTime = parseNullTimeString(xrayBootTime)
		if tokenExpiresAt.Valid {
			item.TokenExpiresAt = &tokenExpiresAt.Time
		}
		if lastTokenRefresh.Valid {
			item.LastTokenRefresh = &lastTokenRefresh.Time
		}
		if lastPullAt.Valid {
			item.LastPullAt = &lastPullAt.Time
		}
		if agentTokenExpiresAt.Valid {
			item.AgentTokenExpiresAt = &agentTokenExpiresAt.Time
		}
		if lastAgentTokenRefresh.Valid {
			item.LastAgentTokenRefresh = &lastAgentTokenRefresh.Time
		}
		if ddnsLastSyncedAt.Valid {
			item.DDNSLastSyncedAt = &ddnsLastSyncedAt.Time
		}
		if lastTrafficResetAt.Valid {
			item.LastTrafficResetAt = &lastTrafficResetAt.Time
		}
		if deletedAt.Valid {
			item.DeletedAt = &deletedAt.Time
		}
		if purgeAfter.Valid {
			item.PurgeAfter = &purgeAfter.Time
		}
		used, err := r.GetServerTrafficUsed(ctx, item.ID)
		if err == nil {
			used += item.TrafficUsedOffset
			if used < 0 {
				used = 0
			}
			item.TrafficUsed = used
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// GetRecycledRemoteServer loads one soft-deleted server record.
func (r *TrafficRepository) GetRecycledRemoteServer(ctx context.Context, id int64) (*RemoteServer, error) {
	items, err := r.ListRecycledRemoteServers(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			srv := items[i].RemoteServer
			return &srv, nil
		}
	}
	var active int
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM remote_servers WHERE id = ? AND deleted_at IS NULL)`, id).Scan(&active); err == nil && active != 0 {
		return nil, ErrRemoteServerNotRecycled
	}
	return nil, ErrRemoteServerNotFound
}

// RecycleRemoteServer moves an owned server into the recycle bin for
// retentionDays without deleting its nodes, credentials, Xray snapshots, grants,
// or traffic/billing history.
func (r *TrafficRepository) RecycleRemoteServer(ctx context.Context, id int64, reason string, retentionDays int) (*RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return nil, errors.New("remote server id is required")
	}
	retentionDays = NormalizeServerRecycleRetentionDays(retentionDays)
	if retentionDays <= 0 {
		return nil, errors.New("recycle retention days must be positive")
	}
	leasedCtx, release, err := r.AcquireRemoteServerMutationLease(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = leasedCtx

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin recycle-server tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := validateRemoteServerDeletion(ctx, tx, id, false); err != nil {
		return nil, err
	}
	var federated int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM federated_servers WHERE server_id = ?)`, id).Scan(&federated); err != nil {
		return nil, fmt.Errorf("check federated ownership: %w", err)
	}
	if federated != 0 {
		return nil, errors.New("federated server cannot be recycled")
	}

	now := time.Now().UTC()
	purgeAfter := now.Add(time.Duration(retentionDays) * 24 * time.Hour)

	if _, err := tx.ExecContext(ctx, `DELETE FROM remote_server_deletion_tasks WHERE server_id = ?`, id); err != nil {
		return nil, fmt.Errorf("clear deletion task on recycle: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE remote_servers SET
			deleted_at = ?,
			purge_after = ?,
			delete_reason = ?,
			status = ?,
			offline_since = NULL,
			offline_notified = 0,
			current_upload_speed = 0,
			current_download_speed = 0,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`,
		now, purgeAfter, strings.TrimSpace(reason), RemoteServerStatusOffline, id)
	if err != nil {
		return nil, fmt.Errorf("recycle remote server: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, ErrRemoteServerNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recycle-server tx: %w", err)
	}
	return r.GetRecycledRemoteServer(ctx, id)
}

// RestoreRecycledRemoteServer restores a soft-deleted server in-place and resets
// incremental counter baselines while preserving cumulative traffic & billing.
func (r *TrafficRepository) RestoreRecycledRemoteServer(ctx context.Context, id int64) (*RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return nil, errors.New("remote server id is required")
	}
	leasedCtx, release, err := r.AcquireRemoteServerMutationLease(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = leasedCtx

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin restore-server tx: %w", err)
	}
	defer tx.Rollback()

	var name string
	var deletedAt sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT name, deleted_at FROM remote_servers WHERE id = ?`, id).Scan(&name, &deletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRemoteServerNotFound
		}
		return nil, fmt.Errorf("lookup recycled server: %w", err)
	}
	if !deletedAt.Valid {
		return nil, ErrRemoteServerNotRecycled
	}
	var conflictID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM remote_servers WHERE name = ? AND id != ? LIMIT 1`, name, id).Scan(&conflictID); err == nil {
		return nil, ErrRemoteServerExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("check restore name conflict: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE remote_servers SET
			deleted_at = NULL,
			purge_after = NULL,
			delete_reason = '',
			status = ?,
			offline_since = NULL,
			offline_notified = 0,
			boot_time = NULL,
			xray_boot_time = NULL,
			system_last_seen_rx = 0,
			system_last_seen_tx = 0,
			system_boot_time_unix = 0,
			current_upload_speed = 0,
			current_download_speed = 0,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NOT NULL`, RemoteServerStatusOffline, id)
	if err != nil {
		return nil, fmt.Errorf("restore remote server: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, ErrRemoteServerNotRecycled
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_email_traffic SET last_uplink = 0, last_downlink = 0 WHERE server_id = ?`, id); err != nil {
		return nil, fmt.Errorf("reset user email traffic delta baseline: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE node_traffic SET last_uplink = 0, last_downlink = 0 WHERE server_id = ?`, id); err != nil {
		return nil, fmt.Errorf("reset node traffic delta baseline: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM remote_server_deletion_tasks WHERE server_id = ?`, id); err != nil {
		return nil, fmt.Errorf("clear deletion tasks on restore: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM remote_server_installations WHERE server_id = ?`, id); err != nil {
		return nil, fmt.Errorf("clear installation tombstones on restore: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit restore-server tx: %w", err)
	}
	return r.GetRemoteServer(ctx, id)
}

// AdoptReplacementIntoRecycledServer binds the Agent connection credentials and
// network endpoints of a newly created/reinstalled target server onto the
// recycled server row, removes the temporary target shell row, and restores the
// original server ID along with all preserved nodes, users, snapshots, and traffic.
func (r *TrafficRepository) AdoptReplacementIntoRecycledServer(ctx context.Context, archivedID, targetID int64) (*RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if archivedID <= 0 || targetID <= 0 {
		return nil, errors.New("archived_id and target_server_id are required")
	}
	if archivedID == targetID {
		return nil, errors.New("archived_id and target_server_id must differ")
	}

	orderedIDs := []int64{archivedID, targetID}
	sort.Slice(orderedIDs, func(i, j int) bool { return orderedIDs[i] < orderedIDs[j] })
	leaseCtx := ctx
	var releases []func()
	for _, id := range orderedIDs {
		nextCtx, release, err := r.AcquireRemoteServerMutationLease(leaseCtx, id)
		if err != nil {
			for i := len(releases) - 1; i >= 0; i-- {
				releases[i]()
			}
			return nil, err
		}
		leaseCtx = nextCtx
		releases = append(releases, release)
	}
	defer func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}()
	ctx = leaseCtx

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin adopt-server tx: %w", err)
	}
	defer tx.Rollback()

	var archivedDeletedAt sql.NullTime
	var archivedName, archivedDomain, archivedPullAddress, archivedCountryCode string
	if err := tx.QueryRowContext(ctx, `
		SELECT deleted_at, name, COALESCE(domain, ''), COALESCE(pull_address, ''), COALESCE(country_code, '')
		FROM remote_servers WHERE id = ?`, archivedID).Scan(
		&archivedDeletedAt, &archivedName, &archivedDomain, &archivedPullAddress, &archivedCountryCode,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRemoteServerNotFound
		}
		return nil, fmt.Errorf("load recycled server: %w", err)
	}
	if !archivedDeletedAt.Valid {
		return nil, ErrRemoteServerNotRecycled
	}

	targetName, err := validateRemoteServerDeletion(ctx, tx, targetID, false)
	if err != nil {
		return nil, fmt.Errorf("replacement server cannot be adopted: %w", err)
	}
	var targetFederated int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM federated_servers WHERE server_id = ?)`, targetID).Scan(&targetFederated); err != nil {
		return nil, fmt.Errorf("check replacement server federation: %w", err)
	}
	if targetFederated != 0 {
		return nil, errors.New("federated server cannot be used as replacement target")
	}

	var (
		tToken, tStatus, tIP, tIPV6, tDomain, tConnMode, tPullAddr, tPullToken string
		tAgentToken, tStealMode, tNginxMode, tSiteType, tSiteValue             string
		tXrayMode, tInstallPlatform, tCountryCode, tXrayVersion                string
		tLastHeartbeat, tTokenExp, tLastTokenRefresh, tLastPull                sql.NullTime
		tLastPushFail, tFallbackAt, tSpeedUpdated, tXrayScanned                sql.NullTime
		tAgentTokenExp, tLastAgentRefresh                                      sql.NullTime
		tBootTime, tXrayBootTime                                               sql.NullString
		tIPv6Enabled, tBootCount, tXrayBootCount, tPullPort, tPushFailCount    int
		tFallbackToPull, tListenPort, tUse443, tStealSelf, tXrayRunning        int
		tWarpInstalled, tAutoUpdateAgent                                       int
		tUploadSpeed, tDownloadSpeed                                           int64
		tTimeOffset                                                            sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx, `
		SELECT token, status, last_heartbeat, COALESCE(ip_address, ''), COALESCE(ip_address_v6, ''), COALESCE(ipv6_enabled, 1), COALESCE(domain, ''),
			boot_time, xray_boot_time, COALESCE(boot_count, 0), COALESCE(xray_boot_count, 0),
			token_expires_at, last_token_refresh,
			COALESCE(connection_mode, 'push'), COALESCE(pull_address, ''), COALESCE(pull_port, 0), COALESCE(pull_token, ''), last_pull_at,
			COALESCE(push_fail_count, 0), last_push_fail, COALESCE(fallback_to_pull, 0), fallback_at,
			COALESCE(current_upload_speed, 0), COALESCE(current_download_speed, 0), speed_updated_at,
			COALESCE(xray_running, 0), COALESCE(xray_version, ''), xray_scanned_at,
			COALESCE(listen_port, 0),
			COALESCE(agent_token, ''), agent_token_expires_at, last_agent_token_refresh,
			COALESCE(use_443, 0), COALESCE(steal_self, 0), COALESCE(steal_mode, 'default'), COALESCE(nginx_mode, 'managed'),
			COALESCE(site_type, ''), COALESCE(site_value, ''),
			COALESCE(xray_mode, 'embedded'), COALESCE(install_platform, ''),
			time_offset_seconds, COALESCE(country_code, ''), COALESCE(warp_installed, 0), COALESCE(auto_update_agent, 1)
		FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, targetID).Scan(
		&tToken, &tStatus, &tLastHeartbeat, &tIP, &tIPV6, &tIPv6Enabled, &tDomain,
		&tBootTime, &tXrayBootTime, &tBootCount, &tXrayBootCount,
		&tTokenExp, &tLastTokenRefresh,
		&tConnMode, &tPullAddr, &tPullPort, &tPullToken, &tLastPull,
		&tPushFailCount, &tLastPushFail, &tFallbackToPull, &tFallbackAt,
		&tUploadSpeed, &tDownloadSpeed, &tSpeedUpdated,
		&tXrayRunning, &tXrayVersion, &tXrayScanned,
		&tListenPort,
		&tAgentToken, &tAgentTokenExp, &tLastAgentRefresh,
		&tUse443, &tStealSelf, &tStealMode, &tNginxMode,
		&tSiteType, &tSiteValue,
		&tXrayMode, &tInstallPlatform,
		&tTimeOffset, &tCountryCode, &tWarpInstalled, &tAutoUpdateAgent,
	); err != nil {
		return nil, fmt.Errorf("read replacement server state: %w", err)
	}

	var targetGuardSecret string
	_ = tx.QueryRowContext(ctx, `SELECT secret FROM remote_server_guard_secrets WHERE server_id = ?`, targetID).Scan(&targetGuardSecret)

	// Delete target shell row first so UNIQUE(token) is immediately freed.
	if err := deleteServerRelatedRowsTx(ctx, tx, targetID, targetName); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM remote_servers WHERE id = ?`, targetID); err != nil {
		return nil, fmt.Errorf("delete replacement server shell: %w", err)
	}

	effectiveDomain := strings.TrimSpace(tDomain)
	if effectiveDomain == "" {
		effectiveDomain = archivedDomain
	}
	effectivePullAddr := strings.TrimSpace(tPullAddr)
	if effectivePullAddr == "" {
		if trimmedArchivedPull := strings.TrimSpace(archivedPullAddress); trimmedArchivedPull != "" && net.ParseIP(trimmedArchivedPull) == nil {
			effectivePullAddr = trimmedArchivedPull
		} else if strings.TrimSpace(tIP) != "" {
			effectivePullAddr = strings.TrimSpace(tIP)
		} else {
			effectivePullAddr = archivedPullAddress
		}
	}
	effectiveCountry := strings.TrimSpace(tCountryCode)
	if effectiveCountry == "" {
		effectiveCountry = archivedCountryCode
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE remote_servers SET
			deleted_at = NULL,
			purge_after = NULL,
			delete_reason = '',
			token = ?,
			status = ?,
			last_heartbeat = ?,
			ip_address = ?,
			ip_address_v6 = ?,
			ipv6_enabled = ?,
			domain = ?,
			boot_time = ?,
			xray_boot_time = ?,
			boot_count = ?,
			xray_boot_count = ?,
			token_expires_at = ?,
			last_token_refresh = ?,
			connection_mode = ?,
			pull_address = ?,
			pull_port = ?,
			pull_token = ?,
			last_pull_at = ?,
			push_fail_count = ?,
			last_push_fail = ?,
			fallback_to_pull = ?,
			fallback_at = ?,
			current_upload_speed = ?,
			current_download_speed = ?,
			speed_updated_at = ?,
			xray_running = ?,
			xray_version = ?,
			xray_scanned_at = ?,
			listen_port = ?,
			agent_token = ?,
			agent_token_expires_at = ?,
			last_agent_token_refresh = ?,
			use_443 = ?,
			steal_self = ?,
			steal_mode = ?,
			nginx_mode = ?,
			site_type = ?,
			site_value = ?,
			xray_mode = ?,
			install_platform = ?,
			time_offset_seconds = ?,
			country_code = ?,
			warp_installed = ?,
			auto_update_agent = ?,
			offline_since = NULL,
			offline_notified = 0,
			system_last_seen_rx = 0,
			system_last_seen_tx = 0,
			system_boot_time_unix = 0,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NOT NULL`,
		tToken, tStatus, tLastHeartbeat, tIP, tIPV6, tIPv6Enabled, effectiveDomain,
		tBootTime, tXrayBootTime, tBootCount, tXrayBootCount,
		tTokenExp, tLastTokenRefresh,
		tConnMode, effectivePullAddr, tPullPort, tPullToken, tLastPull,
		tPushFailCount, tLastPushFail, tFallbackToPull, tFallbackAt,
		tUploadSpeed, tDownloadSpeed, tSpeedUpdated,
		tXrayRunning, tXrayVersion, tXrayScanned,
		tListenPort,
		tAgentToken, tAgentTokenExp, tLastAgentRefresh,
		tUse443, tStealSelf, tStealMode, tNginxMode,
		tSiteType, tSiteValue,
		tXrayMode, tInstallPlatform,
		tTimeOffset, effectiveCountry, tWarpInstalled, tAutoUpdateAgent,
		archivedID,
	)
	if err != nil {
		return nil, fmt.Errorf("update adopted recycled server: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, ErrRemoteServerNotRecycled
	}
	if strings.TrimSpace(targetGuardSecret) != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO remote_server_guard_secrets (server_id, secret)
			VALUES (?, ?)
			ON CONFLICT(server_id) DO UPDATE SET secret = excluded.secret`, archivedID, targetGuardSecret); err != nil {
			return nil, fmt.Errorf("adopt replacement guard secret: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_email_traffic SET last_uplink = 0, last_downlink = 0 WHERE server_id = ?`, archivedID); err != nil {
		return nil, fmt.Errorf("reset user email traffic baseline on adopt: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE node_traffic SET last_uplink = 0, last_downlink = 0 WHERE server_id = ?`, archivedID); err != nil {
		return nil, fmt.Errorf("reset node traffic baseline on adopt: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM remote_server_deletion_tasks WHERE server_id = ?`, archivedID); err != nil {
		return nil, fmt.Errorf("clear deletion task on adopt: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM remote_server_installations WHERE server_id = ?`, archivedID); err != nil {
		return nil, fmt.Errorf("clear installation tombstones on adopt: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit adopt-server tx: %w", err)
	}
	_ = archivedName
	return r.GetRemoteServer(ctx, archivedID)
}

func deleteServerRelatedRowsTx(ctx context.Context, tx *sql.Tx, serverID int64, serverName string) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM user_subaccounts WHERE routed_node_id IN (SELECT id FROM nodes WHERE original_server = ?)`, serverName); err != nil {
		return fmt.Errorf("delete user_subaccounts: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM speed_test_results WHERE node_id IN (SELECT id FROM nodes WHERE original_server = ?)`, serverName); err != nil {
		return fmt.Errorf("delete speed_test_results: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_node_selection_usage WHERE selection_id IN (
		SELECT id FROM user_node_selections WHERE
		grant_id IN (SELECT id FROM user_server_grants WHERE server_id = ?)
		OR offer_id IN (SELECT id FROM self_service_node_offers WHERE server_id = ?)
	)`, serverID, serverID); err != nil {
		return fmt.Errorf("delete user_node_selection_usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_node_selections WHERE
		grant_id IN (SELECT id FROM user_server_grants WHERE server_id = ?)
		OR offer_id IN (SELECT id FROM self_service_node_offers WHERE server_id = ?)`, serverID, serverID); err != nil {
		return fmt.Errorf("delete user_node_selections: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_inbound_configs WHERE id IN (
		SELECT g.credential_config_id FROM user_node_grants g
		JOIN nodes n ON n.id = g.node_id
		JOIN user_inbound_access_sources s ON s.id = g.access_source_id
		WHERE COALESCE(n.original_server, '') = ?
		  AND s.source_type = 'direct'
		  AND s.desired_state = 'inactive'
		  AND s.observed_state = 'inactive'
		  AND s.applied_generation = s.generation
		  AND g.credential_config_id IS NOT NULL
	)`, serverName); err != nil {
		return fmt.Errorf("delete inactive direct credential tombstones: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_node_grants WHERE id IN (
		SELECT g.id FROM user_node_grants g
		JOIN nodes n ON n.id = g.node_id
		JOIN user_inbound_access_sources s ON s.id = g.access_source_id
		WHERE COALESCE(n.original_server, '') = ?
		  AND s.source_type = 'direct'
		  AND s.desired_state = 'inactive'
		  AND s.observed_state = 'inactive'
		  AND s.applied_generation = s.generation
	)`, serverName); err != nil {
		return fmt.Errorf("delete inactive direct node grant tombstones: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_inbound_access_sources
		WHERE server_id = ? AND source_type = 'direct'
		  AND desired_state = 'inactive' AND observed_state = 'inactive'
		  AND applied_generation = generation`, serverID); err != nil {
		return fmt.Errorf("delete inactive direct access source tombstones: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE original_server = ?`, serverName); err != nil {
		return fmt.Errorf("delete nodes: %w", err)
	}
	for _, table := range []string{
		"remote_server_installations",
		"remote_server_install_tickets",
		"user_inbound_configs",
		"user_outbounds",
		"server_xray_config_snapshots",
		"batch_inbounds",
		"batch_outbounds",
		"traffic_threshold_notified",
		"node_traffic",
		"user_traffic",
		"user_email_traffic",
		"traffic_snapshots",
		"node_traffic_snapshots",
		"user_traffic_snapshots",
		"user_email_traffic_snapshots",
		"server_system_traffic_snapshots",
		"line_speedtest_results",
		"self_service_node_offers",
		"user_server_grants",
		"user_inbound_access_sources",
		"managed_inbound_resources",
		"managed_access_audit",
		"remote_server_guard_secrets",
		"shared_servers",
		"federated_servers",
		"monitoring_ping_task_servers",
		"monitoring_history",
		"monitoring_ping_history",
		"remote_server_deletion_tasks",
	} {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE server_id = ?`, table), serverID); err != nil {
			return fmt.Errorf("delete %s: %w", table, err)
		}
	}
	return nil
}

// PurgeRecycledRemoteServer permanently deletes a server currently in the recycle bin.
func (r *TrafficRepository) PurgeRecycledRemoteServer(ctx context.Context, id int64) error {
	return r.deleteRemoteServerByID(ctx, id, deleteRecycledServer)
}

// PurgeExpiredRecycledServers permanently deletes all recycled servers whose
// purge_after <= now and returns the purged IDs.
func (r *TrafficRepository) PurgeExpiredRecycledServers(ctx context.Context, now time.Time) ([]int64, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id FROM remote_servers
		WHERE deleted_at IS NOT NULL AND purge_after IS NOT NULL AND purge_after <= ?
		ORDER BY purge_after ASC, id ASC`, now)
	if err != nil {
		return nil, fmt.Errorf("query expired recycled servers: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	var purged []int64
	for _, id := range ids {
		if err := r.PurgeRecycledRemoteServer(ctx, id); err != nil {
			log.Printf("[ServerRecycleBin] purge expired server id=%d failed: %v", id, err)
			continue
		}
		purged = append(purged, id)
	}
	return purged, nil
}
