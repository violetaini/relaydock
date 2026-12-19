package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Xray 服务器 CRUD 操作

// 返回所有 Xray 服务器。
func (r *TrafficRepository) ListXrayServers(ctx context.Context) ([]XrayServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `SELECT id, name, host, port, COALESCE(description, ''), COALESCE(is_primary, 0), process_id, COALESCE(config_path, ''), COALESCE(traffic_limit, 0), COALESCE(traffic_reset_day, 0), COALESCE(traffic_used_offset, 0), created_at, updated_at FROM xray_servers ORDER BY is_primary DESC, created_at DESC`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list xray servers: %w", err)
	}
	defer rows.Close()

	var servers []XrayServer
	for rows.Next() {
		var server XrayServer
		var isPrimary int
		if err := rows.Scan(&server.ID, &server.Name, &server.Host, &server.Port, &server.Description, &isPrimary, &server.ProcessID, &server.ConfigPath, &server.TrafficLimit, &server.TrafficResetDay, &server.TrafficUsedOffset, &server.CreatedAt, &server.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan xray server: %w", err)
		}
		server.IsPrimary = isPrimary != 0
		servers = append(servers, server)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate xray servers: %w", err)
	}

	// 从node_traffic表+偏移量计算每个服务器使用的流量
	for i := range servers {
		aggregated, err := r.GetServerTrafficUsed(ctx, servers[i].ID)
		if err == nil {
			servers[i].TrafficUsed = aggregated + servers[i].TrafficUsedOffset
		}
	}

	return servers, nil
}

// GetServerTrafficUsed 计算服务器的"已用流量",按 traffic_source 分支:
//   - source='xray'(默认)→ SUM(node_traffic.uplink+downlink),跟节点视图口径一致
//   - source='system'    → 累加 system_rx_cycle + system_tx_cycle(agent /proc/net/dev 上报)
//
// traffic_stats_mode (both/upload/download) 对两种数据源同样适用:
//   - upload = 出方向 = node_traffic.uplink 或 system_tx_cycle
//   - download = 入方向 = node_traffic.downlink 或 system_rx_cycle
//
// 用户流量按套餐 traffic_mode 走,不在此处处理。
type trafficQueryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func getServerTrafficUsed(ctx context.Context, q trafficQueryRower, serverID int64) (int64, error) {
	if serverID <= 0 {
		return 0, errors.New("server id is required")
	}

	var (
		mode   = "both"
		source = "xray"
		sysRx  int64
		sysTx  int64
	)
	if err := q.QueryRowContext(ctx, `
		SELECT COALESCE(traffic_stats_mode, 'both'), CASE WHEN xray_mode = 'probe' THEN 'system' ELSE COALESCE(traffic_source, 'xray') END,
		       COALESCE(system_rx_cycle, 0), COALESCE(system_tx_cycle, 0)
		FROM remote_servers WHERE id = ?`, serverID).Scan(&mode, &source, &sysRx, &sysTx); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrRemoteServerNotFound
		}
		return 0, fmt.Errorf("get server traffic settings: %w", err)
	}

	if source == "system" {
		switch mode {
		case "upload":
			return sysTx, nil
		case "download":
			return sysRx, nil
		case "max":
			if sysRx > sysTx {
				return sysRx, nil
			}
			return sysTx, nil
		default:
			return sysRx + sysTx, nil
		}
	}

	var query string
	switch mode {
	case "upload":
		query = `SELECT COALESCE(SUM(uplink), 0) FROM node_traffic WHERE server_id = ?`
	case "download":
		query = `SELECT COALESCE(SUM(downlink), 0) FROM node_traffic WHERE server_id = ?`
	case "max":
		query = `SELECT CASE WHEN COALESCE(SUM(uplink),0) > COALESCE(SUM(downlink),0)
		                     THEN COALESCE(SUM(uplink),0) ELSE COALESCE(SUM(downlink),0) END
		         FROM node_traffic WHERE server_id = ?`
	default:
		query = `SELECT COALESCE(SUM(uplink + downlink), 0) FROM node_traffic WHERE server_id = ?`
	}

	var total int64
	if err := q.QueryRowContext(ctx, query, serverID).Scan(&total); err != nil {
		return 0, fmt.Errorf("get server traffic used: %w", err)
	}
	return total, nil
}

func (r *TrafficRepository) GetServerTrafficUsed(ctx context.Context, serverID int64) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	return getServerTrafficUsed(ctx, r.db, serverID)
}

// UpsertRemoteServerSystemTraffic 处理 agent 每次 traffic 上报里带的系统级累计 RX/TX:
//   - boot_time_unix 与 server.system_boot_time_unix 不一致 → 系统重启,基线重建,本次不计 delta
//   - 同 boot 周期下 rxTotal 倒退(/proc 抖动)→ 跳一次不计 delta,避免一个错值毁掉 cycle 累计
//   - 正常:rxDelta = rxTotal - last_seen_rx,累加到 system_rx_cycle;tx 同理
//   - last_seen_rx/tx 和 system_boot_time_unix 永远更新为本次上报值
//
// 在 RemoteTrafficHandler 解析到 payload.system 时调用。
func (r *TrafficRepository) UpsertRemoteServerSystemTraffic(ctx context.Context, serverID, rxTotal, txTotal, bootTimeUnix int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	var (
		lastRx   int64
		lastTx   int64
		lastBoot int64
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE(system_last_seen_rx, 0), COALESCE(system_last_seen_tx, 0),
		       COALESCE(system_boot_time_unix, 0)
		FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, serverID).Scan(&lastRx, &lastTx, &lastBoot)
	if err != nil {
		return fmt.Errorf("read server system traffic state: %w", err)
	}

	rxDelta, txDelta := int64(0), int64(0)
	// lastBoot=0 是首次上报;lastBoot != bootTimeUnix 是系统/agent 重启 — 两种情况都不计 delta
	if lastBoot != 0 && lastBoot == bootTimeUnix {
		if rxTotal >= lastRx {
			rxDelta = rxTotal - lastRx
		}
		if txTotal >= lastTx {
			txDelta = txTotal - lastTx
		}
	}

	_, err = r.db.ExecContext(ctx, `
		UPDATE remote_servers SET
			system_rx_cycle = COALESCE(system_rx_cycle, 0) + ?,
			system_tx_cycle = COALESCE(system_tx_cycle, 0) + ?,
			system_last_seen_rx = ?,
			system_last_seen_tx = ?,
			system_boot_time_unix = ?,
			system_traffic_updated_at = CURRENT_TIMESTAMP,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL`,
		rxDelta, txDelta, rxTotal, txTotal, bootTimeUnix, serverID)
	if err != nil {
		return fmt.Errorf("update server system traffic: %w", err)
	}
	return nil
}

// ResetRemoteServerSystemCycle 清零 cycle 累计,保留 last_seen / boot_time_unix(物理网卡累计不变)。
// 在套餐周期 reset 触发时调用,跟 node_traffic 的归零同步。
func (r *TrafficRepository) ResetRemoteServerSystemCycle(ctx context.Context, serverID int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE remote_servers SET
			system_rx_cycle = 0,
			system_tx_cycle = 0,
			system_traffic_updated_at = CURRENT_TIMESTAMP,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ?`, serverID)
	if err != nil {
		return fmt.Errorf("reset server system cycle: %w", err)
	}
	return nil
}

func (r *TrafficRepository) GetRemoteServerTrafficTotals(ctx context.Context, serverIDs []int64) (limit int64, used int64, err error) {
	if r == nil || r.db == nil {
		return 0, 0, errors.New("traffic repository not initialized")
	}
	for _, id := range serverIDs {
		server, sErr := r.GetRemoteServer(ctx, id)
		if sErr != nil {
			continue
		}
		aggregated, _ := r.GetServerTrafficUsed(ctx, id)
		used += aggregated + server.TrafficUsedOffset
		limit += server.TrafficLimit
	}
	return limit, used, nil
}

func (r *TrafficRepository) GetAllRemoteServersTrafficTotals(ctx context.Context) (limit int64, used int64, err error) {
	if r == nil || r.db == nil {
		return 0, 0, errors.New("traffic repository not initialized")
	}
	servers, err := r.ListRemoteServers(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, s := range servers {
		aggregated, _ := r.GetServerTrafficUsed(ctx, s.ID)
		used += aggregated + s.TrafficUsedOffset
		limit += s.TrafficLimit
	}
	return limit, used, nil
}
