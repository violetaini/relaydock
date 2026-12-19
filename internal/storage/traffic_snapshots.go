package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 为服务器创建每日快照。
func (r *TrafficRepository) CreateTrafficSnapshot(ctx context.Context, serverID int64, date string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if serverID <= 0 {
		return errors.New("server id is required")
	}
	if date == "" {
		date = time.Now().Format("2006-01-02")
	}

	// 根据node_traffic和user_traffic计算总计
	var inboundUplink, inboundDownlink, outboundUplink, outboundDownlink int64
	row := r.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(CASE WHEN type='inbound' THEN uplink ELSE 0 END), 0), COALESCE(SUM(CASE WHEN type='inbound' THEN downlink ELSE 0 END), 0), COALESCE(SUM(CASE WHEN type='outbound' THEN uplink ELSE 0 END), 0), COALESCE(SUM(CASE WHEN type='outbound' THEN downlink ELSE 0 END), 0) FROM node_traffic WHERE server_id = ?`, serverID)
	if err := row.Scan(&inboundUplink, &inboundDownlink, &outboundUplink, &outboundDownlink); err != nil {
		return fmt.Errorf("calculate node traffic totals: %w", err)
	}

	var userUplink, userDownlink int64
	row = r.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(uplink), 0), COALESCE(SUM(downlink), 0) FROM user_traffic WHERE server_id = ?`, serverID)
	if err := row.Scan(&userUplink, &userDownlink); err != nil {
		return fmt.Errorf("calculate user traffic totals: %w", err)
	}

	// 更新插入快照
	const stmt = `INSERT INTO traffic_snapshots (server_id, date, inbound_uplink, inbound_downlink, outbound_uplink, outbound_downlink, user_uplink, user_downlink, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(server_id, date) DO UPDATE SET inbound_uplink = excluded.inbound_uplink, inbound_downlink = excluded.inbound_downlink, outbound_uplink = excluded.outbound_uplink, outbound_downlink = excluded.outbound_downlink, user_uplink = excluded.user_uplink, user_downlink = excluded.user_downlink`
	_, err := r.db.ExecContext(ctx, stmt, serverID, date, inboundUplink, inboundDownlink, outboundUplink, outboundDownlink, userUplink, userDownlink)
	if err != nil {
		return fmt.Errorf("upsert traffic snapshot: %w", err)
	}

	return nil
}

// 返回某个日期范围内服务器的流量快照。
func (r *TrafficRepository) GetTrafficSnapshots(ctx context.Context, serverID int64, days int) ([]TrafficSnapshot, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	if days <= 0 {
		days = 30
	}

	startDate := time.Now().AddDate(0, 0, -days).Format("2006-01-02")

	var query string
	var args []interface{}
	if serverID > 0 {
		query = `SELECT id, server_id, date, inbound_uplink, inbound_downlink, outbound_uplink, outbound_downlink, user_uplink, user_downlink, created_at FROM traffic_snapshots WHERE server_id = ? AND date >= ? ORDER BY date ASC`
		args = []interface{}{serverID, startDate}
	} else {
		query = `SELECT id, server_id, date, inbound_uplink, inbound_downlink, outbound_uplink, outbound_downlink, user_uplink, user_downlink, created_at FROM traffic_snapshots WHERE date >= ? ORDER BY date ASC, server_id ASC`
		args = []interface{}{startDate}
	}

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query traffic snapshots: %w", err)
	}
	defer rows.Close()

	var results []TrafficSnapshot
	for rows.Next() {
		var s TrafficSnapshot
		if err := rows.Scan(&s.ID, &s.ServerID, &s.Date, &s.InboundUplink, &s.InboundDownlink, &s.OutboundUplink, &s.OutboundDownlink, &s.UserUplink, &s.UserDownlink, &s.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan traffic snapshot: %w", err)
		}
		results = append(results, s)
	}

	return results, nil
}

// 删除早于指定天数的快照。
func (r *TrafficRepository) CleanOldSnapshots(ctx context.Context, days int) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if days <= 0 {
		days = 30
	}

	cutoffDate := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	const stmt = `DELETE FROM traffic_snapshots WHERE date < ?`
	_, err := r.db.ExecContext(ctx, stmt, cutoffDate)
	if err != nil {
		return fmt.Errorf("clean old snapshots: %w", err)
	}

	return nil
}

func (r *TrafficRepository) CreateNodeTrafficSnapshots(ctx context.Context, serverID int64, date string) error {
	// UNIQUE 已包含 type 列(rebuild 后),同 (server, tag, date) 不同 type 各自独立行,
	// 不再互相覆盖。ON CONFLICT 也带 type,行存在时按 type 维度独立更新。
	const stmt = `
INSERT INTO node_traffic_snapshots (server_id, tag, type, date, uplink, downlink)
SELECT server_id, tag, type, ?, uplink, downlink FROM node_traffic WHERE server_id = ?
ON CONFLICT(server_id, tag, type, date) DO UPDATE SET uplink=excluded.uplink, downlink=excluded.downlink`
	_, err := r.db.ExecContext(ctx, stmt, date, serverID)
	return err
}

func (r *TrafficRepository) CreateUserTrafficSnapshots(ctx context.Context, serverID int64, date string) error {
	const stmt = `
INSERT INTO user_traffic_snapshots (server_id, username, date, uplink, downlink)
SELECT server_id, username, ?, uplink, downlink FROM user_traffic WHERE server_id = ?
ON CONFLICT(server_id, username, date) DO UPDATE SET uplink=excluded.uplink, downlink=excluded.downlink`
	_, err := r.db.ExecContext(ctx, stmt, date, serverID)
	return err
}

// CreateUserEmailTrafficSnapshots 把当前 user_email_traffic 的 cycle-delta(uplink/downlink)拍进 email 级快照表。
// 与 CreateUserTrafficSnapshots 同模式,只是粒度到 (server_id, email)。同日多次跑按 ON CONFLICT 覆盖。
func (r *TrafficRepository) CreateUserEmailTrafficSnapshots(ctx context.Context, serverID int64, date string) error {
	const stmt = `
INSERT INTO user_email_traffic_snapshots (server_id, email, date, uplink, downlink)
SELECT server_id, email, ?, uplink, downlink FROM user_email_traffic WHERE server_id = ?
ON CONFLICT(server_id, email, date) DO UPDATE SET uplink=excluded.uplink, downlink=excluded.downlink`
	_, err := r.db.ExecContext(ctx, stmt, date, serverID)
	return err
}

// GetNodeTrafficSnapshots 返回每个 (server_id, tag) **小于等于** date 的最新一份快照。
// 改 = 为 <=:cron 漏跑某一天 / 用户切换 timeRange 落到没快照的日期时,自动 fallback 到上一份
// 有数据的快照,前端"当前累计 - baseline"就能正确算出"自该日期以来的增量"。
// 实现:每组(server_id, tag)按 date DESC 取最大值;旧逻辑 = 时严格 0 行匹配的事故消失。
func (r *TrafficRepository) GetNodeTrafficSnapshots(ctx context.Context, date string) ([]NodeTrafficSnapshot, error) {
	const query = `
SELECT s.id, s.server_id, s.tag, s.type, s.date, s.uplink, s.downlink
FROM node_traffic_snapshots s
JOIN (
    SELECT server_id, tag, MAX(date) AS max_date
    FROM node_traffic_snapshots
    WHERE date <= ?
    GROUP BY server_id, tag
) latest ON s.server_id = latest.server_id AND s.tag = latest.tag AND s.date = latest.max_date`
	rows, err := r.db.QueryContext(ctx, query, date)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []NodeTrafficSnapshot
	for rows.Next() {
		var s NodeTrafficSnapshot
		if err := rows.Scan(&s.ID, &s.ServerID, &s.Tag, &s.Type, &s.Date, &s.Uplink, &s.Downlink); err != nil {
			return nil, err
		}
		result = append(result, s)
	}
	return result, rows.Err()
}

// GetUserTrafficSnapshots 同 GetNodeTrafficSnapshots 的语义,但按 (server_id, username) 维度。
func (r *TrafficRepository) GetUserTrafficSnapshots(ctx context.Context, date string) ([]UserTrafficSnapshot, error) {
	const query = `
SELECT s.id, s.server_id, s.username, s.date, s.uplink, s.downlink
FROM user_traffic_snapshots s
JOIN (
    SELECT server_id, username, MAX(date) AS max_date
    FROM user_traffic_snapshots
    WHERE date <= ?
    GROUP BY server_id, username
) latest ON s.server_id = latest.server_id AND s.username = latest.username AND s.date = latest.max_date`
	rows, err := r.db.QueryContext(ctx, query, date)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []UserTrafficSnapshot
	for rows.Next() {
		var s UserTrafficSnapshot
		if err := rows.Scan(&s.ID, &s.ServerID, &s.Username, &s.Date, &s.Uplink, &s.Downlink); err != nil {
			return nil, err
		}
		result = append(result, s)
	}
	return result, rows.Err()
}

// UserEmailTrafficSnapshot 是 user_email_traffic_snapshots 的一行(email 级 cycle-delta baseline)。
type UserEmailTrafficSnapshot struct {
	ServerID int64  `json:"server_id"`
	Email    string `json:"email"`
	Date     string `json:"date"`
	Uplink   int64  `json:"uplink"`
	Downlink int64  `json:"downlink"`
}

// GetUserEmailTrafficSnapshots 同 GetUserTrafficSnapshots 语义,但按 (server_id, email) 维度。
// date <= ? + GROUP BY MAX(date) fallback:某天没拍到自动回退上一份,详情减法不会因找不到 baseline 而崩。
func (r *TrafficRepository) GetUserEmailTrafficSnapshots(ctx context.Context, date string) ([]UserEmailTrafficSnapshot, error) {
	const query = `
SELECT s.server_id, s.email, s.date, s.uplink, s.downlink
FROM user_email_traffic_snapshots s
JOIN (
    SELECT server_id, email, MAX(date) AS max_date
    FROM user_email_traffic_snapshots
    WHERE date <= ?
    GROUP BY server_id, email
) latest ON s.server_id = latest.server_id AND s.email = latest.email AND s.date = latest.max_date`
	rows, err := r.db.QueryContext(ctx, query, date)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []UserEmailTrafficSnapshot
	for rows.Next() {
		var s UserEmailTrafficSnapshot
		if err := rows.Scan(&s.ServerID, &s.Email, &s.Date, &s.Uplink, &s.Downlink); err != nil {
			return nil, err
		}
		result = append(result, s)
	}
	return result, rows.Err()
}

// CreateServerSystemTrafficSnapshot 拍下"当前 server 的 system_rx_cycle / system_tx_cycle"作为该日 baseline。
// 由 collector.CreateDailySnapshots 在每日 00:00 调用。
// ON CONFLICT 是为了"同一天多次跑"的边角情况(主控重启 + 调度补偿)— 后写覆盖前写。
func (r *TrafficRepository) CreateServerSystemTrafficSnapshot(ctx context.Context, serverID int64, date string) error {
	const stmt = `
INSERT INTO server_system_traffic_snapshots (server_id, date, rx_cycle, tx_cycle)
SELECT id, ?, COALESCE(system_rx_cycle, 0), COALESCE(system_tx_cycle, 0) FROM remote_servers WHERE id = ? AND deleted_at IS NULL
ON CONFLICT(server_id, date) DO UPDATE SET rx_cycle = excluded.rx_cycle, tx_cycle = excluded.tx_cycle`
	_, err := r.db.ExecContext(ctx, stmt, date, serverID)
	return err
}

// GetServerSystemTrafficSnapshots 返回每个 server 在 <= date 的最新一份 baseline。
// 跟 GetNodeTrafficSnapshots 同样的 <= ? + GROUP BY MAX(date) fallback 模式 —
// 某天 snapshot 没跑(主控当时离线 / 服务器没数据)时自动回退到上一份有数据的快照,
// 减法不会因为找不到 baseline 而崩。
func (r *TrafficRepository) GetServerSystemTrafficSnapshots(ctx context.Context, date string) ([]ServerSystemTrafficSnapshot, error) {
	const query = `
SELECT s.server_id, s.date, s.rx_cycle, s.tx_cycle
FROM server_system_traffic_snapshots s
JOIN (
    SELECT server_id, MAX(date) AS max_date
    FROM server_system_traffic_snapshots
    WHERE date <= ?
    GROUP BY server_id
) latest ON s.server_id = latest.server_id AND s.date = latest.max_date`
	rows, err := r.db.QueryContext(ctx, query, date)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []ServerSystemTrafficSnapshot
	for rows.Next() {
		var s ServerSystemTrafficSnapshot
		if err := rows.Scan(&s.ServerID, &s.Date, &s.RxCycle, &s.TxCycle); err != nil {
			return nil, err
		}
		result = append(result, s)
	}
	return result, rows.Err()
}

// MigrateXraySnapshotsToSystem 在 server.traffic_source 从 xray 切到 system 时调用,
// 把 xray 流量的"当前累计 + daily snapshot 历史"完整搬到 system 维度,让切换后:
//   - server.traffic_used 显示 = xray 总累计(等同切换前 xray 视角)
//   - 服务器视图 today / week / month 三个时间按钮立即可用(每个日期都有 baseline)
//
// 三步事务:
//  1. system_rx_cycle / system_tx_cycle = SUM(downlink) / SUM(uplink) FROM node_traffic
//     → mode=both 时 cycle 和 = SUM(uplink+downlink) = xray total
//  2. **traffic_used_offset = 0**(关键!): 历史 bug 防御 + 语义复位
//     之前版本只 SET cycle 没动 offset → 切换瞬间 handler 算的 offset(基于"system 真实小累加")
//     跟 migrate 后 cycle(= xray total)脱节 → traffic_used = cycle + offset 翻倍。
//     reset offset = 0 意味着 server.traffic_used = cycle 单独,跟 xray 视角自然对齐。
//     用户后续若要校准已用流量,通过 dialog 显式填入(handler 的 if req.TrafficUsed != nil 路径)。
//  3. server_system_traffic_snapshots 按 node_traffic_snapshots 每日聚合填充
//     → 之后 daily snapshot job 继续每天 00:00 拍新行
//
// 上一轮切换的 server 缺少这步迁移 → daily snapshot baseline 全 0 + offset 错锁 → 翻倍 bug,
// 启动 backfill goroutine 用本函数补齐。
func (r *TrafficRepository) MigrateXraySnapshotsToSystem(ctx context.Context, serverID int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	// Step A+B 合一: cycle SET = xray 累计;offset 复位为 0(避免历史 bug 锁定的脱节 offset)
	const updateCycleStmt = `
UPDATE remote_servers SET
  system_rx_cycle = COALESCE((SELECT SUM(downlink) FROM node_traffic WHERE server_id = ?), 0),
  system_tx_cycle = COALESCE((SELECT SUM(uplink)   FROM node_traffic WHERE server_id = ?), 0),
  traffic_used_offset = 0,
  system_traffic_updated_at = CURRENT_TIMESTAMP,
  updated_at = CURRENT_TIMESTAMP
WHERE id = ? AND deleted_at IS NULL`
	if _, err := r.db.ExecContext(ctx, updateCycleStmt, serverID, serverID, serverID); err != nil {
		return fmt.Errorf("migrate cycle to xray baseline: %w", err)
	}

	// Step C: 复制 daily snapshot 历史(per server per date 聚合 node 流量)
	const copySnapshotsStmt = `
INSERT INTO server_system_traffic_snapshots (server_id, date, rx_cycle, tx_cycle)
SELECT server_id, date, COALESCE(SUM(downlink), 0), COALESCE(SUM(uplink), 0)
FROM node_traffic_snapshots
WHERE server_id = ?
GROUP BY date
ON CONFLICT(server_id, date) DO UPDATE SET
  rx_cycle = excluded.rx_cycle,
  tx_cycle = excluded.tx_cycle`
	if _, err := r.db.ExecContext(ctx, copySnapshotsStmt, serverID); err != nil {
		return fmt.Errorf("migrate daily snapshots to system: %w", err)
	}

	return nil
}

// CountServerSystemTrafficSnapshots 返回某 server 已有的 system snapshot 行数,
// 启动 backfill 用此判断"上一轮切换时是否漏迁移"(< 7 视为需要补)。
func (r *TrafficRepository) CountServerSystemTrafficSnapshots(ctx context.Context, serverID int64) (int, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_system_traffic_snapshots WHERE server_id = ?`, serverID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count server system snapshots: %w", err)
	}
	return n, nil
}

func (r *TrafficRepository) IsTrafficThresholdNotified(ctx context.Context, serverID int64) (bool, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_threshold_notified WHERE server_id = ?`, serverID).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r *TrafficRepository) MarkTrafficThresholdNotified(ctx context.Context, serverID int64) error {
	_, err := r.db.ExecContext(ctx, `INSERT OR REPLACE INTO traffic_threshold_notified (server_id, notified_at) VALUES (?, CURRENT_TIMESTAMP)`, serverID)
	return err
}

func (r *TrafficRepository) ClearTrafficThresholdNotified(ctx context.Context, serverID int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM traffic_threshold_notified WHERE server_id = ?`, serverID)
	return err
}

// ClaimUserTrafficThresholdNotification atomically claims the 80% notification
// for one user's current limit. Repeated checks for the same limit return false;
// changing the limit creates a fresh claim without waiting for a cycle reset.
func (r *TrafficRepository) ClaimUserTrafficThresholdNotification(ctx context.Context, username string, limitBytes int64) (bool, error) {
	if r == nil || r.db == nil {
		return false, errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" || limitBytes <= 0 {
		return false, errors.New("username and positive limit are required")
	}
	result, err := r.db.ExecContext(ctx, `
INSERT INTO user_traffic_threshold_notified (username, limit_bytes, notified_at)
VALUES (?, ?, CURRENT_TIMESTAMP)
ON CONFLICT(username) DO UPDATE SET
    limit_bytes = excluded.limit_bytes,
    notified_at = CURRENT_TIMESTAMP
WHERE user_traffic_threshold_notified.limit_bytes != excluded.limit_bytes`, username, limitBytes)
	if err != nil {
		return false, fmt.Errorf("claim user traffic threshold notification: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("claim user traffic threshold rows affected: %w", err)
	}
	return rows > 0, nil
}

func (r *TrafficRepository) ClearUserTrafficThresholdNotification(ctx context.Context, username string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	_, err := r.db.ExecContext(ctx, `DELETE FROM user_traffic_threshold_notified WHERE username = ?`, strings.TrimSpace(username))
	return err
}
