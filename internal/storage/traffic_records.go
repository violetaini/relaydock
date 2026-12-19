package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"time"
)

// ==================== 节点流量 CRUD ====================

// UpsertNodeTraffic 通过重新启动检测来更新或插入节点流量。
// 如果当前值小于上次值，则意味着 Xray 已重新启动，
// 所以我们在更新之前将最后的值累加到总计。
func (r *TrafficRepository) UpsertNodeTraffic(ctx context.Context, serverID int64, tag, trafficType string, uplink, downlink int64, isXrayRestarted bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if serverID <= 0 {
		return errors.New("server id is required")
	}
	if tag == "" {
		return errors.New("tag is required")
	}
	if trafficType != "inbound" && trafficType != "outbound" {
		return errors.New("type must be 'inbound' or 'outbound'")
	}

	// 首先，尝试获取现有记录
	var existing NodeTraffic
	var exists bool
	row := r.db.QueryRowContext(ctx, `SELECT id, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink FROM node_traffic WHERE server_id = ? AND tag = ? AND type = ?`, serverID, tag, trafficType)
	err := row.Scan(&existing.ID, &existing.Uplink, &existing.Downlink, &existing.TotalUplink, &existing.TotalDownlink, &existing.LastUplink, &existing.LastDownlink)
	if err == nil {
		exists = true
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("query existing node traffic: %w", err)
	}

	if !exists {
		// 首次见到 (server, tag, type):把当前 raw 仅作为 baseline(写入 last_*),
		// uplink/downlink/total_* 都从 0 起步。**不能**把 raw 写入累计字段 —— xray 已有的历史累计
		// 会被当成"本次见到的新增 delta"一次性灌进当天的 traffic_records.total_used,
		// 前端每日流量图就在那一天爆出来一条尖刺(用户报的"重启后某天数据错误")。
		// 触发场景:新增远程服务器、新加 inbound tag、node_traffic 表被清/迁移后等。
		const insertStmt = `INSERT INTO node_traffic (server_id, tag, type, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, updated_at) VALUES (?, ?, ?, 0, 0, 0, 0, ?, ?, CURRENT_TIMESTAMP)`
		_, err := r.db.ExecContext(ctx, insertStmt, serverID, tag, trafficType, uplink, downlink)
		if err != nil {
			return fmt.Errorf("insert node traffic: %w", err)
		}
		return nil
	}

	// 重启判定权威来自 isXrayRestarted(由 collector 用 xray_boot_time 判断),不再用 new<last 启发式。
	// 历史 BUG:启发式把 inbound client 增删导致的 user counter reset 误判为 xray 重启 →
	// total_* 渐进累积(user_email_traffic 591MB vs node_traffic 209MB 的 382MB 差额)。
	var deltaUplink, deltaDownlink int64
	var newTotalUplink, newTotalDownlink int64

	if isXrayRestarted {
		// Xray 真重启 — 把上次 cumulative 归档到 total,delta 用新 cumulative 起算。
		log.Printf("[Traffic] Xray restart for server %d, %s tag %s: uplink %d -> %d, downlink %d -> %d (accumulating to total)",
			serverID, trafficType, tag, existing.LastUplink, uplink, existing.LastDownlink, downlink)
		newTotalUplink = existing.TotalUplink + existing.LastUplink
		newTotalDownlink = existing.TotalDownlink + existing.LastDownlink
		deltaUplink = uplink
		deltaDownlink = downlink
	} else {
		// 非 xray 重启 — counter 任何下降都视为 client 被删/重加(非真重启),不污染 total。
		// delta 用 max(0, new - last),避免负数 / cumulative 倒退被错误累加。
		if uplink >= existing.LastUplink {
			deltaUplink = uplink - existing.LastUplink
		} else {
			deltaUplink = 0
		}
		if downlink >= existing.LastDownlink {
			deltaDownlink = downlink - existing.LastDownlink
		} else {
			deltaDownlink = 0
		}
		newTotalUplink = existing.TotalUplink
		newTotalDownlink = existing.TotalDownlink
	}

	// 更新记录
	const updateStmt = `UPDATE node_traffic SET uplink = uplink + ?, downlink = downlink + ?, total_uplink = ?, total_downlink = ?, last_uplink = ?, last_downlink = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
	_, err = r.db.ExecContext(ctx, updateStmt, deltaUplink, deltaDownlink, newTotalUplink, newTotalDownlink, uplink, downlink, existing.ID)
	if err != nil {
		return fmt.Errorf("update node traffic: %w", err)
	}

	return nil
}

// 返回服务器的所有节点流量记录。
func (r *TrafficRepository) GetNodeTrafficByServer(ctx context.Context, serverID int64) ([]NodeTraffic, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `SELECT id, server_id, tag, type, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, updated_at FROM node_traffic WHERE server_id = ? ORDER BY type, tag`
	rows, err := r.db.QueryContext(ctx, query, serverID)
	if err != nil {
		return nil, fmt.Errorf("query node traffic: %w", err)
	}
	defer rows.Close()

	var results []NodeTraffic
	for rows.Next() {
		var t NodeTraffic
		if err := rows.Scan(&t.ID, &t.ServerID, &t.Tag, &t.Type, &t.Uplink, &t.Downlink, &t.TotalUplink, &t.TotalDownlink, &t.LastUplink, &t.LastDownlink, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan node traffic: %w", err)
		}
		results = append(results, t)
	}

	return results, nil
}

// 返回所有节点流量记录。
func (r *TrafficRepository) GetAllNodeTraffic(ctx context.Context) ([]NodeTraffic, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `SELECT id, server_id, tag, type, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, updated_at FROM node_traffic ORDER BY server_id, type, tag`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("query all node traffic: %w", err)
	}
	defer rows.Close()

	var results []NodeTraffic
	for rows.Next() {
		var t NodeTraffic
		if err := rows.Scan(&t.ID, &t.ServerID, &t.Tag, &t.Type, &t.Uplink, &t.Downlink, &t.TotalUplink, &t.TotalDownlink, &t.LastUplink, &t.LastDownlink, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan node traffic: %w", err)
		}
		results = append(results, t)
	}

	return results, nil
}

// ==================== 用户流量CRUD ====================

type trafficReadWriter interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// 通过重新启动检测来更新或插入用户流量。
func (r *TrafficRepository) UpsertUserTraffic(ctx context.Context, serverID int64, username string, uplink, downlink int64, isXrayRestarted bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if serverID <= 0 {
		return errors.New("server id is required")
	}
	if username == "" {
		return errors.New("username is required")
	}
	return upsertUserTraffic(ctx, r.db, serverID, username, uplink, downlink, isXrayRestarted)
}

func upsertUserTraffic(ctx context.Context, q trafficReadWriter, serverID int64, username string, uplink, downlink int64, isXrayRestarted bool) error {
	// 首先，尝试获取现有记录
	var existing UserTraffic
	var exists bool
	row := q.QueryRowContext(ctx, `SELECT id, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink FROM user_traffic WHERE server_id = ? AND username = ?`, serverID, username)
	err := row.Scan(&existing.ID, &existing.Uplink, &existing.Downlink, &existing.TotalUplink, &existing.TotalDownlink, &existing.LastUplink, &existing.LastDownlink)
	if err == nil {
		exists = true
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("query existing user traffic: %w", err)
	}

	if !exists {
		// 首次见到 (server, username):见 UpsertNodeTraffic 同款注释 —
		// 累计字段(uplink/downlink/total_*)从 0 起步,raw 仅作 last baseline,
		// 否则套餐已用流量在首次见到一个用户时会被 xray 已有累计灌满。
		const insertStmt = `INSERT INTO user_traffic (server_id, username, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, cycle_start, updated_at) VALUES (?, ?, 0, 0, 0, 0, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
		_, err := q.ExecContext(ctx, insertStmt, serverID, username, uplink, downlink)
		if err != nil {
			return fmt.Errorf("insert user traffic: %w", err)
		}
		return nil
	}

	// 重启判定来自 isXrayRestarted(详见 UpsertNodeTraffic 同款注释)。
	var deltaUplink, deltaDownlink int64
	var newTotalUplink, newTotalDownlink int64

	if isXrayRestarted {
		log.Printf("[Traffic] Xray restart for server %d, user %s: uplink %d -> %d, downlink %d -> %d (accumulating to total)",
			serverID, username, existing.LastUplink, uplink, existing.LastDownlink, downlink)
		newTotalUplink = existing.TotalUplink + existing.LastUplink
		newTotalDownlink = existing.TotalDownlink + existing.LastDownlink
		deltaUplink = uplink
		deltaDownlink = downlink
	} else {
		if uplink >= existing.LastUplink {
			deltaUplink = uplink - existing.LastUplink
		} else {
			deltaUplink = 0
		}
		if downlink >= existing.LastDownlink {
			deltaDownlink = downlink - existing.LastDownlink
		} else {
			deltaDownlink = 0
		}
		newTotalUplink = existing.TotalUplink
		newTotalDownlink = existing.TotalDownlink
	}

	// 更新记录
	const updateStmt = `UPDATE user_traffic SET uplink = uplink + ?, downlink = downlink + ?, total_uplink = ?, total_downlink = ?, last_uplink = ?, last_downlink = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
	_, err = q.ExecContext(ctx, updateStmt, deltaUplink, deltaDownlink, newTotalUplink, newTotalDownlink, uplink, downlink, existing.ID)
	if err != nil {
		return fmt.Errorf("update user traffic: %w", err)
	}

	return nil
}

// UserEmailTraffic 跟 UserTraffic 字段对齐,只是 key 换 email。
type UserEmailTraffic struct {
	ID               int64
	ServerID         int64
	Email            string
	Uplink           int64
	Downlink         int64
	TotalUplink      int64
	TotalDownlink    int64
	LastUplink       int64
	LastDownlink     int64
	BillableBytes    int64
	BillableFraction float64
	BillableUsername string
	CycleStart       time.Time
	UpdatedAt        time.Time
}

// UpsertUserEmailTraffic 跟 UpsertUserTraffic 完全一样的 delta/restart 检测逻辑,key 换成 email。
// collector 同一次循环里跟 UpsertUserTraffic 并行调用,**双写两张表**:user_traffic 按 username
// 聚合(老路径不变),user_email_traffic 保留 email 细分(新功能用)。
func (r *TrafficRepository) UpsertUserEmailTraffic(ctx context.Context, serverID int64, email string, uplink, downlink int64, isXrayRestarted bool) error {
	return r.UpsertUserEmailTrafficWithBilling(ctx, serverID, email, uplink, downlink, isXrayRestarted, 1)
}

// UpsertUserEmailTrafficWithBilling stores the collection-time billable delta.
// Existing raw counters remain intact for drilldown and historical snapshots.
func (r *TrafficRepository) UpsertUserEmailTrafficWithBilling(ctx context.Context, serverID int64, email string, uplink, downlink int64, isXrayRestarted bool, billingMultiplier float64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if serverID <= 0 {
		return errors.New("server id is required")
	}
	if email == "" {
		return errors.New("email is required")
	}
	return upsertUserEmailTraffic(ctx, r.db, serverID, email, "", uplink, downlink, isXrayRestarted, billingMultiplier)
}

func upsertUserEmailTraffic(ctx context.Context, q trafficReadWriter, serverID int64, email, billingUsername string, uplink, downlink int64, isXrayRestarted bool, billingMultiplier float64) error {
	var existing UserEmailTraffic
	var cycleBaseUplink, cycleBaseDownlink int64
	var billableInitialized int
	var exists bool
	row := q.QueryRowContext(ctx, `SELECT id, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink,
		cycle_base_uplink, cycle_base_downlink, billable_bytes, billable_fraction, billable_initialized, billable_username
		FROM user_email_traffic WHERE server_id = ? AND email = ?`, serverID, email)
	err := row.Scan(&existing.ID, &existing.Uplink, &existing.Downlink, &existing.TotalUplink, &existing.TotalDownlink,
		&existing.LastUplink, &existing.LastDownlink, &cycleBaseUplink, &cycleBaseDownlink,
		&existing.BillableBytes, &existing.BillableFraction, &billableInitialized, &existing.BillableUsername)
	if err == nil {
		exists = true
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("query existing user email traffic: %w", err)
	}

	if !exists {
		// 首次见到 (server, email):见 UpsertNodeTraffic 同款注释 —— raw 仅作 baseline,
		// 累计字段从 0 起步,避免历史累计灌入当期。
		const insertStmt = `INSERT INTO user_email_traffic (server_id, email, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, billable_bytes, billable_fraction, billable_initialized, billable_username, cycle_start, updated_at) VALUES (?, ?, 0, 0, 0, 0, ?, ?, 0, 0, 1, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
		if _, err := q.ExecContext(ctx, insertStmt, serverID, email, uplink, downlink, billingUsername); err != nil {
			return fmt.Errorf("insert user email traffic: %w", err)
		}
		return nil
	}

	// 重启判定来自 isXrayRestarted(详见 UpsertNodeTraffic 同款注释 — 历史 BUG 的核心来源就在这里)。
	var deltaUplink, deltaDownlink int64
	var newTotalUplink, newTotalDownlink int64
	if isXrayRestarted {
		newTotalUplink = existing.TotalUplink + existing.LastUplink
		newTotalDownlink = existing.TotalDownlink + existing.LastDownlink
		deltaUplink = uplink
		deltaDownlink = downlink
	} else {
		if uplink >= existing.LastUplink {
			deltaUplink = uplink - existing.LastUplink
		} else {
			deltaUplink = 0
		}
		if downlink >= existing.LastDownlink {
			deltaDownlink = downlink - existing.LastDownlink
		} else {
			deltaDownlink = 0
		}
		newTotalUplink = existing.TotalUplink
		newTotalDownlink = existing.TotalDownlink
	}

	// Old rows are initialized once from their current cycle usage. From this
	// point onward only each new delta is multiplied, preserving history across
	// future package or node multiplier changes.
	newBillable := existing.BillableBytes
	newBillableFraction := existing.BillableFraction
	if billableInitialized == 0 {
		currentRaw := saturatingTrafficAdd(existing.Uplink-cycleBaseUplink, existing.Downlink-cycleBaseDownlink)
		newBillable, newBillableFraction = accrueBillableTraffic(currentRaw, billingMultiplier, 0)
	}
	billedDelta, newBillableFraction := accrueBillableTraffic(
		saturatingTrafficAdd(deltaUplink, deltaDownlink), billingMultiplier, newBillableFraction)
	if math.MaxInt64-newBillable < billedDelta {
		billedDelta = math.MaxInt64 - newBillable
		newBillable = math.MaxInt64
		newBillableFraction = 0
	} else {
		newBillable += billedDelta
	}

	if billingUsername == "" {
		billingUsername = existing.BillableUsername
	}
	const updateStmt = `UPDATE user_email_traffic SET uplink = uplink + ?, downlink = downlink + ?, total_uplink = ?, total_downlink = ?, last_uplink = ?, last_downlink = ?, billable_bytes = ?, billable_fraction = ?, billable_initialized = 1, billable_username = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
	if _, err := q.ExecContext(ctx, updateStmt, deltaUplink, deltaDownlink, newTotalUplink, newTotalDownlink, uplink, downlink, newBillable, newBillableFraction, billingUsername, existing.ID); err != nil {
		return fmt.Errorf("update user email traffic: %w", err)
	}
	// The regular collector writes both counters in the same transaction.
	// Record only newly collected bytes so upgrades and cycle resets do not
	// create artificial spikes in the daily series.
	if billedDelta > 0 && billingUsername != "" {
		now := time.Now()
		if _, err := q.ExecContext(ctx, `
INSERT INTO user_billed_traffic_daily(date,billed_bytes)
SELECT ?,? FROM users WHERE username=? AND role=?
ON CONFLICT(date) DO UPDATE SET billed_bytes = billed_bytes +
	MIN(excluded.billed_bytes, 9223372036854775807 - billed_bytes)`,
			now.Format("2006-01-02"), billedDelta, billingUsername, RoleUser); err != nil {
			return fmt.Errorf("record daily user billing: %w", err)
		}
		if err := recordUserIntradayTraffic(ctx, q, billingUsername, now, billedDelta); err != nil {
			return fmt.Errorf("record intraday user billing: %w", err)
		}
	}
	return nil
}

// UserTrafficSample is one email counter and its in-batch attribution.
type UserTrafficSample struct {
	Email             string
	Username          string
	Uplink            int64
	Downlink          int64
	BillingMultiplier float64
}

// UpsertUserTrafficBatch writes every per-email counter and its per-user
// aggregate in one transaction. A partial collector tick is never exposed.
func (r *TrafficRepository) UpsertUserTrafficBatch(ctx context.Context, serverID int64, samples []UserTrafficSample, isXrayRestarted bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if serverID <= 0 {
		return errors.New("server id is required")
	}
	conn, err := r.beginImmediateTransaction(ctx)
	if err != nil {
		return fmt.Errorf("begin user traffic batch: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = finishImmediateTransaction(context.Background(), conn, false)
		}
	}()

	type aggregate struct{ uplink, downlink int64 }
	byUsername := make(map[string]*aggregate)
	for _, sample := range samples {
		if sample.Email == "" {
			continue
		}
		if err := upsertUserEmailTraffic(ctx, conn, serverID, sample.Email, sample.Username, sample.Uplink, sample.Downlink, isXrayRestarted, sample.BillingMultiplier); err != nil {
			return fmt.Errorf("upsert email %q: %w", sample.Email, err)
		}
		if sample.Username == "" {
			continue
		}
		if total := byUsername[sample.Username]; total != nil {
			total.uplink = saturatingTrafficAdd(total.uplink, sample.Uplink)
			total.downlink = saturatingTrafficAdd(total.downlink, sample.Downlink)
		} else {
			byUsername[sample.Username] = &aggregate{uplink: max(sample.Uplink, 0), downlink: max(sample.Downlink, 0)}
		}
	}
	for username, total := range byUsername {
		if err := upsertUserTraffic(ctx, conn, serverID, username, total.uplink, total.downlink, isXrayRestarted); err != nil {
			return fmt.Errorf("upsert user %q: %w", username, err)
		}
	}
	if err := finishImmediateTransaction(ctx, conn, true); err != nil {
		return fmt.Errorf("commit user traffic batch: %w", err)
	}
	committed = true
	return nil
}

// ListUserEmailTraffic 返回所有 (server_id, email) 流量行 — 给 /api/admin/traffic/user-nodes 用。
func (r *TrafficRepository) ListUserEmailTraffic(ctx context.Context) ([]UserEmailTraffic, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	// Uplink/Downlink 返回本周期增量(减去月度重置抬起的基线),与 user_traffic 的口径一致;
	// TotalUplink/TotalDownlink 仍是不受重置影响的历史累计。
	rows, err := r.db.QueryContext(ctx, `SELECT id, server_id, email, uplink - cycle_base_uplink, downlink - cycle_base_downlink, total_uplink, total_downlink, last_uplink, last_downlink, cycle_start, updated_at FROM user_email_traffic`)
	if err != nil {
		return nil, fmt.Errorf("query user email traffic: %w", err)
	}
	defer rows.Close()
	var out []UserEmailTraffic
	for rows.Next() {
		var t UserEmailTraffic
		if err := rows.Scan(&t.ID, &t.ServerID, &t.Email, &t.Uplink, &t.Downlink, &t.TotalUplink, &t.TotalDownlink, &t.LastUplink, &t.LastDownlink, &t.CycleStart, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user email traffic: %w", err)
		}
		t.Uplink = max(t.Uplink, 0)
		t.Downlink = max(t.Downlink, 0)
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetUserEmailTraffic returns one exact (server, client email) counter row.
// A missing row is not an error because a newly provisioned client may not have
// produced traffic before the reconciler's first pass.
func (r *TrafficRepository) GetUserEmailTraffic(ctx context.Context, serverID int64, email string) (*UserEmailTraffic, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	email = strings.TrimSpace(email)
	if serverID <= 0 || email == "" {
		return nil, ErrManagedInvalidArgument
	}
	var traffic UserEmailTraffic
	err := r.db.QueryRowContext(ctx, `SELECT id, server_id, email,
       uplink - cycle_base_uplink, downlink - cycle_base_downlink,
       total_uplink, total_downlink, last_uplink, last_downlink,
       cycle_start, updated_at
FROM user_email_traffic WHERE server_id = ? AND email = ?`, serverID, email).Scan(
		&traffic.ID, &traffic.ServerID, &traffic.Email, &traffic.Uplink,
		&traffic.Downlink, &traffic.TotalUplink, &traffic.TotalDownlink,
		&traffic.LastUplink, &traffic.LastDownlink, &traffic.CycleStart,
		&traffic.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user email traffic: %w", err)
	}
	traffic.Uplink = max(traffic.Uplink, 0)
	traffic.Downlink = max(traffic.Downlink, 0)
	return &traffic, nil
}

// 返回服务器的所有用户流量记录。
func (r *TrafficRepository) GetUserTrafficByServer(ctx context.Context, serverID int64) ([]UserTraffic, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `SELECT id, server_id, username, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, cycle_start, updated_at
		FROM user_traffic WHERE server_id = ? ORDER BY username`
	rows, err := r.db.QueryContext(ctx, query, serverID)
	if err != nil {
		return nil, fmt.Errorf("query user traffic: %w", err)
	}
	defer rows.Close()

	var results []UserTraffic
	for rows.Next() {
		var t UserTraffic
		if err := rows.Scan(&t.ID, &t.ServerID, &t.Username, &t.Uplink, &t.Downlink, &t.TotalUplink, &t.TotalDownlink, &t.LastUplink, &t.LastDownlink, &t.CycleStart, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user traffic: %w", err)
		}
		results = append(results, t)
	}

	return results, nil
}

// 返回所有用户流量记录。
func (r *TrafficRepository) GetAllUserTraffic(ctx context.Context) ([]UserTraffic, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `SELECT id, server_id, username, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, cycle_start, updated_at
		FROM user_traffic ORDER BY username, server_id`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("query all user traffic: %w", err)
	}
	defer rows.Close()

	var results []UserTraffic
	for rows.Next() {
		var t UserTraffic
		if err := rows.Scan(&t.ID, &t.ServerID, &t.Username, &t.Uplink, &t.Downlink, &t.TotalUplink, &t.TotalDownlink, &t.LastUplink, &t.LastDownlink, &t.CycleStart, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user traffic: %w", err)
		}
		results = append(results, t)
	}

	return results, nil
}

// 返回所有服务器上特定用户的所有流量记录。
func (r *TrafficRepository) GetUserTrafficByUsername(ctx context.Context, username string) ([]UserTraffic, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	if username == "" {
		return nil, errors.New("username is required")
	}

	const query = `SELECT id, server_id, username, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, cycle_start, updated_at
		FROM user_traffic WHERE username = ? ORDER BY server_id`
	rows, err := r.db.QueryContext(ctx, query, username)
	if err != nil {
		return nil, fmt.Errorf("query user traffic by username: %w", err)
	}
	defer rows.Close()

	var results []UserTraffic
	for rows.Next() {
		var t UserTraffic
		if err := rows.Scan(&t.ID, &t.ServerID, &t.Username, &t.Uplink, &t.Downlink, &t.TotalUplink, &t.TotalDownlink, &t.LastUplink, &t.LastDownlink, &t.CycleStart, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user traffic: %w", err)
		}
		results = append(results, t)
	}

	return results, nil
}

// 重置用户在所有服务器上的当前周期流量。
//
// 两张表口径必须一起归零,否则会撕裂:面板/订阅头读 user_traffic(已归零),而套餐配了 node_multipliers 时
// 超限判定读 user_email_traffic —— 后者不归零的话,重置当轮就会"恢复入站→按累计值重新判超限→再踢出"。
//
// user_email_traffic 走基线而非清零:把 uplink/downlink 的当前值抬进 cycle_base_*,判定只看差值。
// 这样 total_* 的历史累计得以保留,collector 的 `uplink = uplink + delta` 累加逻辑也无需改动。
func resetUserTrafficCycleTx(ctx context.Context, tx *sql.Tx, username string, automaticResetAt *time.Time) error {
	const userStmt = `UPDATE user_traffic SET uplink = 0, downlink = 0, cycle_start = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE username = ?`
	if _, err := tx.ExecContext(ctx, userStmt, username); err != nil {
		return fmt.Errorf("reset user traffic cycle: %w", err)
	}

	// WHERE 必须与 GetUserWeightedTraffic 的扫描条件严格一致,确保"判定看得见的行"都被抬了基线。
	// 转义 `_`(防跨用户串味)+ 显式覆盖 `<user>__...` 和 `<user>-<tag>` 两种子账号形态 + user_subaccounts 精确集。
	esc := escapeLikePattern(username)
	const emailStmt = `UPDATE user_email_traffic
		SET cycle_base_uplink = uplink, cycle_base_downlink = downlink,
		    billable_bytes = 0, billable_fraction = 0, billable_initialized = 1,
		    cycle_start = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
		WHERE email = ?
		   OR email LIKE ? ESCAPE '\'
		   OR email LIKE ? ESCAPE '\'
		   OR email IN (SELECT email FROM user_subaccounts WHERE username = ?)
		   OR billable_username = ?`
	if _, err := tx.ExecContext(ctx, emailStmt, username, esc+`\_\_%`, esc+`-%`, username, username); err != nil {
		return fmt.Errorf("reset user email traffic cycle: %w", err)
	}

	if automaticResetAt != nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET last_reset_at = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
			*automaticResetAt, username); err != nil {
			return fmt.Errorf("update user last_reset_at: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_traffic_threshold_notified WHERE username = ?`, username); err != nil {
		return fmt.Errorf("clear user traffic threshold notification: %w", err)
	}
	return nil
}

func (r *TrafficRepository) resetUserTrafficCycle(ctx context.Context, username string, automaticResetAt *time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if username == "" {
		return errors.New("username is required")
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reset user traffic cycle: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := resetUserTrafficCycleTx(ctx, tx, username, automaticResetAt); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reset user traffic cycle: %w", err)
	}
	return nil
}

// ResetUserTrafficCycle clears a cycle manually. It also clears the 80% marker,
// but deliberately leaves last_reset_at unchanged so a manual reset cannot
// suppress the next configured calendar reset.
func (r *TrafficRepository) ResetUserTrafficCycle(ctx context.Context, username string) error {
	return r.resetUserTrafficCycle(ctx, username, nil)
}

// ResetUserTrafficCycleAt performs the automatic cycle reset and records its
// timestamp in the same transaction as both traffic tables and the warning marker.
func (r *TrafficRepository) ResetUserTrafficCycleAt(ctx context.Context, username string, resetAt time.Time) error {
	if resetAt.IsZero() {
		return errors.New("reset time is required")
	}
	return r.resetUserTrafficCycle(ctx, username, &resetAt)
}

// ResetAllNodeTrafficCycleAt performs the automatic monthly cycle reset for all nodes on the 1st of the month.
// It archives the closing period's traffic into node_traffic_snapshots, resets cycle counters (uplink, downlink)
// to 0 in node_traffic while preserving last_uplink and last_downlink for continuous delta calculation,
// and records the reset timestamp in system_settings.
func (r *TrafficRepository) ResetAllNodeTrafficCycleAt(ctx context.Context, resetAt time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if resetAt.IsZero() {
		return errors.New("reset time is required")
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reset all node traffic cycle: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Archive closing period snapshot for the preceding date
	snapshotDate := resetAt.AddDate(0, 0, -1).Format("2006-01-02")
	const snapshotStmt = `
INSERT OR REPLACE INTO node_traffic_snapshots (server_id, tag, type, date, uplink, downlink)
SELECT server_id, tag, type, ?, uplink, downlink FROM node_traffic`
	if _, err := tx.ExecContext(ctx, snapshotStmt, snapshotDate); err != nil {
		return fmt.Errorf("archive node traffic snapshot: %w", err)
	}

	// Reset cycle uplink and downlink to 0
	const resetStmt = `UPDATE node_traffic SET uplink = 0, downlink = 0, updated_at = CURRENT_TIMESTAMP`
	if _, err := tx.ExecContext(ctx, resetStmt); err != nil {
		return fmt.Errorf("reset node traffic: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reset all node traffic cycle: %w", err)
	}

	// Record timestamp in system_settings
	if err := r.SetSystemSetting(ctx, "last_node_traffic_reset_at", resetAt.Format(time.RFC3339)); err != nil {
		log.Printf("[TrafficRepository] failed to save last_node_traffic_reset_at: %v", err)
	}

	return nil
}

// UpdateUserLastResetAt 记录用户最近一次按 reset_day 触发的流量周期重置时间。
// CheckAll 用这个时间戳判定"本周期是否已重置过",确保 enforcer 每 5 分钟跑一次时不反复 reset。
func (r *TrafficRepository) UpdateUserLastResetAt(ctx context.Context, username string, t time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if username == "" {
		return errors.New("username is required")
	}
	const stmt = `UPDATE users SET last_reset_at = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`
	_, err := r.db.ExecContext(ctx, stmt, t, username)
	if err != nil {
		return fmt.Errorf("update user last_reset_at: %w", err)
	}
	return nil
}

// UpdateUserResetDay 修正用户的每月重置日(1-31)。
// 用于自愈历史脏数据:is_reset=1 但 reset_day=0 的用户永远不会触发重置。
func (r *TrafficRepository) UpdateUserResetDay(ctx context.Context, username string, day int) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if username == "" {
		return errors.New("username is required")
	}
	if day < 1 || day > 31 {
		return fmt.Errorf("invalid reset day: %d", day)
	}
	const stmt = `UPDATE users SET reset_day = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`
	_, err := r.db.ExecContext(ctx, stmt, day, username)
	if err != nil {
		return fmt.Errorf("update user reset_day: %w", err)
	}
	return nil
}

// UpdateRemoteServerLastTrafficResetAt 记录服务器最近一次按 traffic_reset_day 自动重置流量的时间。
// enforcer 用它判定"本周期是否已重置过",避免每轮 CheckAll(默认 2 分钟)反复 reset。
func (r *TrafficRepository) UpdateRemoteServerLastTrafficResetAt(ctx context.Context, id int64, t time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}
	const stmt = `UPDATE remote_servers SET last_traffic_reset_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`
	_, err := r.db.ExecContext(ctx, stmt, t, id)
	if err != nil {
		return fmt.Errorf("update remote server last_traffic_reset_at: %w", err)
	}
	return nil
}

// ResetRemoteServerTrafficCycle 把服务器"已用流量"逻辑归零 —— 与手动"重置流量"按钮同一套算法:
// offset = 0 - 当前聚合用量。对 system / xray 两种 source 统一(GetServerTrafficUsed 内部按 source 分流),
// 只改 traffic_used_offset,不清 system_cycle / node_traffic(物理累计保留,后续增量继续从 0 涨)。
func (r *TrafficRepository) ResetRemoteServerTrafficCycle(ctx context.Context, serverID int64) error {
	return r.resetRemoteServerTrafficCycle(ctx, serverID, nil)
}

// ResetRemoteServerTrafficCycleAt updates the logical traffic offset, the
// calendar reset timestamp and the server warning marker atomically.
func (r *TrafficRepository) ResetRemoteServerTrafficCycleAt(ctx context.Context, serverID int64, resetAt time.Time) error {
	if resetAt.IsZero() {
		return errors.New("reset time is required")
	}
	return r.resetRemoteServerTrafficCycle(ctx, serverID, &resetAt)
}

func (r *TrafficRepository) resetRemoteServerTrafficCycle(ctx context.Context, serverID int64, resetAt *time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if serverID <= 0 {
		return errors.New("server id is required")
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reset remote server traffic cycle: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	aggregated, err := getServerTrafficUsed(ctx, tx, serverID)
	if err != nil {
		return fmt.Errorf("get server traffic used: %w", err)
	}
	if resetAt == nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE remote_servers SET traffic_used_offset = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`,
			-aggregated, serverID); err != nil {
			return fmt.Errorf("reset remote server traffic offset: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx,
			`UPDATE remote_servers SET traffic_used_offset = ?, last_traffic_reset_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`,
			-aggregated, *resetAt, serverID); err != nil {
			return fmt.Errorf("reset remote server traffic offset and timestamp: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_threshold_notified WHERE server_id = ?`, serverID); err != nil {
		return fmt.Errorf("clear remote server traffic threshold notification: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reset remote server traffic cycle: %w", err)
	}
	return nil
}
