package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// is_active=0 表示已下线(凭据保留供续费恢复),=1 表示已下发到 inbound + routing rule.user。
type UserSubaccount struct {
	ID                int64
	Username          string
	RoutedNodeID      int64
	Email             string
	CredentialJSON    string
	IsActive          bool
	RevokePending     bool
	ActivationPending bool
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// ClearNegativeTrafficUsedOffsetsAfterReset 紧急修复 — 配套 ResetTrafficTotalsForXrayBootTimeMigration。
//
// traffic_used_offset 字段记录用户手动校准的累计偏移。**负 offset** 通常是用户点了 admin UI 上的
// "重置流量"按钮 → 把当时累计的负数填进去,显示 used = 0,从那一刻起算。
// 但 reset migration 已经把 uplink/downlink 改成 last_*(等效又做了一次 reset),负 offset 叠加
// → used = (小值 + 大负数) - snap → 大负数 → clamp 0 → 服务器视图"已用 0"假象。
//
// 修复:把所有 server 的负 offset 清零,正 offset 保留(那是用户记账的累计基线,有保留价值)。
// 用 flag 防重复跑。
func (r *TrafficRepository) ClearNegativeTrafficUsedOffsetsAfterReset(ctx context.Context) (n int64, alreadyDone bool, err error) {
	const flagKey = "traffic_offset_clear_negative_v1_done"
	if v, gerr := r.GetSystemSetting(ctx, flagKey); gerr == nil && v == "1" {
		return 0, true, nil
	}
	res, eerr := r.db.ExecContext(ctx, `UPDATE remote_servers SET traffic_used_offset = 0 WHERE traffic_used_offset < 0`)
	if eerr != nil {
		return 0, false, fmt.Errorf("clear negative offsets: %w", eerr)
	}
	n, _ = res.RowsAffected()
	if serr := r.SetSystemSetting(ctx, flagKey, "1"); serr != nil {
		return n, false, fmt.Errorf("set flag: %w", serr)
	}
	return n, false, nil
}

// ResyncSnapshotsAfterReset 已废弃 — 改用 RestoreNodeTrafficFromSnapshots 真正反推恢复。
// 保留接口供 main.go 调用兼容,直接返回 alreadyDone=true 跳过。
func (r *TrafficRepository) ResyncSnapshotsAfterReset(ctx context.Context) (n int64, alreadyDone bool, err error) {
	return 0, true, nil
}

// RestoreNodeTrafficFromSnapshots 从 node_traffic_snapshots 表反推恢复 reset 前的 node_traffic.uplink/downlink。
//
// 原理:CreateDailySnapshots 每天把 node_traffic 表的 uplink/downlink(cycle delta 累加)快照到
// node_traffic_snapshots,所以历史 snapshot 完整保留了 reset 前的累计值。reset migration 把
// node_traffic.uplink/downlink 改成 last_*(当前 xray cumulative,很小),snapshot 没动。
// 取每个 (server, tag) 历史 snapshot 中 (uplink + downlink) 最大值,反写到 node_traffic —
// 等同于"恢复到 reset 前最近一次完整快照的累计"。
//
// 注意只动 uplink/downlink,不动 last_*:
//   - last_* 是 xray 当前 cumulative,collector 算 delta 用,改了会让下次 tick 算错
//   - 恢复后 collector 下次 tick:delta = current_xray - last (保持 = 当前 xray cumulative) = 真实增量
//   - 用户视角:node_traffic.uplink/downlink 恢复成 reset 前的累计 + 后续真实增量
//
// 选 max(uplink+downlink) 而非 max(date):
//   - reset 后 today snapshot 会被 reset 后的小值污染(CreateDailySnapshots 直接读 node_traffic
//     当前小值写 snapshot)
//   - cumulative 单调递增,reset 前的 snapshot 值远大于 reset 后 → max 自动选 reset 前最大值,绕开污染
//
// 用 flag `traffic_restore_v1_done` 防重复跑。
func (r *TrafficRepository) RestoreNodeTrafficFromSnapshots(ctx context.Context) (n int64, alreadyDone bool, err error) {
	const flagKey = "traffic_restore_node_v1_done"
	if v, gerr := r.GetSystemSetting(ctx, flagKey); gerr == nil && v == "1" {
		return 0, true, nil
	}
	const stmt = `
UPDATE node_traffic
SET uplink = COALESCE((SELECT s.uplink FROM node_traffic_snapshots s
                       WHERE s.server_id = node_traffic.server_id
                         AND s.tag = node_traffic.tag
                       ORDER BY (s.uplink + s.downlink) DESC LIMIT 1), uplink),
    downlink = COALESCE((SELECT s.downlink FROM node_traffic_snapshots s
                         WHERE s.server_id = node_traffic.server_id
                           AND s.tag = node_traffic.tag
                         ORDER BY (s.uplink + s.downlink) DESC LIMIT 1), downlink)
WHERE EXISTS (SELECT 1 FROM node_traffic_snapshots s
              WHERE s.server_id = node_traffic.server_id
                AND s.tag = node_traffic.tag);`
	res, eerr := r.db.ExecContext(ctx, stmt)
	if eerr != nil {
		return 0, false, fmt.Errorf("restore node_traffic from snapshots: %w", eerr)
	}
	n, _ = res.RowsAffected()
	if serr := r.SetSystemSetting(ctx, flagKey, "1"); serr != nil {
		return n, false, fmt.Errorf("set restore flag: %w", serr)
	}
	return n, false, nil
}

// RestoreUserTrafficFromSnapshots 跟 RestoreNodeTrafficFromSnapshots 同款,对 user_traffic 表
// 从 user_traffic_snapshots 反推恢复。key 维度换 (server_id, username)。
func (r *TrafficRepository) RestoreUserTrafficFromSnapshots(ctx context.Context) (n int64, alreadyDone bool, err error) {
	const flagKey = "traffic_restore_user_v1_done"
	if v, gerr := r.GetSystemSetting(ctx, flagKey); gerr == nil && v == "1" {
		return 0, true, nil
	}
	const stmt = `
UPDATE user_traffic
SET uplink = COALESCE((SELECT s.uplink FROM user_traffic_snapshots s
                       WHERE s.server_id = user_traffic.server_id
                         AND s.username = user_traffic.username
                       ORDER BY (s.uplink + s.downlink) DESC LIMIT 1), uplink),
    downlink = COALESCE((SELECT s.downlink FROM user_traffic_snapshots s
                         WHERE s.server_id = user_traffic.server_id
                           AND s.username = user_traffic.username
                         ORDER BY (s.uplink + s.downlink) DESC LIMIT 1), downlink)
WHERE EXISTS (SELECT 1 FROM user_traffic_snapshots s
              WHERE s.server_id = user_traffic.server_id
                AND s.username = user_traffic.username);`
	res, eerr := r.db.ExecContext(ctx, stmt)
	if eerr != nil {
		return 0, false, fmt.Errorf("restore user_traffic from snapshots: %w", eerr)
	}
	n, _ = res.RowsAffected()
	if serr := r.SetSystemSetting(ctx, flagKey, "1"); serr != nil {
		return n, false, fmt.Errorf("set restore flag: %w", serr)
	}
	return n, false, nil
}

// ResetTrafficTotalsForXrayBootTimeMigration 一次性数据修复 — 配套 collector 切到 xray_boot_time
// 重启检测的新算法。3 张流量表的 `total_*` 是历史"启发式重启检测"误判累加的脏数据,
// 切到新算法后这部分总要清,否则前端展示一直带历史误差。
//
// 把每行的 total_* 清零、uplink/downlink 对齐 last_*,保留 last_* 作为下一轮 delta 的 baseline。
// 用 system_settings 的 flag 防重复跑,首次启动时调用一次即可。
//
// 返回三表受影响行数 + flag 是否已经存在(已存在 → 跳过)。
func (r *TrafficRepository) ResetTrafficTotalsForXrayBootTimeMigration(ctx context.Context) (n int64, alreadyDone bool, err error) {
	const flagKey = "traffic_total_reset_v2_done"
	if v, gerr := r.GetSystemSetting(ctx, flagKey); gerr == nil && v == "1" {
		return 0, true, nil
	}
	const stmt = `
UPDATE user_email_traffic SET total_uplink = 0, total_downlink = 0, uplink = last_uplink, downlink = last_downlink;
UPDATE user_traffic       SET total_uplink = 0, total_downlink = 0, uplink = last_uplink, downlink = last_downlink;
UPDATE node_traffic       SET total_uplink = 0, total_downlink = 0, uplink = last_uplink, downlink = last_downlink;`
	// SQLite Exec 支持多语句执行(modernc.org/sqlite),三表一次写完
	res, eerr := r.db.ExecContext(ctx, stmt)
	if eerr != nil {
		return 0, false, fmt.Errorf("reset traffic totals: %w", eerr)
	}
	n, _ = res.RowsAffected()
	if serr := r.SetSystemSetting(ctx, flagKey, "1"); serr != nil {
		// 标志写失败不致命 — 下次启动会重跑,SQL 幂等,损失只是再 reset 一次最新 last(可能丢几秒 delta)。
		return n, false, fmt.Errorf("set migration flag: %w", serr)
	}
	return n, false, nil
}

// BackfillRoutedCreatorSubaccounts 给所有 routed 节点补 creator 自己的 user_subaccounts 行。
// 老代码 routed_outbound.create 时只写"占位 admin client",没给 creator 自己写子账号,
// 导致 ResolveUsernameByEmail 走 _admin__ 兜底 fallback,多 admin 系统下归属错乱。
//
// 这里幂等地一次性补:用 nodes 表里已存的 routed_admin_email + routed_admin_credential
// 直接写到 user_subaccounts(username=nodes.username,即父节点 owner = creator)。
// 老的 _admin__ 占位 email 不动 — agent inbound + routing rule 继续工作,本步只让流量归属走子账号查询命中。
//
// 返回新写入的行数。NOT EXISTS 保护:已有的不重复写。
// BackfillUserResetFromPackage 一次性把「套餐开了按月重置、但用户行 is_reset=0」的存量用户按套餐刷回。
// 历史 bug:web 绑定套餐只用请求体的 is_reset(前端恒发 false),导致套餐的按月重置对存量用户从未生效。
// 新版允许管理员显式关闭用户级重置,因此必须用持久化 flag 保证 UPDATE 终身只执行一次。
func (r *TrafficRepository) BackfillUserResetFromPackage(ctx context.Context) (n int64, alreadyDone bool, err error) {
	if r == nil || r.db == nil {
		return 0, false, errors.New("traffic repository not initialized")
	}
	const flagKey = "user_reset_from_package_v1_done"
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, fmt.Errorf("begin user reset backfill: %w", err)
	}
	defer tx.Rollback()

	var flag string
	if qerr := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key = ?", flagKey).Scan(&flag); qerr != nil && qerr != sql.ErrNoRows {
		return 0, false, fmt.Errorf("read user reset backfill flag: %w", qerr)
	}
	if flag == "1" {
		return 0, true, nil
	}

	res, err := tx.ExecContext(ctx, `
UPDATE users
SET is_reset = 1,
    reset_day = (SELECT p.reset_day FROM packages p WHERE p.id = users.package_id)
WHERE package_id IS NOT NULL AND package_id > 0
  AND COALESCE(is_reset, 0) = 0
  AND EXISTS (
      SELECT 1 FROM packages p
      WHERE p.id = users.package_id AND p.is_reset = 1 AND p.reset_day BETWEEN 1 AND 31
  )`)
	if err != nil {
		return 0, false, fmt.Errorf("backfill user reset from package: %w", err)
	}
	n, _ = res.RowsAffected()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO system_settings (key, value, updated_at)
VALUES (?, '1', CURRENT_TIMESTAMP)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`, flagKey); err != nil {
		return 0, false, fmt.Errorf("set user reset backfill flag: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, false, fmt.Errorf("commit user reset backfill: %w", err)
	}
	return n, false, nil
}

func (r *TrafficRepository) BackfillRoutedCreatorSubaccounts(ctx context.Context) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	const stmt = `
INSERT INTO user_subaccounts (username, routed_node_id, email, credential_json, is_active, created_at, updated_at)
SELECT n.username, n.id, n.routed_admin_email, n.routed_admin_credential, 1,
       CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM nodes n
WHERE n.node_type = 'routed'
  AND n.username IS NOT NULL AND n.username != ''
  AND n.routed_admin_email IS NOT NULL AND n.routed_admin_email != ''
  AND n.routed_admin_credential IS NOT NULL AND n.routed_admin_credential != ''
  AND NOT EXISTS (
    SELECT 1 FROM user_subaccounts s
    WHERE s.username = n.username AND s.routed_node_id = n.id
  )`
	res, err := r.db.ExecContext(ctx, stmt)
	if err != nil {
		return 0, fmt.Errorf("backfill routed creator subaccounts: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// UpsertUserSubaccount 新建或更新一个子账号。续费时若已存在,credential 不变(由调用方决定);
// 这里只负责持久化传入字段。
func (r *TrafficRepository) UpsertUserSubaccount(ctx context.Context, sa UserSubaccount) (int64, error) {
	active := 0
	if sa.IsActive {
		active = 1
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO user_subaccounts (username, routed_node_id, email, credential_json, is_active, revoke_pending, activation_pending, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 0, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		ON CONFLICT(routed_node_id, username) DO UPDATE SET
			email = excluded.email,
			credential_json = excluded.credential_json,
			is_active = excluded.is_active,
			revoke_pending = CASE WHEN excluded.is_active = 1 THEN 0 ELSE user_subaccounts.revoke_pending END,
			activation_pending = CASE WHEN excluded.is_active = 1 THEN 0 ELSE user_subaccounts.activation_pending END,
			updated_at = CURRENT_TIMESTAMP
	`, sa.Username, sa.RoutedNodeID, sa.Email, sa.CredentialJSON, active)
	if err != nil {
		return 0, err
	}
	if sa.ID > 0 {
		r.invalidateTrafficBillingCache()
		return sa.ID, nil
	}
	id, _ := res.LastInsertId()
	r.invalidateTrafficBillingCache()
	return id, nil
}

// ReserveUserSubaccount durably records cleanup material before a routed
// client becomes usable. Existing active bindings are left unchanged.
func (r *TrafficRepository) ReserveUserSubaccount(ctx context.Context, sa UserSubaccount) error {
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO user_subaccounts (username, routed_node_id, email, credential_json, is_active, revoke_pending, activation_pending, created_at, updated_at)
		VALUES (?, ?, ?, ?, 0, 0, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		ON CONFLICT(routed_node_id, username) DO NOTHING
	`, sa.Username, sa.RoutedNodeID, sa.Email, sa.CredentialJSON)
	if err == nil {
		if affected, _ := res.RowsAffected(); affected > 0 {
			r.invalidateTrafficBillingCache()
		}
	}
	return err
}

func (r *TrafficRepository) GetUserSubaccount(ctx context.Context, routedNodeID int64, username string) (*UserSubaccount, error) {
	var sa UserSubaccount
	var active, revokePending, activationPending int
	err := r.db.QueryRowContext(ctx, `
		SELECT id, username, routed_node_id, email, credential_json, is_active, revoke_pending, activation_pending, created_at, updated_at
		FROM user_subaccounts WHERE routed_node_id = ? AND username = ?
	`, routedNodeID, username).Scan(&sa.ID, &sa.Username, &sa.RoutedNodeID, &sa.Email, &sa.CredentialJSON, &active, &revokePending, &activationPending, &sa.CreatedAt, &sa.UpdatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	sa.IsActive = active == 1
	sa.RevokePending = revokePending == 1
	sa.ActivationPending = activationPending == 1
	return &sa, nil
}

func (r *TrafficRepository) ListUserSubaccounts(ctx context.Context, username string) ([]UserSubaccount, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, username, routed_node_id, email, credential_json, is_active, revoke_pending, activation_pending, created_at, updated_at
		FROM user_subaccounts WHERE username = ? ORDER BY routed_node_id
	`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserSubaccount
	for rows.Next() {
		var sa UserSubaccount
		var active, revokePending, activationPending int
		if err := rows.Scan(&sa.ID, &sa.Username, &sa.RoutedNodeID, &sa.Email, &sa.CredentialJSON, &active, &revokePending, &activationPending, &sa.CreatedAt, &sa.UpdatedAt); err != nil {
			return nil, err
		}
		sa.IsActive = active == 1
		sa.RevokePending = revokePending == 1
		sa.ActivationPending = activationPending == 1
		out = append(out, sa)
	}
	return out, rows.Err()
}

// SubaccountRef 是流量归因用的精简子账号行(email → routed 节点 + 归属 user)。
type SubaccountRef struct {
	Email        string
	Username     string
	RoutedNodeID int64
	IsActive     bool
}

// ListAllSubaccounts 返回全部 user_subaccounts(**忽略 is_active**),供流量归因用。
// 归因必须涵盖被停用的子账号 email——历史流量仍属该 routed 节点,绝不能落到父入站(否则双算)。
func (r *TrafficRepository) ListAllSubaccounts(ctx context.Context) ([]SubaccountRef, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	rows, err := r.db.QueryContext(ctx, `SELECT email, username, routed_node_id, is_active FROM user_subaccounts`)
	if err != nil {
		return nil, fmt.Errorf("list all subaccounts: %w", err)
	}
	defer rows.Close()
	var out []SubaccountRef
	for rows.Next() {
		var s SubaccountRef
		var active int
		if err := rows.Scan(&s.Email, &s.Username, &s.RoutedNodeID, &active); err != nil {
			return nil, err
		}
		s.IsActive = active == 1
		if s.Email != "" {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// RoutedAdminRef 是 routed 节点的 admin 占位 email → 节点 + 创建者。
type RoutedAdminRef struct {
	Email    string
	NodeID   int64
	Username string
}

// ListRoutedAdminEmailNodes 返回所有 routed 节点的 (routed_admin_email, id, username)。
// admin 占位 client 直连 routed 出站的流量(email 前缀 _admin__)应归该 routed 节点,而非父入站。
func (r *TrafficRepository) ListRoutedAdminEmailNodes(ctx context.Context) ([]RoutedAdminRef, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	rows, err := r.db.QueryContext(ctx, `SELECT COALESCE(routed_admin_email,''), id, username FROM nodes WHERE node_type='routed' AND COALESCE(routed_admin_email,'') != ''`)
	if err != nil {
		return nil, fmt.Errorf("list routed admin emails: %w", err)
	}
	defer rows.Close()
	var out []RoutedAdminRef
	for rows.Next() {
		var a RoutedAdminRef
		if err := rows.Scan(&a.Email, &a.NodeID, &a.Username); err != nil {
			return nil, err
		}
		if a.Email != "" {
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

func (r *TrafficRepository) ListSubaccountsByRoutedNode(ctx context.Context, routedNodeID int64) ([]UserSubaccount, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, username, routed_node_id, email, credential_json, is_active, revoke_pending, activation_pending, created_at, updated_at
		FROM user_subaccounts WHERE routed_node_id = ? ORDER BY username
	`, routedNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserSubaccount
	for rows.Next() {
		var sa UserSubaccount
		var active, revokePending, activationPending int
		if err := rows.Scan(&sa.ID, &sa.Username, &sa.RoutedNodeID, &sa.Email, &sa.CredentialJSON, &active, &revokePending, &activationPending, &sa.CreatedAt, &sa.UpdatedAt); err != nil {
			return nil, err
		}
		sa.IsActive = active == 1
		sa.RevokePending = revokePending == 1
		sa.ActivationPending = activationPending == 1
		out = append(out, sa)
	}
	return out, rows.Err()
}

// ListActiveSubaccountsByServerName 用于 limiter 下发:列出某 server 上所有 active 子账号
// 以及其挂的 inbound_tag(继承自父物理节点)和 routed/parent 节点 ID。
type ActiveSubaccountForLimiter struct {
	Username      string
	Email         string
	InboundTag    string
	RoutedNodeID  int64
	ParentNodeID  int64
	RevokePending bool
}

func (r *TrafficRepository) ListActiveSubaccountsByServerName(ctx context.Context, serverName string) ([]ActiveSubaccountForLimiter, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT sa.username, sa.email, COALESCE(n.inbound_tag, ''), sa.routed_node_id, COALESCE(n.parent_node_id, 0), sa.revoke_pending
		FROM user_subaccounts sa
		INNER JOIN nodes n ON sa.routed_node_id = n.id
		WHERE (sa.is_active = 1 OR sa.revoke_pending = 1 OR sa.activation_pending = 1)
		  AND n.original_server = ? AND n.node_type = 'routed'
	`, serverName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActiveSubaccountForLimiter
	for rows.Next() {
		var a ActiveSubaccountForLimiter
		var pending int
		if err := rows.Scan(&a.Username, &a.Email, &a.InboundTag, &a.RoutedNodeID, &a.ParentNodeID, &pending); err != nil {
			return nil, err
		}
		a.RevokePending = pending == 1
		if a.InboundTag == "" {
			continue
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListServerIDsForUserSubaccounts 返回该用户所有 active routed 子账号所在的 remote_server id。
// 限速下发收集服务器时,主账号走 user_inbound_configs(物理),子账号在 user_subaccounts ——
// 只有 routed 子账号、没有物理 inbound 的用户,光查 inbound_configs 会漏掉这些 server。
func (r *TrafficRepository) ListServerIDsForUserSubaccounts(ctx context.Context, username string) ([]int64, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT rs.id
		FROM user_subaccounts sa
		INNER JOIN nodes n ON sa.routed_node_id = n.id
		INNER JOIN remote_servers rs ON rs.name = n.original_server
		WHERE (sa.is_active = 1 OR sa.revoke_pending = 1 OR sa.activation_pending = 1)
		  AND sa.username = ? AND n.node_type = 'routed'
		  AND rs.deleted_at IS NULL
	`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// InboundNodeRef:一个 (inbound_tag → node) 映射条目,供限速下发反查 per-node 覆盖用。
// ParentID = 0 表示物理节点;> 0 表示 routed 子节点,继承父物理节点的 per-node 覆盖。
type InboundNodeRef struct {
	InboundTag string
	NodeID     int64
	ParentID   int64
	NodeType   string // "physical" 或 "routed"
}

// ListInboundNodeRefsForServer 查该 server 上所有有 inbound_tag 的节点,供 limiter 下发反查用。
// 同一 inbound_tag 上可能有多条(physical + routed),调用方按 NodeType 区分:
// 主账号(走原 inbound)用 physical 行;routed 子账号(走 routed inbound)用 routed 行。
func (r *TrafficRepository) ListInboundNodeRefsForServer(ctx context.Context, serverName string) ([]InboundNodeRef, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT COALESCE(inbound_tag, ''), id, COALESCE(parent_node_id, 0), COALESCE(node_type, 'physical')
		 FROM nodes
		 WHERE original_server = ? AND inbound_tag IS NOT NULL AND inbound_tag != ''`,
		serverName)
	if err != nil {
		return nil, fmt.Errorf("list inbound node refs: %w", err)
	}
	defer rows.Close()
	var out []InboundNodeRef
	for rows.Next() {
		var ref InboundNodeRef
		if err := rows.Scan(&ref.InboundTag, &ref.NodeID, &ref.ParentID, &ref.NodeType); err != nil {
			continue
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

// SetSubaccountActive 切换 is_active(下线/恢复),不动 credential。恢复成功时
// 同时清除未完成的 revoke 标记；普通下线由专用 revoke API 保留 pending。
func (r *TrafficRepository) SetSubaccountActive(ctx context.Context, id int64, active bool) error {
	v := 0
	if active {
		v = 1
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE user_subaccounts SET is_active = ?,
			revoke_pending = CASE WHEN ? = 1 THEN 0 ELSE revoke_pending END,
			activation_pending = CASE WHEN ? = 1 THEN 0 ELSE activation_pending END,
			updated_at = CURRENT_TIMESTAMP WHERE id = ?`, v, v, v, id)
	return err
}

func (r *TrafficRepository) DeleteUserSubaccount(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM user_subaccounts WHERE id = ?`, id)
	if err == nil {
		if affected, _ := res.RowsAffected(); affected > 0 {
			r.invalidateTrafficBillingCache()
		}
	}
	return err
}

// ListSubaccountEmailToUsername 一次性拉所有子账号 email → 父用户名的映射。
// 适合每日通知 / 报表这种"一次跑、需要把流量按主账号聚合"的场景,避免对每条流量逐行查 DB。
func (r *TrafficRepository) ListSubaccountEmailToUsername(ctx context.Context) (map[string]string, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	rows, err := r.db.QueryContext(ctx, `SELECT email, username FROM user_subaccounts`)
	if err != nil {
		return nil, fmt.Errorf("list subaccount mappings: %w", err)
	}
	defer rows.Close()
	m := make(map[string]string)
	for rows.Next() {
		var email, username string
		if err := rows.Scan(&email, &username); err != nil {
			return nil, fmt.Errorf("scan subaccount mapping: %w", err)
		}
		if email != "" && username != "" {
			m[email] = username
		}
	}
	return m, nil
}

// ResolveUsernameByEmail 把 Xray 上报的 stats.User key (email) 反查到 RelayDock 用户名。
// 优先级:
//  1. user_subaccounts.email → username (子账号路径,包括 admin 把自己作为 routed 子账号的情况)
//  2. _admin__ 占位 email 没命中 user_subaccounts → 反查 nodes.routed_admin_email 找到对应 routed 节点,
//     归属给系统 admin owner(GetSystemNodeOwner)— admin 自己用占位 client 直连的流量归 admin
//  3. users.email 反查(主账号 inbound 凭据有时把 client.email 设成主账号 email)
//  4. 否则按 "<username>__<tag>" 取首段 / 原值兜底
//
// 历史 BUG:之前 _admin__ 前缀直接 return "",所有 admin 自己用 routed 节点 admin 占位 uuid
// 连上线的流量全部丢失 — admin 在节点视图看不到自己用 routed 节点的流量。
// 修复:先查 user_subaccounts(覆盖被 scan_result auto-claim 写过的情况),没命中再用
// routed_admin_email 反查 + admin owner fallback。
//
// 该函数应在流量采集热路径上调用,后续可加内存 cache 优化。
func (r *TrafficRepository) ResolveUsernameByEmail(ctx context.Context, email string) string {
	if email == "" {
		return ""
	}
	var username string
	err := r.db.QueryRowContext(ctx,
		`SELECT username FROM user_subaccounts WHERE email = ? LIMIT 1`, email).Scan(&username)
	if err == nil && username != "" {
		return username
	}
	// _admin__ 占位:架构上多个 admin 共享同一个 client(用 routed_admin_email 标识),
	// 流量在 xray 上报时合并为一行,master 端无法区分是 admin A 还是 admin B 产生的。
	// 这里反查 nodes.username 取**创建者** username 作为归属 — 单 admin 系统准确,
	// 多 admin 系统会偏向 creator(承认不完美,彻底解决见占位架构改造路线)。
	if strings.HasPrefix(email, "_admin__") {
		var creator string
		eerr := r.db.QueryRowContext(ctx,
			`SELECT username FROM nodes WHERE routed_admin_email = ? LIMIT 1`, email).Scan(&creator)
		if eerr == nil && creator != "" {
			return creator
		}
		// 没有任何 routed node 持有这个占位 email → 真孤儿,丢弃避免归属混乱
		return ""
	}
	// 用户直接 inbound 凭据有时把 client.email 设成主账号 email(如 share@2ha.me) —
	// 既不符合 `<username>__<tag>` 新格式,也不在 user_subaccounts,
	// fallback `return email` 会把流量记到 username=email 的孤行,管理员页按 username 查不到。
	// 这里反查 users.email → username,把这类流量归回主账号。
	err = r.db.QueryRowContext(ctx,
		`SELECT username FROM users WHERE email = ? LIMIT 1`, email).Scan(&username)
	if err == nil && username != "" {
		return username
	}
	// 新格式 inbound 凭据 email = `<username>__<inbound_tag>`(generateCredential 生成);
	// routed 子账户老格式 `<username>__<id>__<label>` 没命中 user_subaccounts 时也走这里。
	// 用 instr(精确子串,无 SQL LIKE 的 `_` 通配符坑)按最长真实用户名匹配 —— 避免用户名含 `__` 或以 `_` 结尾时
	// 首个 `__` 拆错(如 `foo__bar__tag` 应归 `foo__bar` 而非 `foo`)。
	var matched string
	if e := r.db.QueryRowContext(ctx,
		`SELECT username FROM users WHERE instr(?, username || '__') = 1 ORDER BY length(username) DESC LIMIT 1`,
		email).Scan(&matched); e == nil && matched != "" {
		return matched
	}
	if i := strings.Index(email, "__"); i > 0 {
		return email[:i]
	}
	return email
}
