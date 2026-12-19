package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const trafficBillingCacheTTL = 5 * time.Second

// UserTrafficBilling is the collection-time attribution for one Xray client
// counter. Multiplier already includes both the package traffic mode and the
// selected node multiplier, so callers must not multiply it again later.
type UserTrafficBilling struct {
	Username   string
	Multiplier float64
}

type trafficBillingUser struct {
	packageID         int64
	authorizationMode string
}

type trafficBillingNode struct {
	username string
	nodeID   int64
}

type trafficBillingPackage struct {
	trafficMode          string
	nodeMultipliers      map[int64]float64
	subscribeFileIDs     []int64
	subscribeMultipliers map[int64]float64
}

type trafficBillingSnapshot struct {
	serverName    string
	subaccounts   map[string]trafficBillingNode
	adminClients  map[string]trafficBillingNode
	users         map[string]trafficBillingUser
	usersByEmail  map[string]string
	usernames     []string
	packages      map[int64]trafficBillingPackage
	subNodeMap    map[int64][]int64
	physicalByTag map[string]int64
}

type trafficBillingCacheEntry struct {
	expiresAt time.Time
	snapshot  *trafficBillingSnapshot
}

func (r *TrafficRepository) invalidateTrafficBillingCache() {
	if r == nil {
		return
	}
	r.billingCacheMu.Lock()
	r.billingCache = nil
	r.billingCacheMu.Unlock()
}

func normalizeTrafficBillingMultiplier(multiplier float64) float64 {
	if multiplier <= 0 || math.IsNaN(multiplier) || math.IsInf(multiplier, 0) {
		return 1
	}
	return multiplier
}

func billTrafficBytes(rawBytes int64, multiplier float64) int64 {
	billed, _ := accrueBillableTraffic(rawBytes, multiplier, 0)
	return billed
}

// accrueBillableTraffic keeps the fractional part between collector ticks.
// Rounding every small delta independently can materially overcharge packages
// with multipliers below 1 (for example, 100 one-byte deltas at 0.5x used to
// become 100 bytes instead of 50).
func accrueBillableTraffic(rawBytes int64, multiplier, carry float64) (int64, float64) {
	if math.IsNaN(carry) || math.IsInf(carry, 0) || carry < 0 || carry >= 1 {
		carry = 0
	}
	if rawBytes <= 0 {
		return 0, carry
	}
	weighted := float64(rawBytes)*normalizeTrafficBillingMultiplier(multiplier) + carry
	if math.IsInf(weighted, 1) || weighted >= float64(math.MaxInt64) {
		return math.MaxInt64, 0
	}
	whole := math.Floor(weighted)
	return int64(whole), weighted - whole
}

func saturatingTrafficAdd(left, right int64) int64 {
	left = max(left, 0)
	right = max(right, 0)
	if math.MaxInt64-left < right {
		return math.MaxInt64
	}
	return left + right
}

func (s *trafficBillingSnapshot) resolve(email string) UserTrafficBilling {
	if email == "" {
		return UserTrafficBilling{}
	}

	var (
		username string
		nodeID   int64
	)
	if match, ok := s.subaccounts[email]; ok {
		username, nodeID = match.username, match.nodeID
	} else if match, ok := s.adminClients[email]; ok {
		username, nodeID = match.username, match.nodeID
	} else if strings.HasPrefix(email, "_admin__") {
		return UserTrafficBilling{}
	} else if matched, ok := s.usersByEmail[email]; ok {
		username = matched
	} else {
		for _, candidate := range s.usernames {
			if strings.HasPrefix(email, candidate+"__") {
				username = candidate
				if tag := strings.TrimPrefix(email, candidate+"__"); tag != "" {
					nodeID = s.physicalByTag[tag]
				}
				break
			}
		}
		if username == "" {
			if _, ok := s.users[email]; ok {
				username = email
			} else if i := strings.Index(email, "__"); i > 0 {
				username = email[:i]
			}
		}
	}
	if username == "" {
		return UserTrafficBilling{}
	}

	multiplier := 1.0
	if user, ok := s.users[username]; ok && user.packageID > 0 {
		if pkg, ok := s.packages[user.packageID]; ok {
			if pkg.trafficMode == "twoway" {
				multiplier *= 2
			}
			pkgHelper := Package{
				NodeMultipliers:      pkg.nodeMultipliers,
				SubscribeFileIDs:     pkg.subscribeFileIDs,
				SubscribeMultipliers: pkg.subscribeMultipliers,
			}
			multiplier *= pkgHelper.MultiplierForNodeWithSubscriptions(nodeID, s.subNodeMap)
		}
	}
	return UserTrafficBilling{Username: username, Multiplier: normalizeTrafficBillingMultiplier(multiplier)}
}

func (r *TrafficRepository) buildTrafficBillingSnapshot(ctx context.Context, serverID int64) (*trafficBillingSnapshot, error) {
	snapshot := &trafficBillingSnapshot{
		subaccounts:   make(map[string]trafficBillingNode),
		adminClients:  make(map[string]trafficBillingNode),
		users:         make(map[string]trafficBillingUser),
		usersByEmail:  make(map[string]string),
		packages:      make(map[int64]trafficBillingPackage),
		physicalByTag: make(map[string]int64),
	}

	if err := r.db.QueryRowContext(ctx, `SELECT name FROM remote_servers WHERE id = ?`, serverID).Scan(&snapshot.serverName); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("resolve billing server: %w", err)
		}
		// Local Xray collection uses xray_servers IDs. Keep that path working.
		if err := r.db.QueryRowContext(ctx, `SELECT name FROM xray_servers WHERE id = ?`, serverID).Scan(&snapshot.serverName); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("resolve local billing server: %w", err)
		}
	}

	rows, err := r.db.QueryContext(ctx, `SELECT username, COALESCE(email, ''), COALESCE(package_id, 0), COALESCE(authorization_mode, '') FROM users`)
	if err != nil {
		return nil, fmt.Errorf("list billing users: %w", err)
	}
	for rows.Next() {
		var username, email, authorizationMode string
		var packageID int64
		if err := rows.Scan(&username, &email, &packageID, &authorizationMode); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan billing user: %w", err)
		}
		snapshot.users[username] = trafficBillingUser{packageID: packageID, authorizationMode: authorizationMode}
		snapshot.usernames = append(snapshot.usernames, username)
		if email != "" {
			snapshot.usersByEmail[email] = username
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate billing users: %w", err)
	}
	rows.Close()
	sort.Slice(snapshot.usernames, func(i, j int) bool { return len(snapshot.usernames[i]) > len(snapshot.usernames[j]) })

	rows, err = r.db.QueryContext(ctx, `SELECT id, COALESCE(traffic_mode, 'oneway'), COALESCE(node_multipliers, '{}'), COALESCE(subscribe_file_ids, '[]'), COALESCE(subscribe_multipliers, '{}') FROM packages`)
	if err != nil {
		return nil, fmt.Errorf("list billing packages: %w", err)
	}
	var allSubIDs []int64
	seenSubIDs := make(map[int64]bool)
	for rows.Next() {
		var id int64
		var mode, multipliersJSON, subIDsJSON, subMultipliersJSON string
		if err := rows.Scan(&id, &mode, &multipliersJSON, &subIDsJSON, &subMultipliersJSON); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan billing package: %w", err)
		}
		pkg := trafficBillingPackage{
			trafficMode:          mode,
			nodeMultipliers:      map[int64]float64{},
			subscribeMultipliers: map[int64]float64{},
		}
		_ = json.Unmarshal([]byte(multipliersJSON), &pkg.nodeMultipliers)
		_ = json.Unmarshal([]byte(subIDsJSON), &pkg.subscribeFileIDs)
		_ = json.Unmarshal([]byte(subMultipliersJSON), &pkg.subscribeMultipliers)
		for _, subID := range pkg.subscribeFileIDs {
			if subID > 0 && !seenSubIDs[subID] {
				seenSubIDs[subID] = true
				allSubIDs = append(allSubIDs, subID)
			}
		}
		snapshot.packages[id] = pkg
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate billing packages: %w", err)
	}
	rows.Close()

	if len(allSubIDs) > 0 {
		snapshot.subNodeMap, _ = r.GetPackageSubscribeNodeMap(ctx, allSubIDs)
	}
	rows.Close()

	rows, err = r.db.QueryContext(ctx, `SELECT email, username, routed_node_id FROM user_subaccounts`)
	if err != nil {
		return nil, fmt.Errorf("list billing subaccounts: %w", err)
	}
	for rows.Next() {
		var email, username string
		var nodeID int64
		if err := rows.Scan(&email, &username, &nodeID); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan billing subaccount: %w", err)
		}
		snapshot.subaccounts[email] = trafficBillingNode{username: username, nodeID: nodeID}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate billing subaccounts: %w", err)
	}
	rows.Close()

	rows, err = r.db.QueryContext(ctx, `
		SELECT id, username, COALESCE(node_type, 'physical'), COALESCE(parent_node_id, 0),
		       COALESCE(original_server, ''), COALESCE(inbound_tag, ''), COALESCE(routed_admin_email, '')
		FROM nodes`)
	if err != nil {
		return nil, fmt.Errorf("list billing nodes: %w", err)
	}
	type physicalNodeInfo struct {
		id       int64
		username string
	}
	physicalNodes := make(map[string]physicalNodeInfo)

	for rows.Next() {
		var id, parentID int64
		var username, nodeType, serverName, inboundTag, adminEmail string
		if err := rows.Scan(&id, &username, &nodeType, &parentID, &serverName, &inboundTag, &adminEmail); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan billing node: %w", err)
		}
		if adminEmail != "" {
			if _, claimed := snapshot.subaccounts[adminEmail]; !claimed {
				snapshot.adminClients[adminEmail] = trafficBillingNode{username: username, nodeID: id}
			}
		}
		if nodeType != "routed" && parentID == 0 && serverName == snapshot.serverName && inboundTag != "" {
			snapshot.physicalByTag[inboundTag] = id
			owner := username
			if owner == "" {
				owner = "admin"
			}
			physicalNodes[inboundTag] = physicalNodeInfo{id: id, username: owner}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate billing nodes: %w", err)
	}
	rows.Close()

	// 将物理节点入站里声明的默认客户端 (如 pg3jj3ph) 自动归属到节点所有者 (admin),
	// 避免用户直连或订阅使用原始节点凭据时流量丢失、无法计入用户/面板统计。
	if len(physicalNodes) > 0 {
		desiredRows, err := r.db.QueryContext(ctx, `
			SELECT inbound_tag, inbound_json
			FROM remote_inbound_desired
			WHERE server_id = ? AND desired_state = 'active'`, serverID)
		foundAny := false
		if err == nil {
			for desiredRows.Next() {
				var tag, configJSON string
				if err := desiredRows.Scan(&tag, &configJSON); err == nil {
					foundAny = true
					pNode, ok := physicalNodes[tag]
					if !ok {
						continue
					}
					owner := pNode.username
					if owner == "" {
						owner = "admin"
					}
					for _, clientEmail := range extractInboundClientEmails(configJSON) {
						if _, claimed := snapshot.subaccounts[clientEmail]; !claimed {
							if _, exists := snapshot.adminClients[clientEmail]; !exists {
								snapshot.adminClients[clientEmail] = trafficBillingNode{
									username: owner,
									nodeID:   pNode.id,
								}
							}
						}
					}
				}
			}
			_ = desiredRows.Close()
		}
		if !foundAny {
			var configJSON string
			if err := r.db.QueryRowContext(ctx, `
				SELECT config_json FROM server_xray_config_snapshots
				WHERE server_id = ? AND status = 'current'
				ORDER BY updated_at DESC LIMIT 1`, serverID).Scan(&configJSON); err == nil {
				for tag, emails := range extractSnapshotInboundClientEmails(configJSON) {
					pNode, ok := physicalNodes[tag]
					if !ok {
						continue
					}
					owner := pNode.username
					if owner == "" {
						owner = "admin"
					}
					for _, clientEmail := range emails {
						if _, claimed := snapshot.subaccounts[clientEmail]; !claimed {
							if _, exists := snapshot.adminClients[clientEmail]; !exists {
								snapshot.adminClients[clientEmail] = trafficBillingNode{
									username: owner,
									nodeID:   pNode.id,
								}
							}
						}
					}
				}
			}
		}
	}

	return snapshot, nil
}

func extractInboundClientEmails(inboundJSON string) []string {
	if strings.TrimSpace(inboundJSON) == "" {
		return nil
	}
	var doc struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal([]byte(inboundJSON), &doc); err != nil || doc.Settings == nil {
		return nil
	}
	var emails []string
	seen := make(map[string]bool)
	addEmail := func(val any) {
		if s, ok := val.(string); ok {
			s = strings.TrimSpace(s)
			if s != "" && !seen[s] {
				seen[s] = true
				emails = append(emails, s)
			}
		}
	}
	for _, listKey := range []string{"clients", "users", "accounts", "peers"} {
		rawList, ok := doc.Settings[listKey]
		if !ok {
			continue
		}
		items, ok := rawList.([]any)
		if !ok {
			continue
		}
		for _, item := range items {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if em, exists := m["email"]; exists {
				addEmail(em)
			}
		}
	}
	return emails
}

func extractSnapshotInboundClientEmails(configJSON string) map[string][]string {
	if strings.TrimSpace(configJSON) == "" {
		return nil
	}
	var root struct {
		Inbounds []json.RawMessage `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return nil
	}
	result := make(map[string][]string, len(root.Inbounds))
	for _, raw := range root.Inbounds {
		var header struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(raw, &header); err != nil || header.Tag == "" {
			continue
		}
		emails := extractInboundClientEmails(string(raw))
		if len(emails) > 0 {
			result[header.Tag] = emails
		}
	}
	return result
}

// ResolveUserTrafficBilling resolves a whole collector batch from one cached
// snapshot, eliminating the previous per-email SQL queries. Cache entries are
// deliberately short lived so package/node changes affect new traffic quickly.
func (r *TrafficRepository) ResolveUserTrafficBilling(ctx context.Context, serverID int64, emails []string) (map[string]UserTrafficBilling, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if serverID <= 0 {
		return nil, errors.New("server id is required")
	}

	now := time.Now()
	r.billingCacheMu.Lock()
	if r.billingCache == nil {
		r.billingCache = make(map[int64]trafficBillingCacheEntry)
	}
	entry, ok := r.billingCache[serverID]
	if !ok || entry.snapshot == nil || !now.Before(entry.expiresAt) {
		snapshot, err := r.buildTrafficBillingSnapshot(ctx, serverID)
		if err != nil {
			r.billingCacheMu.Unlock()
			return nil, err
		}
		entry = trafficBillingCacheEntry{snapshot: snapshot, expiresAt: now.Add(trafficBillingCacheTTL)}
		r.billingCache[serverID] = entry
	}
	r.billingCacheMu.Unlock()

	resolved := make(map[string]UserTrafficBilling, len(emails))
	for _, email := range emails {
		resolved[email] = entry.snapshot.resolve(email)
	}
	return resolved, nil
}

// initializeLegacyBillableTraffic freezes pre-migration cycle usage once using
// the rules active during the upgrade. It is idempotent per row and does not
// alter raw counters, snapshots, or cycle baselines.
func (r *TrafficRepository) initializeLegacyBillableTraffic(ctx context.Context) error {
	type legacyRow struct {
		id       int64
		serverID int64
		email    string
		rawBytes int64
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, server_id, email,
		       MAX(uplink - cycle_base_uplink, 0) + MAX(downlink - cycle_base_downlink, 0)
		FROM user_email_traffic WHERE billable_initialized = 0 OR billable_username = ''`)
	if err != nil {
		return fmt.Errorf("list legacy billable traffic: %w", err)
	}
	var legacy []legacyRow
	byServer := make(map[int64][]string)
	for rows.Next() {
		var row legacyRow
		if err := rows.Scan(&row.id, &row.serverID, &row.email, &row.rawBytes); err != nil {
			rows.Close()
			return fmt.Errorf("scan legacy billable traffic: %w", err)
		}
		legacy = append(legacy, row)
		byServer[row.serverID] = append(byServer[row.serverID], row.email)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate legacy billable traffic: %w", err)
	}
	rows.Close()
	if len(legacy) == 0 {
		return nil
	}

	resolvedByServer := make(map[int64]map[string]UserTrafficBilling, len(byServer))
	for serverID, emails := range byServer {
		resolved, err := r.ResolveUserTrafficBilling(ctx, serverID, emails)
		if err != nil {
			return err
		}
		resolvedByServer[serverID] = resolved
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy billable migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, row := range legacy {
		billing := resolvedByServer[row.serverID][row.email]
		billedBytes, billedFraction := accrueBillableTraffic(row.rawBytes, billing.Multiplier, 0)
		if _, err := tx.ExecContext(ctx, `UPDATE user_email_traffic
			SET billable_bytes = ?, billable_fraction = ?, billable_initialized = 1,
			    billable_username = ?, updated_at = CURRENT_TIMESTAMP
			WHERE id = ? AND (billable_initialized = 0 OR billable_username = '')`,
			billedBytes, billedFraction, billing.Username, row.id); err != nil {
			return fmt.Errorf("initialize legacy billable row %d: %w", row.id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit legacy billable migration: %w", err)
	}
	return nil
}

// ResolveNodeNameByEmail 按 xray client email 反查节点名(连接数超限通知"哪个节点"用)。
// 子账号 email → 其 routed 节点;物理 email(<user>__<inbound_tag>)→ 该 server 上匹配 inbound_tag 的物理节点。
// 返回 "" = 未解析到(通知里省略节点)。
func (r *TrafficRepository) ResolveNodeNameByEmail(ctx context.Context, serverName, email string) string {
	if r == nil || r.db == nil || email == "" {
		return ""
	}
	var name string
	// 1. 子账号(routed 节点)
	if err := r.db.QueryRowContext(ctx,
		`SELECT n.node_name FROM user_subaccounts sa JOIN nodes n ON sa.routed_node_id = n.id WHERE sa.email = ? LIMIT 1`,
		email).Scan(&name); err == nil && name != "" {
		return name
	}
	// 2. 物理:email = <user>__<inbound_tag>。用 instr 按最长真实用户名定位分隔点,避免用户名含 `__` 时拆错 tag。
	if serverName != "" {
		var uname string
		_ = r.db.QueryRowContext(ctx,
			`SELECT username FROM users WHERE instr(?, username || '__') = 1 ORDER BY length(username) DESC LIMIT 1`,
			email).Scan(&uname)
		tag := ""
		if uname != "" && len(email) > len(uname)+2 {
			tag = email[len(uname)+2:]
		} else if i := strings.Index(email, "__"); i > 0 {
			tag = email[i+2:]
		}
		if tag != "" {
			if err := r.db.QueryRowContext(ctx,
				`SELECT node_name FROM nodes WHERE original_server = ? AND inbound_tag = ? AND COALESCE(node_type,'physical') != 'routed' LIMIT 1`,
				serverName, tag).Scan(&name); err == nil && name != "" {
				return name
			}
		}
	}
	return ""
}

func (r *TrafficRepository) ListUsersWithPackage(ctx context.Context) ([]User, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT username, password_hash, COALESCE(email, ''), COALESCE(nickname, ''), COALESCE(avatar_url, ''), COALESCE(role, ''), is_active, COALESCE(remark, ''), COALESCE(package_id, 0), authorization_mode, COALESCE(is_reset, 0), COALESCE(reset_day, 1), COALESCE(node_traffic_reset_period, 'monthly'), last_reset_at, package_start_date, package_end_date, speed_limit_override, device_limit_override, traffic_limit_override, COALESCE(node_speed_limit_overrides, '{}'), COALESCE(node_traffic_limit_overrides, '{}'), COALESCE(node_device_limit_overrides, '{}'), created_at, updated_at FROM users WHERE package_id IS NOT NULL AND package_id > 0 AND authorization_mode = 'package'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		var u User
		var active, isReset int
		var lastResetAt, startDate, endDate sql.NullTime
		var speedOverride sql.NullFloat64
		var deviceOverride sql.NullInt64
		var trafficOverride sql.NullInt64
		var nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON string
		if err := rows.Scan(&u.Username, &u.PasswordHash, &u.Email, &u.Nickname, &u.AvatarURL, &u.Role, &active, &u.Remark, &u.PackageID, &u.AuthorizationMode, &isReset, &u.ResetDay, &u.NodeTrafficResetPeriod, &lastResetAt, &startDate, &endDate, &speedOverride, &deviceOverride, &trafficOverride, &nodeSpeedJSON, &nodeTrafficJSON, &nodeDeviceJSON, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.IsActive = active != 0
		u.IsReset = isReset != 0
		if lastResetAt.Valid {
			u.LastResetAt = &lastResetAt.Time
		}
		if startDate.Valid {
			u.PackageStartDate = &startDate.Time
		}
		if endDate.Valid {
			u.PackageEndDate = &endDate.Time
		}
		if speedOverride.Valid {
			v := speedOverride.Float64
			u.SpeedLimitOverride = &v
		}
		if deviceOverride.Valid {
			v := int(deviceOverride.Int64)
			u.DeviceLimitOverride = &v
		}
		if trafficOverride.Valid {
			v := trafficOverride.Int64
			u.TrafficLimitOverride = &v
		}
		if nodeSpeedJSON != "" && nodeSpeedJSON != "{}" {
			unmarshalStringKeyedMap(nodeSpeedJSON, &u.NodeSpeedLimitOverrides)
		}
		if nodeTrafficJSON != "" && nodeTrafficJSON != "{}" {
			unmarshalStringKeyedMap(nodeTrafficJSON, &u.NodeTrafficLimitOverrides)
		}
		if nodeDeviceJSON != "" && nodeDeviceJSON != "{}" {
			unmarshalStringKeyedIntMap(nodeDeviceJSON, &u.NodeDeviceLimitOverrides)
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (r *TrafficRepository) GetUserTotalTraffic(ctx context.Context, username string) (int64, error) {
	var total int64
	err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(uplink + downlink), 0) FROM user_traffic WHERE username = ?`, username).Scan(&total)
	return total, err
}

// GetUserWeightedTraffic 按 pkg.NodeMultipliers 加权汇总该用户的流量。
// 数据源:user_email_traffic(每行 email 维度),email 形态:
//   - <username>__<inbound_tag>:主账号在某 inbound 的流量,反查 nodes(server_name+inbound_tag)→ 节点 → 倍率
//   - 子账号:命中 user_subaccounts → routed_node_id → routed 节点 → 父节点 → 父倍率
//   - 其它(主账号无 __ 分隔等)→ 兜底按 1.0 计算
//
// 套餐 nil 或 NodeMultipliers 空 → 等价于 GetUserTotalTraffic 在 email 维度的求和(全部按 1)。
// escapeLikePattern 转义 SQL LIKE 元字符(`\` `_` `%`),配合 `ESCAPE '\'` 做「字面」匹配,
// 避免用户名里的 `_` 被当成 SQL 单字符通配符导致跨用户误匹配。
func escapeLikePattern(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	return s
}

func (r *TrafficRepository) GetUserWeightedTraffic(ctx context.Context, username string, pkg *Package) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return 0, errors.New("username is required")
	}

	// 套餐空 / 无倍率配置 → 直接用 user_traffic(按 username 聚合,等价于全 1)
	if pkg == nil || (len(pkg.NodeMultipliers) == 0 && len(pkg.SubscribeMultipliers) == 0) {
		return r.GetUserTotalTraffic(ctx, username)
	}
	var weightedSubNodeMap map[int64][]int64
	if len(pkg.SubscribeMultipliers) > 0 && len(pkg.SubscribeFileIDs) > 0 {
		weightedSubNodeMap, _ = r.GetPackageSubscribeNodeMap(ctx, pkg.SubscribeFileIDs)
	}

	// 预加载:server_id → server.name(反查主账号节点用)
	serverNames := make(map[int64]string)
	srvRows, err := r.db.QueryContext(ctx, `SELECT id, name FROM remote_servers`)
	if err != nil {
		return 0, fmt.Errorf("list servers: %w", err)
	}
	for srvRows.Next() {
		var id int64
		var name string
		if err := srvRows.Scan(&id, &name); err == nil {
			serverNames[id] = name
		}
	}
	srvRows.Close()

	// 预加载:user_subaccounts(email → routed_node_id);仅本用户的
	subaccNodeID := make(map[string]int64)
	saRows, err := r.db.QueryContext(ctx,
		`SELECT email, routed_node_id FROM user_subaccounts WHERE username = ?`, username)
	if err != nil {
		return 0, fmt.Errorf("list subaccounts: %w", err)
	}
	for saRows.Next() {
		var email string
		var nid int64
		if err := saRows.Scan(&email, &nid); err == nil {
			subaccNodeID[email] = nid
		}
	}
	saRows.Close()

	// 预加载:主账号 <username>__<inbound_tag> 流量反查节点用。key=server_name+"\x00"+inbound_tag。
	// **只映射物理节点(parent_node_id IS NULL)**:routed 子节点继承了父节点的 original_server+inbound_tag,
	// 若一并映射,同一 (server,inbound) 会被 routed 子节点覆盖(后写覆盖前写)→ 主账号(连的是物理入站)
	// 的流量会误用某个 routed 子节点的倍率。主账号流量本就属于物理节点,故只认物理节点。
	nodeByServerTag := make(map[string]int64)
	nRows, err := r.db.QueryContext(ctx,
		`SELECT id, parent_node_id, COALESCE(original_server,''), COALESCE(inbound_tag,'') FROM nodes`)
	if err != nil {
		return 0, fmt.Errorf("list nodes: %w", err)
	}
	for nRows.Next() {
		var id int64
		var parentID *int64
		var srv, tag string
		if err := nRows.Scan(&id, &parentID, &srv, &tag); err != nil {
			continue
		}
		if parentID == nil && srv != "" && tag != "" {
			nodeByServerTag[srv+"\x00"+tag] = id
		}
	}
	nRows.Close()

	// 扫该用户所有 email 流量行。只取本周期增量:月度重置把当时的累计值抬进了 cycle_base_*,
	// 不减掉基线的话,重置后仍会拿历史累计去判超限(见 ResetUserTrafficCycle)。
	prefix := username + "__"
	// 转义 `_`(SQL 单字符通配符),用「字面」前缀匹配,防止用户名含 `_` 时跨用户串味(如 alice__% 误吞 alice_2 的行)。
	// 两种子账号 email 形态都显式覆盖:`<user>__...`(物理 + routed)与 `<user>-<tag>`(dash 老格式);
	// 再并上 user_subaccounts 精确集兜底。三者都对 `_` 转义,故不会像旧 `_` 通配符那样误吞别的用户。
	esc := escapeLikePattern(username)
	rows, err := r.db.QueryContext(ctx,
		`SELECT server_id, email, uplink - cycle_base_uplink, downlink - cycle_base_downlink
		 FROM user_email_traffic
		 WHERE email = ?
		    OR email LIKE ? ESCAPE '\'
		    OR email LIKE ? ESCAPE '\'
		    OR email IN (SELECT email FROM user_subaccounts WHERE username = ?)`,
		username, esc+`\_\_%`, esc+`-%`, username)
	if err != nil {
		return 0, fmt.Errorf("query user_email_traffic: %w", err)
	}
	defer rows.Close()

	var weighted float64
	for rows.Next() {
		var serverID, uplink, downlink int64
		var email string
		if err := rows.Scan(&serverID, &email, &uplink, &downlink); err != nil {
			continue
		}
		bytes := max(uplink, 0) + max(downlink, 0)

		// 子账号路径(routed):每个 routed 节点用它自己的倍率(独立,不再回退父/根节点)。
		if nid, ok := subaccNodeID[email]; ok {
			weighted += float64(bytes) * pkg.MultiplierForNodeWithSubscriptions(nid, weightedSubNodeMap)
			continue
		}

		// 主账号 inbound 路径:<username>__<inbound_tag> → 物理节点(nodeByServerTag 只含物理节点)。
		if strings.HasPrefix(email, prefix) {
			tag := email[len(prefix):]
			srvName := serverNames[serverID]
			if srvName != "" {
				if nid, ok := nodeByServerTag[srvName+"\x00"+tag]; ok {
					weighted += float64(bytes) * pkg.MultiplierForNodeWithSubscriptions(nid, weightedSubNodeMap)
					continue
				}
			}
		}

		// 兜底:无法识别节点 → 按 1 算(包括 email == username 的历史孤行)
		weighted += float64(bytes)
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("scan user_email_traffic: %w", err)
	}
	return int64(weighted), nil
}

// GetUserPackageNodeTraffic returns current-cycle billable usage for each
// fixed package node. Billable bytes are frozen at collection time, so changing
// a multiplier does not retroactively rewrite usage already consumed.
func (r *TrafficRepository) GetUserPackageNodeTraffic(ctx context.Context, username string, pkg *Package) (map[int64]int64, error) {
	if pkg == nil {
		return nil, errors.New("package is required")
	}
	return r.GetUserNodeTraffic(ctx, username, pkg.Nodes, pkg)
}

// GetUserNodeTraffic returns current user-cycle usage attributed to the given
// fixed node IDs. Package users retain their collection-time billing weights;
// custom users pass nil for pkg and use the ordinary 1x user traffic measure.
func (r *TrafficRepository) GetUserNodeTraffic(ctx context.Context, username string, nodeIDs []int64, pkg *Package) (map[int64]int64, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username is required")
	}
	usage := make(map[int64]int64)
	allowed := make(map[int64]bool, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		if nodeID > 0 {
			allowed[nodeID] = true
		}
	}
	if len(allowed) == 0 {
		return usage, nil
	}

	var subNodeMap map[int64][]int64
	if pkg != nil && len(pkg.SubscribeMultipliers) > 0 && len(pkg.SubscribeFileIDs) > 0 {
		subNodeMap, _ = r.GetPackageSubscribeNodeMap(ctx, pkg.SubscribeFileIDs)
	}

	serverNames := make(map[int64]string)
	rows, err := r.db.QueryContext(ctx, `SELECT id, name FROM remote_servers`)
	if err != nil {
		return nil, fmt.Errorf("list package node traffic servers: %w", err)
	}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan package node traffic server: %w", err)
		}
		serverNames[id] = name
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	subaccountNodes := make(map[string]int64)
	rows, err = r.db.QueryContext(ctx, `SELECT email, routed_node_id FROM user_subaccounts WHERE username = ?`, username)
	if err != nil {
		return nil, fmt.Errorf("list package node traffic subaccounts: %w", err)
	}
	for rows.Next() {
		var email string
		var nodeID int64
		if err := rows.Scan(&email, &nodeID); err != nil {
			rows.Close()
			return nil, err
		}
		subaccountNodes[email] = nodeID
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	physicalByServerTag := make(map[string]int64)
	rows, err = r.db.QueryContext(ctx, `SELECT id, COALESCE(original_server,''), COALESCE(inbound_tag,'')
FROM nodes WHERE COALESCE(node_type,'physical') != 'routed' AND parent_node_id IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("list package physical nodes: %w", err)
	}
	for rows.Next() {
		var nodeID int64
		var serverName, tag string
		if err := rows.Scan(&nodeID, &serverName, &tag); err != nil {
			rows.Close()
			return nil, err
		}
		if serverName != "" && tag != "" {
			physicalByServerTag[serverName+"\x00"+tag] = nodeID
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	esc := escapeLikePattern(username)
	rows, err = r.db.QueryContext(ctx, `SELECT server_id, email,
       MAX(uplink - cycle_base_uplink, 0) + MAX(downlink - cycle_base_downlink, 0),
       billable_bytes, billable_initialized
FROM user_email_traffic
WHERE email = ?
   OR email LIKE ? ESCAPE '\'
   OR email LIKE ? ESCAPE '\'
   OR email IN (SELECT email FROM user_subaccounts WHERE username = ?)
   OR billable_username = ?`, username, esc+`\_\_%`, esc+`-%`, username, username)
	if err != nil {
		return nil, fmt.Errorf("query package node traffic: %w", err)
	}
	defer rows.Close()
	prefix := username + "__"
	for rows.Next() {
		var serverID, rawBytes, billedBytes int64
		var initialized int
		var email string
		if err := rows.Scan(&serverID, &email, &rawBytes, &billedBytes, &initialized); err != nil {
			return nil, fmt.Errorf("scan package node traffic: %w", err)
		}
		nodeID := subaccountNodes[email]
		if nodeID == 0 && strings.HasPrefix(email, prefix) {
			tag := strings.TrimPrefix(email, prefix)
			nodeID = physicalByServerTag[serverNames[serverID]+"\x00"+tag]
		}
		if nodeID <= 0 || !allowed[nodeID] {
			continue
		}
		// Custom authorization has no package multiplier. A user may switch from
		// package to custom within the same traffic cycle, so do not reuse the
		// previously materialized package-billable value in that mode.
		bytes := rawBytes
		if pkg != nil {
			bytes = billedBytes
		}
		if pkg != nil && initialized == 0 {
			multiplier := 1.0
			multiplier = pkg.MultiplierForNodeWithSubscriptions(nodeID, subNodeMap) * float64(pkg.TrafficMultiplier())
			bytes = billTrafficBytes(rawBytes, multiplier)
		}
		usage[nodeID] = saturatingTrafficAdd(usage[nodeID], bytes)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate package node traffic: %w", err)
	}
	return usage, nil
}

// ListUserBillableTraffic returns the current-cycle counters already weighted
// at collection time. It resolves all rows per server in batches and only uses
// the legacy user_traffic table when no email-level rows exist for a user.
func (r *TrafficRepository) ListUserBillableTraffic(ctx context.Context) (map[string]int64, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	type billedRow struct {
		serverID int64
		email    string
		username string
		bytes    int64
	}
	rows, err := r.db.QueryContext(ctx, `SELECT server_id, email, billable_username, billable_bytes
		FROM user_email_traffic WHERE billable_initialized = 1`)
	if err != nil {
		return nil, fmt.Errorf("list billable traffic: %w", err)
	}
	var billedRows []billedRow
	byServer := make(map[int64][]string)
	for rows.Next() {
		var row billedRow
		if err := rows.Scan(&row.serverID, &row.email, &row.username, &row.bytes); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan billable traffic: %w", err)
		}
		billedRows = append(billedRows, row)
		if row.username == "" {
			byServer[row.serverID] = append(byServer[row.serverID], row.email)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate billable traffic: %w", err)
	}
	rows.Close()

	resolvedByServer := make(map[int64]map[string]UserTrafficBilling, len(byServer))
	for serverID, emails := range byServer {
		resolved, err := r.ResolveUserTrafficBilling(ctx, serverID, emails)
		if err != nil {
			return nil, err
		}
		resolvedByServer[serverID] = resolved
	}
	totals := make(map[string]int64)
	for _, row := range billedRows {
		username := row.username
		if username == "" {
			username = resolvedByServer[row.serverID][row.email].Username
		}
		if username == "" {
			continue
		}
		if row.bytes > 0 && math.MaxInt64-totals[username] < row.bytes {
			totals[username] = math.MaxInt64
		} else {
			totals[username] += max(row.bytes, 0)
		}
	}

	// Very old installations may have user_traffic rows but no corresponding
	// email rows. Preserve their previous traffic-mode semantics as a fallback.
	rows, err = r.db.QueryContext(ctx, `
		SELECT ut.username, COALESCE(SUM(ut.uplink + ut.downlink), 0), COALESCE(p.traffic_mode, 'oneway')
		FROM user_traffic ut
		LEFT JOIN users u ON u.username = ut.username
		LEFT JOIN packages p ON p.id = u.package_id
		GROUP BY ut.username, p.traffic_mode`)
	if err != nil {
		return nil, fmt.Errorf("list legacy user traffic fallback: %w", err)
	}
	for rows.Next() {
		var username, mode string
		var raw int64
		if err := rows.Scan(&username, &raw, &mode); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan legacy user traffic fallback: %w", err)
		}
		if _, hasEmailCounters := totals[username]; hasEmailCounters {
			continue
		}
		multiplier := 1.0
		if mode == "twoway" {
			multiplier = 2
		}
		totals[username] = billTrafficBytes(raw, multiplier)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate legacy user traffic fallback: %w", err)
	}
	rows.Close()
	return totals, nil
}

func (r *TrafficRepository) GetUserBillableTraffic(ctx context.Context, username string) (int64, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return 0, errors.New("username is required")
	}
	totals, err := r.ListUserBillableTraffic(ctx)
	if err != nil {
		return 0, err
	}
	return totals[username], nil
}

func (r *TrafficRepository) UpdateUserLimitOverrides(ctx context.Context, username string, speedOverride *float64, deviceOverride *int) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE users SET speed_limit_override = ?, device_limit_override = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
		speedOverride, deviceOverride, username)
	return err
}

// UpdateUserTrafficLimitOverride writes the optional package-level total traffic cap.
// nil inherits the package, 0 explicitly disables the total cap, and >0 overrides it.
func (r *TrafficRepository) UpdateUserTrafficLimitOverride(ctx context.Context, username string, limitBytes *int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	if limitBytes != nil && *limitBytes < 0 {
		return errors.New("traffic limit override cannot be negative")
	}
	result, err := r.db.ExecContext(ctx,
		`UPDATE users SET traffic_limit_override = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
		limitBytes, username)
	if err != nil {
		return fmt.Errorf("update user traffic limit override: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}
	return nil
}

// UpdateUserNodeLimits 写用户级 per-node 限速 / 客户端数覆盖，并保留逐节点流量覆盖。
// 序列化用 serializeNodeFloatMap/IntMap(nodes 传 nil 不过滤,用户可能切换套餐)。
// nil map / 空 map → 存 "{}"。
func (r *TrafficRepository) UpdateUserNodeLimits(ctx context.Context, username string, speedOverrides map[int64]float64, deviceOverrides map[int64]int) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	speedJSON := serializeNodeFloatMap(speedOverrides, nil)
	deviceJSON := serializeNodeIntMap(deviceOverrides, nil)
	res, err := r.db.ExecContext(ctx,
		`UPDATE users SET node_speed_limit_overrides = ?, node_device_limit_overrides = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
		speedJSON, deviceJSON, username)
	if err != nil {
		return fmt.Errorf("update user node limits: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrUserNotFound
	}
	return nil
}

// UpdateUserNodeLimitsWithTraffic atomically replaces all user-level per-node
// overrides. Traffic values use GB; a present zero explicitly disables an
// inherited package quota while an absent key inherits it.
func (r *TrafficRepository) UpdateUserNodeLimitsWithTraffic(ctx context.Context, username string, speedOverrides, trafficOverrides map[int64]float64, deviceOverrides map[int64]int) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	for nodeID, limitGB := range trafficOverrides {
		if nodeID <= 0 || math.IsNaN(limitGB) || math.IsInf(limitGB, 0) || limitGB < 0 || limitGB > float64(math.MaxInt64)/(1024*1024*1024) {
			return errors.New("node traffic limit override must be a finite non-negative GB value")
		}
	}
	speedJSON := serializeNodeFloatMap(speedOverrides, nil)
	trafficJSON := serializeNodeFloatMap(trafficOverrides, nil)
	deviceJSON := serializeNodeIntMap(deviceOverrides, nil)
	res, err := r.db.ExecContext(ctx,
		`UPDATE users SET node_speed_limit_overrides = ?, node_traffic_limit_overrides = ?, node_device_limit_overrides = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
		speedJSON, trafficJSON, deviceJSON, username)
	if err != nil {
		return fmt.Errorf("update user node limits with traffic: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (r *TrafficRepository) UpdateUserOverLimit(ctx context.Context, username string, isOverLimit bool) error {
	val := 0
	if isOverLimit {
		val = 1
		_, err := r.db.ExecContext(ctx, `UPDATE users SET is_over_limit = ? WHERE username = ?`, val, username)
		return err
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE users
		SET is_over_limit = ?, over_limit_revoke_pending = 0
		WHERE username = ?`, val, username)
	return err
}

// BeginUserOverLimitRevoke records the deny intent and its unfinished remote
// reconciliation in one durable write. Callers must do this before publishing
// the deny limiter policy or removing any remote credential.
func (r *TrafficRepository) BeginUserOverLimitRevoke(ctx context.Context, username string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin over-limit revoke: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `
		UPDATE users
		SET is_over_limit = 1, over_limit_revoke_pending = 1
		WHERE username = ?`, username)
	if err != nil {
		return fmt.Errorf("persist over-limit revoke: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrUserNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_subaccounts
		SET is_active = 0, revoke_pending = 1, activation_pending = 0,
		    updated_at = CURRENT_TIMESTAMP
		WHERE username = ? AND (is_active = 1 OR revoke_pending = 1 OR activation_pending = 1)
		  AND EXISTS (
		      SELECT 1 FROM nodes n
		      WHERE n.id = user_subaccounts.routed_node_id
		        AND n.node_type = 'routed'
		        AND n.routed_owner = 'user'
		        AND n.username = user_subaccounts.username
		  )`, username); err != nil {
		return fmt.Errorf("persist over-limit private routed revokes: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit over-limit revoke: %w", err)
	}
	r.invalidateTrafficBillingCache()
	return nil
}

// CompleteUserOverLimitRevoke clears only the retry marker. The over-limit
// deny remains authoritative until the normal restore path explicitly clears
// is_over_limit.
func (r *TrafficRepository) CompleteUserOverLimitRevoke(ctx context.Context, username string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE users
		SET over_limit_revoke_pending = 0
		WHERE username = ? AND is_over_limit = 1`, username)
	return err
}

func (r *TrafficRepository) IsUserOverLimitRevokePending(ctx context.Context, username string) (bool, error) {
	var val int
	err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE(over_limit_revoke_pending, 0)
		FROM users
		WHERE username = ?`, username).Scan(&val)
	return val == 1, err
}

func (r *TrafficRepository) IsUserOverLimit(ctx context.Context, username string) (bool, error) {
	var val int
	err := r.db.QueryRowContext(ctx, `SELECT COALESCE(is_over_limit, 0) FROM users WHERE username = ?`, username).Scan(&val)
	return val == 1, err
}
