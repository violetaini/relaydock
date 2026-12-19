package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 用户代表存储在存储库中的经过身份验证的帐户。
type User struct {
	Username               string
	PasswordHash           string
	Email                  string
	Nickname               string
	AvatarURL              string
	Role                   string
	IsActive               bool
	Remark                 string
	PackageID              int64
	AuthorizationMode      string
	IsReset                bool
	ResetDay               int
	NodeTrafficResetPeriod string
	// LastResetAt 记录上次按 reset_day 自动重置流量周期的时间。
	// CheckAll 用它做"本周期是否已重置"判定,避免 enforcer 每 5 min 跑一次时反复 reset。
	// 空 = 从未重置过(刚装 / 刚分配套餐),CheckAll 在 reset_day 到了之后会触发首次 reset。
	LastResetAt         *time.Time
	PackageStartDate    *time.Time
	PackageEndDate      *time.Time
	SpeedLimitOverride  *float64
	DeviceLimitOverride *int
	// TrafficLimitOverride 是当前套餐绑定的总流量覆写(bytes)。
	// nil=继承套餐,0=显式不限,>0=覆写值;它与按服务器授权的流量额度相互独立。
	TrafficLimitOverride *int64
	// 用户级 per-node 限速覆盖。map 含 key 即生效:0 = 显式不限速;>0 = 该值;不含 key = 沿用上层。
	NodeSpeedLimitOverrides map[int64]float64
	// 用户级 per-node 流量覆盖，单位 GB。map 含 key 即生效:0 = 显式不限流量;
	// >0 = 该节点当前用户流量周期的额度;不含 key = 沿用套餐节点额度。
	NodeTrafficLimitOverrides map[int64]float64
	// 用户级 per-node 客户端数覆盖。语义同上。
	NodeDeviceLimitOverrides map[int64]int
	TOTPSecret               string
	TOTPEnabled              bool
	RecoveryCodes            string
	CreatedAt                time.Time
	UpdatedAt                time.Time
}

// UserProfileUpdate 捕获用户的可编辑配置文件字段。
type UserProfileUpdate struct {
	Email     string
	Nickname  string
	AvatarURL string
}

// 插入或更新提供的用户。
func (r *TrafficRepository) EnsureUser(ctx context.Context, username, passwordHash string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	if IsReservedUsername(username) {
		return ErrReservedUsername
	}
	if passwordHash == "" {
		return errors.New("password hash is required")
	}

	r.authMutationMu.Lock()
	defer r.authMutationMu.Unlock()
	_, err := r.db.ExecContext(ctx, `INSERT INTO users (username, password_hash, nickname, role) VALUES (?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash`, username, passwordHash, username, RoleUser)
	if err != nil {
		return fmt.Errorf("ensure user: %w", err)
	}

	return nil
}

// 使用提供的凭据插入一个全新的用户。如果用户名已存在，则返回 ErrUserExists。
func (r *TrafficRepository) CreateUser(ctx context.Context, username, email, nickname, passwordHash, role, remark string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	email = strings.TrimSpace(email)
	nickname = strings.TrimSpace(nickname)
	role = strings.TrimSpace(role)
	remark = strings.TrimSpace(remark)

	if username == "" {
		return errors.New("username is required")
	}
	if IsReservedUsername(username) {
		return ErrReservedUsername
	}
	if passwordHash == "" {
		return errors.New("password hash is required")
	}
	if nickname == "" {
		nickname = username
	}
	if role == "" {
		role = RoleUser
	}
	role = strings.ToLower(role)
	if role != RoleAdmin {
		role = RoleUser
	}

	r.authMutationMu.Lock()
	defer r.authMutationMu.Unlock()
	_, err := r.db.ExecContext(ctx, `INSERT INTO users (username, password_hash, email, nickname, role, is_active, remark) VALUES (?, ?, ?, ?, ?, 1, ?)`, username, passwordHash, email, nickname, role, remark)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrUserExists
		}
		return fmt.Errorf("create user: %w", err)
	}

	return nil
}

// 通过用户名检索用户。
func (r *TrafficRepository) GetUser(ctx context.Context, username string) (User, error) {
	var user User
	if r == nil || r.db == nil {
		return user, errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return user, errors.New("username is required")
	}

	row := r.db.QueryRowContext(ctx, `SELECT username, password_hash, COALESCE(email, ''), COALESCE(nickname, ''), COALESCE(avatar_url, ''), COALESCE(role, ''), is_active, COALESCE(package_id, 0), authorization_mode, COALESCE(is_reset, 0), COALESCE(reset_day, 1), COALESCE(node_traffic_reset_period, 'monthly'), package_start_date, package_end_date, speed_limit_override, device_limit_override, traffic_limit_override, COALESCE(node_speed_limit_overrides, '{}'), COALESCE(node_traffic_limit_overrides, '{}'), COALESCE(node_device_limit_overrides, '{}'), COALESCE(totp_secret, ''), COALESCE(totp_enabled, 0), COALESCE(recovery_codes, '[]'), created_at, updated_at FROM users WHERE username = ? LIMIT 1`, username)
	var active, isReset, totpEnabled int
	var startDate, endDate sql.NullTime
	var speedOverride sql.NullFloat64
	var deviceOverride sql.NullInt64
	var trafficOverride sql.NullInt64
	var nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON string
	if err := row.Scan(&user.Username, &user.PasswordHash, &user.Email, &user.Nickname, &user.AvatarURL, &user.Role, &active, &user.PackageID, &user.AuthorizationMode, &isReset, &user.ResetDay, &user.NodeTrafficResetPeriod, &startDate, &endDate, &speedOverride, &deviceOverride, &trafficOverride, &nodeSpeedJSON, &nodeTrafficJSON, &nodeDeviceJSON, &user.TOTPSecret, &totpEnabled, &user.RecoveryCodes, &user.CreatedAt, &user.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return user, ErrUserNotFound
		}
		return user, fmt.Errorf("get user: %w", err)
	}
	if user.Nickname == "" {
		user.Nickname = user.Username
	}
	if user.Role == "" {
		user.Role = RoleUser
	}
	user.IsActive = active != 0
	user.IsReset = isReset != 0
	user.TOTPEnabled = totpEnabled != 0
	if startDate.Valid {
		user.PackageStartDate = &startDate.Time
	}
	if endDate.Valid {
		user.PackageEndDate = &endDate.Time
	}
	if speedOverride.Valid {
		v := speedOverride.Float64
		user.SpeedLimitOverride = &v
	}
	if deviceOverride.Valid {
		v := int(deviceOverride.Int64)
		user.DeviceLimitOverride = &v
	}
	if trafficOverride.Valid {
		v := trafficOverride.Int64
		user.TrafficLimitOverride = &v
	}
	if nodeSpeedJSON != "" && nodeSpeedJSON != "{}" {
		unmarshalStringKeyedMap(nodeSpeedJSON, &user.NodeSpeedLimitOverrides)
	}
	if nodeTrafficJSON != "" && nodeTrafficJSON != "{}" {
		unmarshalStringKeyedMap(nodeTrafficJSON, &user.NodeTrafficLimitOverrides)
	}
	if nodeDeviceJSON != "" && nodeDeviceJSON != "{}" {
		unmarshalStringKeyedIntMap(nodeDeviceJSON, &user.NodeDeviceLimitOverrides)
	}

	return user, nil
}

// 返回最多按创建时间排序的限制用户。
func (r *TrafficRepository) ListUsers(ctx context.Context, limit int) ([]User, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	if limit <= 0 {
		limit = 10
	}

	rows, err := r.db.QueryContext(ctx, `SELECT username, password_hash, COALESCE(email, ''), COALESCE(nickname, ''), COALESCE(avatar_url, ''), COALESCE(role, ''), is_active, COALESCE(remark, ''), COALESCE(package_id, 0), authorization_mode, COALESCE(is_reset, 0), COALESCE(reset_day, 1), COALESCE(node_traffic_reset_period, 'monthly'), package_start_date, package_end_date, speed_limit_override, device_limit_override, traffic_limit_override, COALESCE(node_speed_limit_overrides, '{}'), COALESCE(node_traffic_limit_overrides, '{}'), COALESCE(node_device_limit_overrides, '{}'), created_at, updated_at FROM users ORDER BY created_at ASC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var user User
		var active, isReset int
		var startDate, endDate sql.NullTime
		var speedOverride sql.NullFloat64
		var deviceOverride sql.NullInt64
		var trafficOverride sql.NullInt64
		var nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON string
		if err := rows.Scan(&user.Username, &user.PasswordHash, &user.Email, &user.Nickname, &user.AvatarURL, &user.Role, &active, &user.Remark, &user.PackageID, &user.AuthorizationMode, &isReset, &user.ResetDay, &user.NodeTrafficResetPeriod, &startDate, &endDate, &speedOverride, &deviceOverride, &trafficOverride, &nodeSpeedJSON, &nodeTrafficJSON, &nodeDeviceJSON, &user.CreatedAt, &user.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		if user.Nickname == "" {
			user.Nickname = user.Username
		}
		if user.Role == "" {
			user.Role = RoleUser
		}
		user.IsActive = active != 0
		user.IsReset = isReset != 0
		if startDate.Valid {
			user.PackageStartDate = &startDate.Time
		}
		if endDate.Valid {
			user.PackageEndDate = &endDate.Time
		}
		if speedOverride.Valid {
			v := speedOverride.Float64
			user.SpeedLimitOverride = &v
		}
		if deviceOverride.Valid {
			v := int(deviceOverride.Int64)
			user.DeviceLimitOverride = &v
		}
		if trafficOverride.Valid {
			v := trafficOverride.Int64
			user.TrafficLimitOverride = &v
		}
		if nodeSpeedJSON != "" && nodeSpeedJSON != "{}" {
			unmarshalStringKeyedMap(nodeSpeedJSON, &user.NodeSpeedLimitOverrides)
		}
		if nodeTrafficJSON != "" && nodeTrafficJSON != "{}" {
			unmarshalStringKeyedMap(nodeTrafficJSON, &user.NodeTrafficLimitOverrides)
		}
		if nodeDeviceJSON != "" && nodeDeviceJSON != "{}" {
			unmarshalStringKeyedIntMap(nodeDeviceJSON, &user.NodeDeviceLimitOverrides)
		}
		users = append(users, user)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate users: %w", err)
	}

	return users, nil
}

// 更新指定用户的备注字段。
func (r *TrafficRepository) UpdateUserRemark(ctx context.Context, username, remark string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}

	const stmt = `UPDATE users SET remark = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`
	_, err := r.db.ExecContext(ctx, stmt, remark, username)
	if err != nil {
		return fmt.Errorf("update user remark: %w", err)
	}
	return nil
}

// 更新指定用户存储的密码哈希值。
func (r *TrafficRepository) UpdateUserPassword(ctx context.Context, username, passwordHash string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	if passwordHash == "" {
		return errors.New("password hash is required")
	}

	res, err := r.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, passwordHash, username)
	if err != nil {
		return fmt.Errorf("update user password: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("password rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}

	return nil
}

// UpdateUserPasswordAndDeleteSessions atomically changes a password and
// removes every persisted session for the account. This prevents an old
// bearer token from becoming valid again after a process restart.
func (r *TrafficRepository) UpdateUserPasswordAndDeleteSessions(ctx context.Context, username, passwordHash string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	if passwordHash == "" {
		return errors.New("password hash is required")
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("update password begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
		passwordHash, username)
	if err != nil {
		return fmt.Errorf("update user password: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("password rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE username = ?`, username); err != nil {
		return fmt.Errorf("delete changed-password sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("update password commit: %w", err)
	}
	return nil
}

type userIdentityColumn struct {
	table  string
	column string
}

var userIdentityColumnNames = map[string]struct{}{
	"username":          {},
	"created_by":        {},
	"bind_username":     {},
	"billable_username": {},
}

func quoteSQLiteIdentifier(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}

// userIdentityColumns discovers account ownership columns from the live schema.
// Several optional subsystems create their tables in separate migrations, so a
// static table list would silently orphan data when one of those schemas grows.
func userIdentityColumns(ctx context.Context, tx *sql.Tx) ([]userIdentityColumn, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master
		WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'users'
		ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list user-owned tables: %w", err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan user-owned table: %w", err)
		}
		tables = append(tables, table)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close user-owned table rows: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate user-owned tables: %w", err)
	}

	columns := make([]userIdentityColumn, 0, len(tables))
	for _, table := range tables {
		columnRows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+quoteSQLiteIdentifier(table)+`)`)
		if err != nil {
			return nil, fmt.Errorf("inspect table %q: %w", table, err)
		}
		for columnRows.Next() {
			var (
				cid        int
				name       string
				columnType string
				notNull    int
				defaultVal sql.NullString
				primaryKey int
			)
			if err := columnRows.Scan(&cid, &name, &columnType, &notNull, &defaultVal, &primaryKey); err != nil {
				_ = columnRows.Close()
				return nil, fmt.Errorf("scan columns for table %q: %w", table, err)
			}
			if _, ok := userIdentityColumnNames[strings.ToLower(name)]; ok {
				columns = append(columns, userIdentityColumn{table: table, column: name})
			}
		}
		if err := columnRows.Close(); err != nil {
			return nil, fmt.Errorf("close columns for table %q: %w", table, err)
		}
		if err := columnRows.Err(); err != nil {
			return nil, fmt.Errorf("iterate columns for table %q: %w", table, err)
		}
	}
	return columns, nil
}

func (r *TrafficRepository) renameUserInTx(ctx context.Context, tx *sql.Tx, oldUsername, newUsername string) error {
	if IsReservedUsername(newUsername) {
		return ErrReservedUsername
	}
	var targetExists int
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM users WHERE username = ?)`, newUsername).Scan(&targetExists); err != nil {
		return fmt.Errorf("check target username: %w", err)
	}
	if targetExists != 0 {
		return ErrUserExists
	}
	// Remote client identities and routing rules can embed the username. Until
	// Agent and SQLite changes have a durable reconciliation journal, renaming
	// such an account would risk leaving the two systems permanently split.
	var hasRemoteBindings int
	if err := tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM user_inbound_configs WHERE username = ?)
		OR EXISTS(SELECT 1 FROM user_outbounds WHERE username = ?)
		OR EXISTS(SELECT 1 FROM user_subaccounts WHERE username = ?)`,
		oldUsername, oldUsername, oldUsername).Scan(&hasRemoteBindings); err != nil {
		return fmt.Errorf("check remote bindings before username rename: %w", err)
	}
	if hasRemoteBindings != 0 {
		return ErrUsernameRenameRequiresCredentialMigration
	}

	// This also protects installations that explicitly enable foreign_keys on
	// their DSN: all parent/child changes are checked only at commit time.
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys = ON`); err != nil {
		return fmt.Errorf("defer username foreign keys: %w", err)
	}
	columns, err := userIdentityColumns(ctx, tx)
	if err != nil {
		return err
	}
	for _, target := range columns {
		query := `UPDATE ` + quoteSQLiteIdentifier(target.table) +
			` SET ` + quoteSQLiteIdentifier(target.column) + ` = ? WHERE ` +
			quoteSQLiteIdentifier(target.column) + ` = ?`
		if _, err := tx.ExecContext(ctx, query, newUsername, oldUsername); err != nil {
			return fmt.Errorf("rename %s.%s: %w", target.table, target.column, err)
		}
	}
	if err := r.resealProxyProviderAccessTokensForUsernameRename(ctx, tx, oldUsername, newUsername); err != nil {
		return err
	}
	oldSSOSettingKey := "user_sso_only:" + strings.ToLower(strings.TrimSpace(oldUsername))
	newSSOSettingKey := "user_sso_only:" + strings.ToLower(strings.TrimSpace(newUsername))
	if oldSSOSettingKey != newSSOSettingKey {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM system_settings WHERE key = ?`, newSSOSettingKey); err != nil {
			return fmt.Errorf("clear target user SSO-only setting: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE system_settings SET key = ?, updated_at = CURRENT_TIMESTAMP WHERE key = ?`,
			newSSOSettingKey, oldSSOSettingKey); err != nil {
			return fmt.Errorf("rename user SSO-only setting: %w", err)
		}
	}

	result, err := tx.ExecContext(ctx,
		`UPDATE users SET username = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
		newUsername, oldUsername)
	if err != nil {
		return fmt.Errorf("rename user: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rename user rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (r *TrafficRepository) validateUsernameRename(ctx context.Context, oldUsername, newUsername string) error {
	var sourceExists, targetExists int
	if err := r.db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM users WHERE username = ?),
		EXISTS(SELECT 1 FROM users WHERE username = ?)`, oldUsername, newUsername).Scan(&sourceExists, &targetExists); err != nil {
		return fmt.Errorf("validate username rename: %w", err)
	}
	if sourceExists == 0 {
		return ErrUserNotFound
	}
	if targetExists != 0 {
		return ErrUserExists
	}
	return nil
}

// UpdateCredentialsAndDeleteSessions atomically renames an account, updates
// its password when requested, and invalidates all persisted sessions.
func (r *TrafficRepository) UpdateCredentialsAndDeleteSessions(ctx context.Context, currentUsername, newUsername, passwordHash string) (string, error) {
	if r == nil || r.db == nil {
		return "", errors.New("traffic repository not initialized")
	}
	currentUsername = strings.TrimSpace(currentUsername)
	newUsername = strings.TrimSpace(newUsername)
	if currentUsername == "" {
		return "", errors.New("current username is required")
	}
	if newUsername == "" {
		newUsername = currentUsername
	}
	if IsReservedUsername(newUsername) {
		return "", ErrReservedUsername
	}
	if newUsername == currentUsername && passwordHash == "" {
		return "", errors.New("username or password must be provided")
	}
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()

	if newUsername != currentUsername {
		if err := r.validateUsernameRename(ctx, currentUsername, newUsername); err != nil {
			return "", err
		}
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("update credentials begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if newUsername != currentUsername {
		if err := r.renameUserInTx(ctx, tx, currentUsername, newUsername); err != nil {
			return "", err
		}
	}

	if passwordHash != "" {
		result, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`,
			passwordHash, newUsername)
		if err != nil {
			return "", fmt.Errorf("update user password: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return "", fmt.Errorf("password rows affected: %w", err)
		}
		if affected == 0 {
			return "", ErrUserNotFound
		}
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sessions WHERE username = ? OR username = ?`,
		currentUsername, newUsername); err != nil {
		return "", fmt.Errorf("delete changed-credentials sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("update credentials commit: %w", err)
	}
	r.invalidateTrafficBillingCache()
	return newUsername, nil
}

// 设置指定用户的角色。
func (r *TrafficRepository) UpdateUserRole(ctx context.Context, username, role string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	role = strings.TrimSpace(role)
	if username == "" {
		return errors.New("username is required")
	}
	if role == "" {
		role = RoleUser
	}
	role = strings.ToLower(role)
	if role != RoleAdmin {
		role = RoleUser
	}

	res, err := r.db.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, role, username)
	if err != nil {
		return fmt.Errorf("update user role: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("role rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}

	return nil
}

// 更新指定用户的电子邮件。
func (r *TrafficRepository) UpdateUserEmail(ctx context.Context, username, email string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	email = strings.TrimSpace(email)
	if username == "" {
		return errors.New("username is required")
	}

	res, err := r.db.ExecContext(ctx, `UPDATE users SET email = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, email, username)
	if err != nil {
		return fmt.Errorf("update user email: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("email rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}

	return nil
}

// 切换用户的活动状态。
func (r *TrafficRepository) UpdateUserStatus(ctx context.Context, username string, active bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	if !active {
		return r.DisableUserAndDeleteSessions(ctx, username)
	}
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return err
	}
	defer releaseAuthorization()
	ctx = leasedCtx
	r.authMutationMu.Lock()
	defer r.authMutationMu.Unlock()
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	if pending, err := r.IsUserDeletionPending(ctx, username); err != nil {
		return err
	} else if pending {
		return ErrUserDeletionPending
	}
	if pending, err := r.IsUserDisablePending(ctx, username); err != nil {
		return err
	} else if pending {
		return ErrUserDisablePending
	}

	res, err := r.db.ExecContext(ctx, `UPDATE users SET is_active = 1, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, username)
	if err != nil {
		return fmt.Errorf("update user status: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("status rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}

	return nil
}

// DeleteUser is the storage-only safe wrapper. It can finalize accounts that
// have no remote work (or whose revocations were already applied), but it never
// discards credentials for an unapplied remote revoke. HTTP deletion uses the
// explicit Prepare/Reconcile/Finalize lifecycle so it can drive the Agent.
func (r *TrafficRepository) DeleteUser(ctx context.Context, username string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	sources, err := r.PrepareUserDeletion(ctx, username, "storage.DeleteUser")
	if err != nil {
		return err
	}
	for _, source := range sources {
		if source.DesiredState != ManagedDesiredInactive ||
			source.ObservedState != ManagedObservedInactive ||
			source.Generation != source.AppliedGeneration {
			return ErrUserDeletionPending
		}
	}
	return r.FinalizeUserDeletion(ctx, username, "storage.DeleteUser")
}

// 更新与用户帐户关联的昵称。
func (r *TrafficRepository) UpdateUserNickname(ctx context.Context, username, nickname string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	nickname = strings.TrimSpace(nickname)

	if username == "" {
		return errors.New("username is required")
	}
	if nickname == "" {
		nickname = username
	}

	res, err := r.db.ExecContext(ctx, `UPDATE users SET nickname = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, nickname, username)
	if err != nil {
		return fmt.Errorf("update user nickname: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("nickname rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}

	return nil
}

// 更新指定用户的可编辑配置文件字段。
func (r *TrafficRepository) UpdateUserProfile(ctx context.Context, username string, profile UserProfileUpdate) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}

	email := strings.TrimSpace(profile.Email)
	nickname := strings.TrimSpace(profile.Nickname)
	avatar := strings.TrimSpace(profile.AvatarURL)

	if nickname == "" {
		nickname = username
	}

	res, err := r.db.ExecContext(ctx, `UPDATE users SET email = ?, nickname = ?, avatar_url = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, email, nickname, avatar, username)
	if err != nil {
		return fmt.Errorf("update user profile: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("profile rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}

	return nil
}

// 更改用户名并更新相关表。
func (r *TrafficRepository) RenameUser(ctx context.Context, oldUsername, newUsername string) error {
	return r.RenameUserAndRun(ctx, oldUsername, newUsername, nil)
}

// RenameUserAndRun keeps the durable rename and its process-local identity
// migration in one authentication mutation critical section. The callback is
// invoked only after the database transaction commits successfully and must
// not call another account mutation method on this repository.
func (r *TrafficRepository) RenameUserAndRun(ctx context.Context, oldUsername, newUsername string, afterCommit func()) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	oldUsername = strings.TrimSpace(oldUsername)
	newUsername = strings.TrimSpace(newUsername)
	if oldUsername == "" || newUsername == "" {
		return errors.New("usernames are required")
	}
	if IsReservedUsername(newUsername) {
		return ErrReservedUsername
	}
	r.authMutationMu.Lock()
	defer r.authMutationMu.Unlock()
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	if err := r.validateUsernameRename(ctx, oldUsername, newUsername); err != nil {
		return err
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("rename user begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := r.renameUserInTx(ctx, tx, oldUsername, newUsername); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("rename user commit: %w", err)
	}
	r.invalidateTrafficBillingCache()
	if afterCommit != nil {
		afterCommit()
	}
	return nil
}

// Session 表示存储在数据库中的经过身份验证的会话。
type Session struct {
	Token     string
	Username  string
	ExpiresAt time.Time
	CreatedAt time.Time
}

const currentAuthSessionEpoch = 2

// 将新会话保存到数据库。
func (r *TrafficRepository) CreateSession(ctx context.Context, token, username string, expiresAt time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	token = strings.TrimSpace(token)
	username = strings.TrimSpace(username)
	if token == "" {
		return errors.New("token is required")
	}
	if username == "" {
		return errors.New("username is required")
	}

	const stmt = `INSERT INTO sessions (token, username, expires_at, auth_epoch)
		SELECT ?, ?, ?, ? WHERE EXISTS (
			SELECT 1 FROM users WHERE username = ? AND is_active = 1
		)`
	result, err := r.db.ExecContext(ctx, stmt, token, username, expiresAt, currentAuthSessionEpoch, username)
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("create session rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserInactive
	}

	return nil
}

// 从数据库中删除会话。
func (r *TrafficRepository) DeleteSession(ctx context.Context, token string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("token is required")
	}

	const stmt = `DELETE FROM sessions WHERE token = ?`
	if _, err := r.db.ExecContext(ctx, stmt, token); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}

	return nil
}

// 删除特定用户的所有会话。
func (r *TrafficRepository) DeleteUserSessions(ctx context.Context, username string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}

	const stmt = `DELETE FROM sessions WHERE username = ?`
	if _, err := r.db.ExecContext(ctx, stmt, username); err != nil {
		return fmt.Errorf("delete user sessions: %w", err)
	}

	return nil
}

// DisableUserAndDeleteSessions atomically marks an account inactive and removes
// all of its persisted login sessions. Keeping both writes in one transaction
// prevents a process restart between them from restoring a session that should
// have been revoked.
func (r *TrafficRepository) DisableUserAndDeleteSessions(ctx context.Context, username string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	leasedCtx, releaseAuthorization, err := r.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		return err
	}
	defer releaseAuthorization()
	ctx = leasedCtx

	r.authMutationMu.Lock()
	defer r.authMutationMu.Unlock()
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("disable user begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(ctx,
		`UPDATE users SET is_active = 0, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, username)
	if err != nil {
		return fmt.Errorf("disable user: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("disable user rows affected: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE username = ?`, username); err != nil {
		return fmt.Errorf("delete disabled user sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("disable user commit: %w", err)
	}
	r.revokeMemorySessions(username)
	return nil
}

// 从数据库中检索所有未过期的会话。
func (r *TrafficRepository) LoadSessions(ctx context.Context) ([]Session, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const stmt = `SELECT token, username, expires_at, created_at FROM sessions
		WHERE expires_at > datetime('now') AND auth_epoch = ? ORDER BY created_at ASC`
	rows, err := r.db.QueryContext(ctx, stmt, currentAuthSessionEpoch)
	if err != nil {
		return nil, fmt.Errorf("load sessions: %w", err)
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		var session Session
		if err := rows.Scan(&session.Token, &session.Username, &session.ExpiresAt, &session.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		sessions = append(sessions, session)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}

	return sessions, nil
}

// 从数据库中删除过期的会话。
func (r *TrafficRepository) CleanupExpiredSessions(ctx context.Context) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	const stmt = `DELETE FROM sessions WHERE expires_at <= datetime('now')`
	if _, err := r.db.ExecContext(ctx, stmt); err != nil {
		return fmt.Errorf("cleanup expired sessions: %w", err)
	}

	return nil
}
