package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 封装CRUD操作
// UserInboundConfig 记录用户绑定套餐时添加到入站的凭据，用于解绑时清理
type UserInboundConfig struct {
	ID             int64
	Username       string
	ServerID       int64
	InboundTag     string
	Protocol       string
	CredentialJSON string
	CreatedAt      time.Time
}

func (r *TrafficRepository) SaveUserInboundConfig(ctx context.Context, cfg UserInboundConfig) error {
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	if pending, err := r.IsUserDeletionPending(ctx, cfg.Username); err != nil {
		return err
	} else if pending {
		return ErrUserDeletionPending
	}
	// The unique key is deliberately protocol-blind because one physical
	// inbound can have only one credential identity for a user. An equivalent
	// retry is idempotent; a different protocol or credential is a hard
	// conflict and must be revoked before replacement. Silently accepting that
	// conflict would let callers publish a credential that has no authoritative
	// database row.
	result, err := r.db.ExecContext(ctx,
		`INSERT INTO user_inbound_configs (username, server_id, inbound_tag, protocol, credential_json) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(username, server_id, inbound_tag) DO NOTHING`,
		cfg.Username, cfg.ServerID, cfg.InboundTag, cfg.Protocol, cfg.CredentialJSON)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read user inbound credential insert result: %w", err)
	}
	if affected == 1 {
		return nil
	}

	existing, err := r.GetUserInboundConfig(ctx, cfg.Username, cfg.ServerID, cfg.InboundTag)
	if err != nil {
		return fmt.Errorf("load conflicting user inbound credential: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(existing.Protocol), strings.TrimSpace(cfg.Protocol)) &&
		jsonValuesEqual(existing.CredentialJSON, cfg.CredentialJSON) {
		return nil
	}
	return fmt.Errorf("%w: user=%s server=%d inbound=%s stored_protocol=%s requested_protocol=%s",
		ErrUserInboundConfigConflict, cfg.Username, cfg.ServerID, cfg.InboundTag,
		existing.Protocol, cfg.Protocol)
}

func jsonValuesEqual(left, right string) bool {
	var leftValue any
	var rightValue any
	if json.Unmarshal([]byte(left), &leftValue) != nil || json.Unmarshal([]byte(right), &rightValue) != nil {
		return left == right
	}
	leftCanonical, leftErr := json.Marshal(leftValue)
	rightCanonical, rightErr := json.Marshal(rightValue)
	return leftErr == nil && rightErr == nil && string(leftCanonical) == string(rightCanonical)
}

func (r *TrafficRepository) GetUserInboundConfigs(ctx context.Context, username string) ([]UserInboundConfig, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, username, server_id, inbound_tag, protocol, credential_json, created_at FROM user_inbound_configs WHERE username = ?`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var configs []UserInboundConfig
	for rows.Next() {
		var c UserInboundConfig
		if err := rows.Scan(&c.ID, &c.Username, &c.ServerID, &c.InboundTag, &c.Protocol, &c.CredentialJSON, &c.CreatedAt); err != nil {
			return nil, err
		}
		configs = append(configs, c)
	}
	return configs, rows.Err()
}

func (r *TrafficRepository) GetUserInboundConfigsByServer(ctx context.Context, serverID int64) ([]UserInboundConfig, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, username, server_id, inbound_tag, protocol, credential_json, created_at FROM user_inbound_configs WHERE server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var configs []UserInboundConfig
	for rows.Next() {
		var c UserInboundConfig
		if err := rows.Scan(&c.ID, &c.Username, &c.ServerID, &c.InboundTag, &c.Protocol, &c.CredentialJSON, &c.CreatedAt); err != nil {
			return nil, err
		}
		configs = append(configs, c)
	}
	return configs, rows.Err()
}

func (r *TrafficRepository) DeleteUserInboundConfigs(ctx context.Context, username string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM user_inbound_configs WHERE username = ?`, username)
	return err
}

// ListAllUserInboundConfigs 全量返回所有用户的 inbound 凭据。
// 用于 credential_email_migrator 一次性扫描老格式 email 凭据。规模 = 用户数 × 套餐 inbound 数,
// 个人项目级别预计 < 千行,无需分页。
func (r *TrafficRepository) ListAllUserInboundConfigs(ctx context.Context) ([]UserInboundConfig, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, username, server_id, inbound_tag, protocol, credential_json, created_at FROM user_inbound_configs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var configs []UserInboundConfig
	for rows.Next() {
		var c UserInboundConfig
		if err := rows.Scan(&c.ID, &c.Username, &c.ServerID, &c.InboundTag, &c.Protocol, &c.CredentialJSON, &c.CreatedAt); err != nil {
			return nil, err
		}
		configs = append(configs, c)
	}
	return configs, rows.Err()
}

// UpdateUserInboundCredentialJSONByID 按 user_inbound_configs.id 原地更新 credential_json。
// 用 id 而非 (username, server_id, inbound_tag) 三元组 — 该三元组不是 UNIQUE,
// 同 user 在同一 inbound 上可以有多条 client(EnsureAdminInboundClient 引入的导入 client、
// 历史多 client 测试等),按三元组更新会一次性把多行变成同一 credential_json。
func (r *TrafficRepository) UpdateUserInboundCredentialJSONByID(ctx context.Context, id int64, credJSON string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE user_inbound_configs SET credential_json = ? WHERE id = ?`,
		credJSON, id)
	return err
}

func (r *TrafficRepository) DeleteUserInboundConfig(ctx context.Context, username string, serverID int64, inboundTag string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM user_inbound_configs WHERE username = ? AND server_id = ? AND inbound_tag = ?`, username, serverID, inboundTag)
	return err
}

// EnsureAdminInboundClient 把一个 xray inbound client 凭据登记给 admin。
// 按 (username, server_id, inbound_tag, credential_json) 四元组去重 — 已存在则跳过,
// 不存在才插入。返回 wasNew=true 表示本次新插入。
//
// 用途:导入时把 server 上已存在 email 的 Xray client 绑定到系统 admin,
// 让 RelayDock 主控能识别这些 client 的归属、做流量统计 / routing 限定。
//
// 一个 inbound 上多个 client 各算一行(不强 UNIQUE);credential_json 是去重 key,
// 同 client 反复扫描不会重复入库。
func (r *TrafficRepository) EnsureAdminInboundClient(ctx context.Context, username string, serverID int64, inboundTag, protocol, credentialJSON string) (bool, error) {
	if r == nil || r.db == nil {
		return false, errors.New("traffic repository not initialized")
	}
	var existsID int64
	err := r.db.QueryRowContext(ctx,
		`SELECT id FROM user_inbound_configs
		 WHERE username = ? AND server_id = ? AND inbound_tag = ? AND credential_json = ?
		 LIMIT 1`,
		username, serverID, inboundTag, credentialJSON,
	).Scan(&existsID)
	if err == nil && existsID > 0 {
		return false, nil
	}
	if err != nil && err != sql.ErrNoRows {
		return false, err
	}
	if _, err := r.db.ExecContext(ctx,
		`INSERT INTO user_inbound_configs (username, server_id, inbound_tag, protocol, credential_json) VALUES (?, ?, ?, ?, ?)`,
		username, serverID, inboundTag, protocol, credentialJSON,
	); err != nil {
		return false, err
	}
	return true, nil
}

func (r *TrafficRepository) GetUserInboundConfig(ctx context.Context, username string, serverID int64, inboundTag string) (*UserInboundConfig, error) {
	var c UserInboundConfig
	err := r.db.QueryRowContext(ctx,
		`SELECT id, username, server_id, inbound_tag, protocol, credential_json, created_at FROM user_inbound_configs WHERE username = ? AND server_id = ? AND inbound_tag = ? LIMIT 1`,
		username, serverID, inboundTag).Scan(&c.ID, &c.Username, &c.ServerID, &c.InboundTag, &c.Protocol, &c.CredentialJSON, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UserOutbound 记录用户添加的出站配置
type UserOutbound struct {
	ID           int64
	Username     string
	ServerID     int64
	InboundTag   string
	OutboundTag  string
	OutboundJSON string
	CreatedAt    time.Time
}

func (r *TrafficRepository) SaveUserOutbound(ctx context.Context, uo UserOutbound) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO user_outbounds (username, server_id, inbound_tag, outbound_tag, outbound_json) VALUES (?, ?, ?, ?, ?)`,
		uo.Username, uo.ServerID, uo.InboundTag, uo.OutboundTag, uo.OutboundJSON)
	return err
}

func (r *TrafficRepository) GetUserOutbounds(ctx context.Context, username string) ([]UserOutbound, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, username, server_id, inbound_tag, outbound_tag, outbound_json, created_at FROM user_outbounds WHERE username = ?`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var outbounds []UserOutbound
	for rows.Next() {
		var o UserOutbound
		if err := rows.Scan(&o.ID, &o.Username, &o.ServerID, &o.InboundTag, &o.OutboundTag, &o.OutboundJSON, &o.CreatedAt); err != nil {
			return nil, err
		}
		outbounds = append(outbounds, o)
	}
	return outbounds, rows.Err()
}

func (r *TrafficRepository) GetUserOutbound(ctx context.Context, username string, serverID int64, outboundTag string) (*UserOutbound, error) {
	var o UserOutbound
	err := r.db.QueryRowContext(ctx,
		`SELECT id, username, server_id, inbound_tag, outbound_tag, outbound_json, created_at FROM user_outbounds WHERE username = ? AND server_id = ? AND outbound_tag = ?`,
		username, serverID, outboundTag).Scan(&o.ID, &o.Username, &o.ServerID, &o.InboundTag, &o.OutboundTag, &o.OutboundJSON, &o.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &o, nil
}

func (r *TrafficRepository) DeleteUserOutbound(ctx context.Context, username string, serverID int64, outboundTag string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM user_outbounds WHERE username = ? AND server_id = ? AND outbound_tag = ?`,
		username, serverID, outboundTag)
	return err
}

func (r *TrafficRepository) DeleteUserOutboundsByUsername(ctx context.Context, username string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM user_outbounds WHERE username = ?`, username)
	return err
}

// DeleteUserOutboundByServerTag 按 (server_id, outbound_tag) 删 user_outbounds 行(不限 username)。
// 删节点时级联清理「以该节点为出口的出站」用 —— landing/routed 出站不在此表,删不到也无妨(best-effort)。
func (r *TrafficRepository) DeleteUserOutboundByServerTag(ctx context.Context, serverID int64, outboundTag string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM user_outbounds WHERE server_id = ? AND outbound_tag = ?`, serverID, outboundTag)
	return err
}
