package storage

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

const tgInviteAttemptsSchema = `
CREATE TABLE IF NOT EXISTS tg_invite_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL, username TEXT NOT NULL, tg_id INTEGER NOT NULL, action TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending', message TEXT NOT NULL DEFAULT '', provisional INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, finished_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tg_invite_attempts_code ON tg_invite_attempts(code, state);
CREATE INDEX IF NOT EXISTS idx_tg_invite_attempts_user ON tg_invite_attempts(username, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tg_invite_pending_user ON tg_invite_attempts(username) WHERE state='pending';
CREATE UNIQUE INDEX IF NOT EXISTS idx_tg_invite_pending_telegram ON tg_invite_attempts(tg_id) WHERE state='pending';
`

const tgExpireAttempts = `UPDATE tg_invite_attempts SET state='failed', message='处理超时，可重新提交', finished_at=CURRENT_TIMESTAMP WHERE state='pending' AND created_at < datetime('now','-15 minutes')`

// BeginTGInvite reserves capacity. A package registration owns its provisional
// account until assignment succeeds, so a retry can safely resume it.
func (r *TrafficRepository) BeginTGInvite(ctx context.Context, code, username string, tgID int64, action, email, hash string, settle bool) (int64, error) {
	conn, err := r.beginImmediateTransaction(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = finishImmediateTransaction(context.Background(), conn, false) }()
	if _, err := conn.ExecContext(ctx, tgExpireAttempts); err != nil {
		return 0, err
	}
	var revoked bool
	var uses, maxUses, pending int
	var expires sql.NullTime
	err = conn.QueryRowContext(ctx, `SELECT revoked, used_count, max_uses, expires_at,
     (SELECT COUNT(*) FROM tg_invite_attempts WHERE code=invite_codes.code AND state='pending')
     FROM invite_codes WHERE code=?`, code).Scan(&revoked, &uses, &maxUses, &expires, &pending)
	if err != nil || revoked || expires.Valid && !expires.Time.After(time.Now()) || maxUses > 0 && uses+pending >= maxUses {
		return 0, errors.New("邀请码不可用或正在处理")
	}
	var already int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM invite_code_uses WHERE code=? AND (username=? OR tg_id=?)`, code, username, tgID).Scan(&already); err != nil {
		return 0, err
	}
	if already > 0 {
		return 0, errors.New("此账号已使用该邀请码")
	}
	var bound int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE telegram_id=?`, tgID).Scan(&bound); err != nil {
		return 0, err
	}
	if action != "renew" && bound > 0 {
		return 0, errors.New("当前 Telegram 已绑定账号")
	}

	if action == "register" {
		var owned int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM tg_invite_attempts a JOIN users u ON u.username=a.username
       WHERE a.code=? AND a.username=? AND a.tg_id=? AND a.provisional=1 AND a.state='failed'
       AND datetime(u.created_at)<=datetime(a.created_at) AND u.is_active=0 AND COALESCE(u.telegram_id,0)=0 AND COALESCE(u.package_id,0)=0`, code, username, tgID).Scan(&owned); err != nil {
			return 0, err
		}
		if owned > 0 {
			_, err = conn.ExecContext(ctx, `UPDATE users SET password_hash=?, email=? WHERE username=?`, hash, email, username)
		} else {
			_, err = conn.ExecContext(ctx, `INSERT INTO users(username,password_hash,email,nickname,role,is_active,remark) VALUES(?,?,?,?,'user',0,'TG 注册')`, username, hash, email, username)
		}
		if err != nil {
			return 0, errors.New("用户名或邮箱已被占用")
		}
	}
	result, err := conn.ExecContext(ctx, `INSERT INTO tg_invite_attempts(code,username,tg_id,action,provisional) VALUES(?,?,?,?,?)`, code, username, tgID, action, action == "register")
	if err != nil {
		return 0, errors.New("此账号已有邀请码正在处理")
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	if settle {
		if err := finishTGInvite(ctx, conn, id); err != nil {
			return 0, err
		}
	}
	return id, finishImmediateTransaction(ctx, conn, true)
}

func finishTGInvite(ctx context.Context, q trafficReadWriter, id int64) error {
	var code, username, action string
	var tgID int64
	if err := q.QueryRowContext(ctx, `SELECT code,username,tg_id,action FROM tg_invite_attempts WHERE id=? AND state='pending'`, id).Scan(&code, &username, &tgID, &action); err != nil {
		return err
	}
	if action == "bind" || action == "register" {
		result, err := q.ExecContext(ctx, `UPDATE users SET is_active=1,telegram_id=?,telegram_bound_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP
       WHERE username=? AND role='user' AND is_active=? AND COALESCE(telegram_id,0)=0`, tgID, username, action == "bind")
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return errors.New("账号已绑定、已停用或不可绑定")
		}
	} else {
		var exists int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username=? AND role='user' AND is_active=1 AND telegram_id=?`, username, tgID).Scan(&exists); err != nil {
			return err
		}
		if exists != 1 {
			return errors.New("账号绑定或启用状态已变更")
		}
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO invite_code_uses(code,username,tg_id) VALUES(?,?,?)`, code, username, tgID); err != nil {
		return err
	}
	result, err := q.ExecContext(ctx, `UPDATE invite_codes SET used_count=used_count+1 WHERE code=? AND (max_uses<=0 OR used_count<max_uses)`, code)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errors.New("邀请码已用尽或已删除")
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO tg_audit(tg_id,username,action,detail) VALUES(?,?,?,?)`, tgID, username, action, "invite_code="+code); err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `UPDATE tg_invite_attempts SET state='success',finished_at=CURRENT_TIMESTAMP WHERE id=?`, id)
	return err
}

type tgPackageInviteKey struct{}
type tgPackageInvite struct {
	id, packageID int64
	username      string
	end           time.Time
}

func WithTGPackageInvite(ctx context.Context, id int64, username string, packageID int64, end time.Time) context.Context {
	return context.WithValue(ctx, tgPackageInviteKey{}, tgPackageInvite{id, packageID, username, end})
}

func finishTGPackageInviteTx(ctx context.Context, tx *sql.Tx, username string, packageID int64, end time.Time) error {
	invite, ok := ctx.Value(tgPackageInviteKey{}).(tgPackageInvite)
	if !ok || invite.username != username || invite.packageID != packageID || !invite.end.Equal(end) {
		return nil
	}
	return finishTGInvite(ctx, tx, invite.id)
}

func (r *TrafficRepository) FailTGInvite(ctx context.Context, id int64, message string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE tg_invite_attempts SET state='failed',message=?,finished_at=CURRENT_TIMESTAMP WHERE id=? AND state='pending'`, message, id)
	return err
}

// Refund a committed use only after the package switch was compensated.
func (r *TrafficRepository) RefundTGInvite(ctx context.Context, id int64, message string) error {
	conn, err := r.beginImmediateTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = finishImmediateTransaction(context.Background(), conn, false) }()
	var code, username string
	err = conn.QueryRowContext(ctx, `SELECT code,username FROM tg_invite_attempts WHERE id=? AND state='success' AND action='renew'`, id).Scan(&code, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `DELETE FROM invite_code_uses WHERE code=? AND username=?`, code, username); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `UPDATE invite_codes SET used_count=MAX(used_count-1,0) WHERE code=?`, code); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `UPDATE tg_invite_attempts SET state='failed',message=?,finished_at=CURRENT_TIMESTAMP WHERE id=?`, message, id); err != nil {
		return err
	}
	return finishImmediateTransaction(ctx, conn, true)
}

func (r *TrafficRepository) RecordTGInviteFailure(ctx context.Context, code, username string, tgID int64, action, message string) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO tg_invite_attempts(code,username,tg_id,action,state,message,finished_at)
	 SELECT ?,?,?,?,'failed',?,CURRENT_TIMESTAMP WHERE NOT EXISTS(
	 SELECT 1 FROM tg_invite_attempts WHERE code=? AND username=? AND tg_id=? AND state='failed' AND message=?
	  AND created_at>=datetime('now','-5 minutes'))`, code, username, tgID, action, message, code, username, tgID, message)
	return err
}

func (r *TrafficRepository) UpdateTGHandle(ctx context.Context, username string, tgID int64, handle string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET telegram_username=? WHERE username=? AND telegram_id=?`, handle, username, tgID)
	return err
}

type TGActivity struct {
	Code     string    `json:"code,omitempty"`
	Username string    `json:"username"`
	Action   string    `json:"action"`
	State    string    `json:"state"`
	Message  string    `json:"message,omitempty"`
	At       time.Time `json:"at"`
}

func (r *TrafficRepository) ListTGActivity(ctx context.Context, code, username string, failedOnly bool) ([]TGActivity, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT activity.code, activity.username, activity.action, activity.state, activity.message, strftime('%Y-%m-%dT%H:%M:%SZ',activity.at) FROM (
     SELECT code,username,action,CASE WHEN state='pending' AND created_at<datetime('now','-15 minutes') THEN 'failed' ELSE state END AS state,message,COALESCE(finished_at,created_at) AS at
     FROM tg_invite_attempts a WHERE (?='' OR code=?) AND (?='' OR username=?)
     AND (NOT ? OR NOT EXISTS (SELECT 1 FROM tg_invite_attempts newer WHERE newer.code=a.code AND newer.username=a.username AND newer.id>a.id))
     UNION ALL SELECT u.code,u.username,'legacy','success','',u.used_at FROM invite_code_uses u WHERE (?='' OR u.code=?) AND (?='' OR u.username=?)
     AND NOT EXISTS (SELECT 1 FROM tg_invite_attempts a WHERE a.code=u.code AND a.username=u.username AND a.state='success')
     UNION ALL SELECT code,bind_username,'issued_'||CASE WHEN kind='bind' THEN 'bind' ELSE 'renew' END,'success',remark,created_at
       FROM invite_codes WHERE ?<>'' AND bind_username=? AND (?='' OR code=?)
     UNION ALL SELECT '',username,action,'success',detail,at FROM tg_audit WHERE ?='' AND (?='' OR username=?) AND action IN ('unbind','admin_unbind','notify_on','notify_off')
     ) activity WHERE (?='' OR EXISTS (SELECT 1 FROM users WHERE users.username=activity.username AND datetime(users.created_at)<=datetime(activity.at))) AND (NOT ? OR activity.state='failed' AND datetime(activity.at)>=datetime('now','-7 days'))
     ORDER BY activity.at DESC LIMIT 100`, code, code, username, username, failedOnly, code, code, username, username, username, username, code, code, code, username, username, username, failedOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TGActivity{}
	for rows.Next() {
		var item TGActivity
		var at string
		if err := rows.Scan(&item.Code, &item.Username, &item.Action, &item.State, &item.Message, &at); err != nil {
			return nil, err
		}
		item.At, _ = time.Parse(time.RFC3339, at)
		out = append(out, item)
	}
	return out, rows.Err()
}

type TGAccount struct {
	TelegramID string     `json:"telegram_id,omitempty"`
	Handle     string     `json:"handle,omitempty"`
	BoundAt    *time.Time `json:"bound_at,omitempty"`
	Notify     bool       `json:"notify"`
}

func (r *TrafficRepository) GetTGAccount(ctx context.Context, username string) (TGAccount, error) {
	var out TGAccount
	var id sql.NullInt64
	var at sql.NullTime
	err := r.db.QueryRowContext(ctx, `SELECT telegram_id,COALESCE(telegram_username,''),telegram_bound_at,COALESCE(tg_notify_enabled,0) FROM users WHERE username=? AND role='user'`, username).Scan(&id, &out.Handle, &at, &out.Notify)
	if id.Valid && id.Int64 != 0 {
		out.TelegramID = strconv.FormatInt(id.Int64, 10)
	}
	if at.Valid {
		out.BoundAt = &at.Time
	}
	return out, err
}

func (r *TrafficRepository) AdminUnbindTelegram(ctx context.Context, username, expected, actor string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE users SET telegram_id=NULL,telegram_username='',telegram_bound_at=NULL,tg_notify_enabled=0,updated_at=CURRENT_TIMESTAMP WHERE username=? AND role='user' AND CAST(telegram_id AS TEXT)=?`, username, expected)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrUserNotFound
	}
	if _, err = tx.ExecContext(ctx, `UPDATE invite_codes SET revoked=1 WHERE kind='bind' AND bind_username=?`, username); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO tg_audit(tg_id,username,action,detail) VALUES(?,?,'admin_unbind',?)`, expected, username, "管理员："+actor); err != nil {
		return err
	}
	return tx.Commit()
}

type TGConsoleCounts struct {
	Bound   int `json:"bound"`
	Invites int `json:"invites"`
	Failed  int `json:"failed"`
}

func (r *TrafficRepository) TGConsoleCounts(ctx context.Context) (TGConsoleCounts, error) {
	var out TGConsoleCounts
	err := r.db.QueryRowContext(ctx, `SELECT
 (SELECT COUNT(*) FROM users WHERE role='user' AND COALESCE(telegram_id,0)<>0),
 (SELECT COUNT(*) FROM invite_codes WHERE revoked=0 AND (max_uses<=0 OR used_count<max_uses) AND (expires_at IS NULL OR datetime(expires_at)>CURRENT_TIMESTAMP)),
 (SELECT COUNT(*) FROM tg_invite_attempts a WHERE (state='failed' OR state='pending' AND created_at<datetime('now','-15 minutes'))
  AND datetime(COALESCE(finished_at,created_at))>=datetime('now','-7 days')
  AND NOT EXISTS(SELECT 1 FROM tg_invite_attempts b WHERE b.id>a.id AND b.code=a.code AND b.username=a.username))`).Scan(&out.Bound, &out.Invites, &out.Failed)
	return out, err
}

func (r *TrafficRepository) ListTGLinkedUsers(ctx context.Context) (map[string]bool, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT username FROM users WHERE role='user' AND COALESCE(telegram_id,0)<>0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := map[string]bool{}
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return nil, err
		}
		users[username] = true
	}
	return users, rows.Err()
}
