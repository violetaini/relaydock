package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const remoteProbeSwitchSchema = `
CREATE TABLE IF NOT EXISTS remote_server_probe_switches (
	server_id INTEGER PRIMARY KEY REFERENCES remote_servers(id) ON DELETE CASCADE,
	ticket_hash TEXT NOT NULL UNIQUE,
	install_nonce_hash TEXT NOT NULL DEFAULT '',
	from_mode TEXT NOT NULL,
	target_mode TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	downloaded INTEGER NOT NULL DEFAULT 0,
	result TEXT NOT NULL DEFAULT ''
);`

type RemoteProbeSwitch struct {
	ServerID   int64  `json:"-"`
	From       string `json:"from"`
	Target     string `json:"target"`
	Downloaded bool   `json:"-"`
	Deadline   int64  `json:"-"`
	Result     string `json:"status"`
}

func (s *RemoteProbeSwitch) Active() bool {
	return s != nil && s.Result == "" && s.Deadline > time.Now().UnixNano()
}

func scanRemoteProbeSwitch(row *sql.Row) (*RemoteProbeSwitch, error) {
	var s RemoteProbeSwitch
	if err := row.Scan(&s.ServerID, &s.From, &s.Target, &s.Deadline, &s.Result, &s.Downloaded); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &s, nil
}

func (r *TrafficRepository) GetRemoteProbeSwitch(ctx context.Context, id int64) (*RemoteProbeSwitch, error) {
	return scanRemoteProbeSwitch(r.db.QueryRowContext(ctx, `SELECT server_id, from_mode, target_mode, expires_at, result, downloaded
		FROM remote_server_probe_switches WHERE server_id = ?`, id))
}

func (r *TrafficRepository) RemoteProbeSwitchByTicket(ctx context.Context, ticket string) (*RemoteProbeSwitch, error) {
	return scanRemoteProbeSwitch(r.db.QueryRowContext(ctx, `SELECT server_id, from_mode, target_mode, expires_at, result, downloaded
		FROM remote_server_probe_switches WHERE ticket_hash = ?`, remoteInstallationNonceHash(ticket)))
}

// CreateRemoteProbeSwitch is called while the exclusive server mutation lease is held.
func (r *TrafficRepository) CreateRemoteProbeSwitch(ctx context.Context, id int64, from, target, ticket string, expires time.Time) error {
	res, err := r.db.ExecContext(ctx, `INSERT INTO remote_server_probe_switches(server_id,ticket_hash,from_mode,target_mode,expires_at)
		VALUES(?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET ticket_hash=excluded.ticket_hash,
		from_mode=excluded.from_mode,target_mode=excluded.target_mode,expires_at=excluded.expires_at,
		install_nonce_hash='',downloaded=0,result=''
		WHERE remote_server_probe_switches.result <> '' OR remote_server_probe_switches.expires_at <= ?`,
		id, remoteInstallationNonceHash(ticket), from, target, expires.UnixNano(), time.Now().UnixNano())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		err = ErrRemoteInstallationActive
	}
	return err
}

func (r *TrafficRepository) ConsumeRemoteProbeSwitch(ctx context.Context, ticket, installNonce string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE remote_server_probe_switches SET downloaded=1,install_nonce_hash=?
		WHERE ticket_hash=? AND downloaded=0 AND result='' AND expires_at>?`,
		remoteInstallationNonceHash(installNonce), remoteInstallationNonceHash(ticket), time.Now().UnixNano())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r *TrafficRepository) IsRemoteProbeSwitchInstaller(ctx context.Context, id int64, nonce string) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM remote_server_probe_switches
		WHERE server_id=? AND target_mode='embedded' AND install_nonce_hash=? AND downloaded=1 AND result='' AND expires_at>?)`,
		id, remoteInstallationNonceHash(nonce), time.Now().UnixNano()).Scan(&exists)
	return exists, err
}

func (r *TrafficRepository) FinishRemoteProbeSwitch(ctx context.Context, id int64, ticket string, result string) error {
	release, err := r.acquireRemoteServerInstallationExclusive(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var from, target, already string
	var downloaded bool
	var expires int64
	hash := remoteInstallationNonceHash(ticket)
	if err := tx.QueryRowContext(ctx, `SELECT from_mode,target_mode,result,downloaded,expires_at
		FROM remote_server_probe_switches WHERE server_id=? AND ticket_hash=?`, id, hash).Scan(&from, &target, &already, &downloaded, &expires); err != nil {
		return err
	}
	if already == result {
		return nil
	}
	if already != "" || (result == "success" && (!downloaded || expires <= time.Now().UnixNano())) {
		return ErrRemoteInstallationInvalid
	}
	if result == "success" {
		res, err := tx.ExecContext(ctx, `UPDATE remote_servers SET xray_mode=?,xray_running=?,
			xray_version=CASE WHEN ?='probe' THEN '' ELSE xray_version END,
			updated_at=CURRENT_TIMESTAMP WHERE id=? AND xray_mode=? AND deleted_at IS NULL`, target, target == "embedded", target, id, from)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrRemoteInstallationInvalid
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE remote_server_probe_switches SET result=? WHERE server_id=? AND ticket_hash=?`, result, id, hash); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *TrafficRepository) RemoteProbeSwitchInstallComplete(ctx context.Context, id int64) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM remote_server_probe_switches s
		JOIN remote_server_installations i ON i.server_id = s.server_id AND i.nonce_hash = s.install_nonce_hash
		WHERE s.server_id=? AND i.completed_at IS NOT NULL)`, id).Scan(&exists)
	return exists, err
}
