package storage

import (
	"context"
	"database/sql"
	"fmt"
)

// The installation flag survives deletion of the founder's row. The user flag
// follows an in-place rename and cannot be inherited by a new account.
func (r *TrafficRepository) migrateWebSSH() error {
	if err := r.ensureUserColumn("installation_founder", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("webssh_enabled", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS webssh_installation (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    founder_pinned INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1
);
INSERT OR IGNORE INTO webssh_installation (id) VALUES (1);
CREATE TABLE IF NOT EXISTS installed_plugins (
    id TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    name TEXT NOT NULL,
    publisher TEXT NOT NULL,
    description TEXT NOT NULL,
    capability TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    archive BLOB NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_installation_founder ON users (installation_founder) WHERE installation_founder = 1;
UPDATE users SET installation_founder = 1
WHERE rowid = (SELECT rowid FROM users WHERE role = 'admin' ORDER BY created_at, rowid LIMIT 1)
  AND (SELECT founder_pinned FROM webssh_installation WHERE id = 1) = 0;
UPDATE webssh_installation SET founder_pinned = 1
WHERE id = 1 AND EXISTS (SELECT 1 FROM users WHERE installation_founder = 1);
CREATE TRIGGER IF NOT EXISTS pin_founder_on_admin_insert AFTER INSERT ON users
WHEN NEW.role = 'admin' AND (SELECT founder_pinned FROM webssh_installation WHERE id = 1) = 0
BEGIN
    UPDATE users SET installation_founder = 1 WHERE rowid = NEW.rowid;
    UPDATE webssh_installation SET founder_pinned = 1 WHERE id = 1;
END;
CREATE TRIGGER IF NOT EXISTS pin_founder_on_admin_promotion AFTER UPDATE OF role ON users
WHEN NEW.role = 'admin' AND (SELECT founder_pinned FROM webssh_installation WHERE id = 1) = 0
BEGIN
    UPDATE users SET installation_founder = 1 WHERE rowid = NEW.rowid;
    UPDATE webssh_installation SET founder_pinned = 1 WHERE id = 1;
END;
`)
	if err != nil {
		return fmt.Errorf("initialize WebSSH settings: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return r.ensureTableColumn("installed_plugins", "sha256", "TEXT NOT NULL DEFAULT ''")
}

func (r *TrafficRepository) IsInstallationFounder(ctx context.Context, username string) (bool, error) {
	var founder bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM users WHERE username = ? AND installation_founder = 1
	)`, username).Scan(&founder)
	return founder, err
}

func (r *TrafficRepository) WebSSHEnabled(ctx context.Context, serverID int64) (global, node bool, err error) {
	if serverID == 0 {
		err = r.db.QueryRowContext(ctx, `SELECT w.enabled FROM webssh_installation w
			CROSS JOIN installed_plugins p WHERE w.id = 1 AND p.id = 'webssh'`).Scan(&global)
		return
	}
	if serverID > 0 && r.IsFederatedServer(ctx, serverID) {
		return false, false, sql.ErrNoRows
	}
	err = r.db.QueryRowContext(ctx, `SELECT w.enabled, s.webssh_enabled
		FROM webssh_installation w CROSS JOIN remote_servers s CROSS JOIN installed_plugins p
		WHERE w.id = 1 AND p.id = 'webssh' AND s.id = ? AND s.deleted_at IS NULL`, serverID).Scan(&global, &node)
	return
}

// Apply the authorization condition in the same write as the switch.
func (r *TrafficRepository) SetWebSSHEnabled(ctx context.Context, founder string, serverID int64, enabled bool) (bool, error) {
	if serverID > 0 && r.IsFederatedServer(ctx, serverID) {
		return false, nil
	}
	query := `UPDATE remote_servers SET webssh_enabled = ? WHERE id = ? AND deleted_at IS NULL`
	if serverID == 0 {
		query = `UPDATE webssh_installation SET enabled = ? WHERE id = ?`
		serverID = 1
	}
	result, err := r.db.ExecContext(ctx, query+` AND EXISTS (
		SELECT 1 FROM installed_plugins WHERE id = 'webssh'
	) AND EXISTS (`+activeFounderSQL+`)`, enabled, serverID, founder)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}
