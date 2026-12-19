package storage

import "context"

func (r *TrafficRepository) SetUserTOTPSecret(ctx context.Context, username, secret string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET totp_secret = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, secret, username)
	return err
}

func (r *TrafficRepository) EnableUserTOTP(ctx context.Context, username, recoveryCodes string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET totp_enabled = 1, recovery_codes = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?`, recoveryCodes, username)
	return err
}

func (r *TrafficRepository) DisableUserTOTP(ctx context.Context, username string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET totp_enabled = 0, totp_secret = '', recovery_codes = '[]', updated_at = CURRENT_TIMESTAMP WHERE username = ?`, username)
	return err
}

// OverrideScript CRUD

func (r *TrafficRepository) ListOverrideScripts(ctx context.Context, username string, hook string) ([]OverrideScript, error) {
	query := `SELECT id, username, name, hook, content, enabled, sort_order, created_at, updated_at
		FROM override_scripts WHERE username = ?`
	args := []interface{}{username}

	if hook != "" {
		query += " AND hook = ?"
		args = append(args, hook)
	}
	query += " ORDER BY sort_order ASC, id ASC"

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scripts []OverrideScript
	for rows.Next() {
		var s OverrideScript
		if err := rows.Scan(&s.ID, &s.Username, &s.Name, &s.Hook, &s.Content, &s.Enabled, &s.SortOrder, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		scripts = append(scripts, s)
	}
	return scripts, rows.Err()
}

func (r *TrafficRepository) GetOverrideScript(ctx context.Context, id int64, username string) (*OverrideScript, error) {
	var s OverrideScript
	err := r.db.QueryRowContext(ctx,
		`SELECT id, username, name, hook, content, enabled, sort_order, created_at, updated_at
		FROM override_scripts WHERE id = ? AND username = ?`, id, username).Scan(
		&s.ID, &s.Username, &s.Name, &s.Hook, &s.Content, &s.Enabled, &s.SortOrder, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (r *TrafficRepository) CreateOverrideScript(ctx context.Context, s *OverrideScript) (int64, error) {
	result, err := r.db.ExecContext(ctx,
		`INSERT INTO override_scripts (username, name, hook, content, enabled, sort_order) VALUES (?, ?, ?, ?, ?, ?)`,
		s.Username, s.Name, s.Hook, s.Content, s.Enabled, s.SortOrder)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func (r *TrafficRepository) UpdateOverrideScript(ctx context.Context, s *OverrideScript) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE override_scripts SET name = ?, hook = ?, content = ?, enabled = ?, sort_order = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND username = ?`,
		s.Name, s.Hook, s.Content, s.Enabled, s.SortOrder, s.ID, s.Username)
	return err
}

func (r *TrafficRepository) DeleteOverrideScript(ctx context.Context, id int64, username string) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM override_scripts WHERE id = ? AND username = ?`, id, username)
	return err
}
