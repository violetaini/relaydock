package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// 保留提供的文件名的新规则版本并返回新版本号。
func (r *TrafficRepository) SaveRuleVersion(ctx context.Context, filename, content, createdBy string) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}

	filename = strings.TrimSpace(filename)
	createdBy = strings.TrimSpace(createdBy)
	if filename == "" {
		return 0, errors.New("filename is required")
	}
	if err := ValidateSubscribeFilename(filename); err != nil {
		return 0, err
	}
	if createdBy == "" {
		return 0, errors.New("createdBy is required")
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		} else {
			_ = tx.Commit()
		}
	}()

	var currentVersion sql.NullInt64
	if err = tx.QueryRowContext(ctx, `SELECT MAX(version) FROM rule_versions WHERE filename = ?`, filename).Scan(&currentVersion); err != nil {
		return 0, fmt.Errorf("query max version: %w", err)
	}

	newVersion := int64(1)
	if currentVersion.Valid {
		newVersion = currentVersion.Int64 + 1
	}

	if _, err = tx.ExecContext(ctx, `INSERT INTO rule_versions (filename, version, content, created_by) VALUES (?, ?, ?, ?)`, filename, newVersion, content, createdBy); err != nil {
		return 0, fmt.Errorf("insert rule version: %w", err)
	}

	return newVersion, nil
}

// SaveRuleVersionWithoutSubscribe archives a standalone rule only while no
// subscription owns the filename. The single INSERT statement is the database
// fence: if create/rename wins first it inserts zero rows; if this insert wins,
// create/rename observes the new history and refuses to claim the scope.
func (r *TrafficRepository) SaveRuleVersionWithoutSubscribe(ctx context.Context, filename, content, createdBy string) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	filename = strings.TrimSpace(filename)
	createdBy = strings.TrimSpace(createdBy)
	if err := ValidateSubscribeFilename(filename); err != nil {
		return 0, err
	}
	if createdBy == "" {
		return 0, errors.New("createdBy is required")
	}
	var version int64
	err := r.db.QueryRowContext(ctx, `INSERT INTO rule_versions (filename, version, content, created_by)
		SELECT ?, COALESCE((SELECT MAX(version) FROM rule_versions WHERE filename = ?), 0) + 1, ?, ?
		WHERE NOT EXISTS (SELECT 1 FROM subscribe_files WHERE filename = ?)
		RETURNING version`, filename, filename, content, createdBy, filename).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrSubscribeFileChanged
	}
	if err != nil {
		return 0, fmt.Errorf("insert standalone rule version: %w", err)
	}
	return version, nil
}

// SaveRuleVersionForSubscribe fences an archived write to the subscription ID
// and filename observed by the caller. A concurrent rename that commits first
// makes the insert fail closed instead of recreating history under the old
// filename/scope.
func (r *TrafficRepository) SaveRuleVersionForSubscribe(ctx context.Context, subscribeID int64, filename, content, createdBy string) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	filename = strings.TrimSpace(filename)
	createdBy = strings.TrimSpace(createdBy)
	if subscribeID <= 0 || filename == "" || createdBy == "" {
		return 0, errors.New("subscription id, filename and createdBy are required")
	}
	if err := ValidateSubscribeFilename(filename); err != nil {
		return 0, err
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin fenced rule version: %w", err)
	}
	defer tx.Rollback()
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM subscribe_files WHERE id = ? AND filename = ?`, subscribeID, filename).Scan(&active); err != nil {
		return 0, fmt.Errorf("verify fenced rule version subscription: %w", err)
	}
	if active != 1 {
		return 0, ErrSubscribeFileChanged
	}

	var currentVersion sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM rule_versions WHERE filename = ?`, filename).Scan(&currentVersion); err != nil {
		return 0, fmt.Errorf("query fenced max version: %w", err)
	}
	newVersion := int64(1)
	if currentVersion.Valid {
		newVersion = currentVersion.Int64 + 1
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rule_versions (filename, version, content, created_by) VALUES (?, ?, ?, ?)`, filename, newVersion, content, createdBy); err != nil {
		return 0, fmt.Errorf("insert fenced rule version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit fenced rule version: %w", err)
	}
	return newVersion, nil
}

// ListAllRuleVersionContents returns every archived rule payload. It is kept
// separate from ListRuleVersions because startup migrations need the stable DB
// row ID and must not be limited to one filename or a display-oriented limit.
func (r *TrafficRepository) ListAllRuleVersionContents(ctx context.Context) ([]RuleVersionContent, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	rows, err := r.db.QueryContext(ctx, `SELECT id, filename, content FROM rule_versions ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query all rule version contents: %w", err)
	}
	defer rows.Close()

	var versions []RuleVersionContent
	for rows.Next() {
		var version RuleVersionContent
		if err := rows.Scan(&version.ID, &version.Filename, &version.Content); err != nil {
			return nil, fmt.Errorf("scan rule version content: %w", err)
		}
		if err := ValidateSubscribeFilename(version.Filename); err != nil {
			return nil, fmt.Errorf("invalid stored rule version filename for id %d: %w", version.ID, err)
		}
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rule version contents: %w", err)
	}
	return versions, nil
}

// ListRuleVersionContentsByFilename returns every archived payload and its
// stable row ID for a filename-scoped secret rebind.
func (r *TrafficRepository) ListRuleVersionContentsByFilename(ctx context.Context, filename string) ([]RuleVersionContent, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return nil, errors.New("filename is required")
	}
	if err := ValidateSubscribeFilename(filename); err != nil {
		return nil, err
	}

	rows, err := r.db.QueryContext(ctx, `SELECT id, filename, content FROM rule_versions WHERE filename = ? ORDER BY id ASC`, filename)
	if err != nil {
		return nil, fmt.Errorf("query rule version contents by filename: %w", err)
	}
	defer rows.Close()

	var versions []RuleVersionContent
	for rows.Next() {
		var version RuleVersionContent
		if err := rows.Scan(&version.ID, &version.Filename, &version.Content); err != nil {
			return nil, fmt.Errorf("scan rule version content by filename: %w", err)
		}
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rule version contents by filename: %w", err)
	}
	return versions, nil
}

// UpdateRuleVersionContents applies a startup content migration atomically.
// A missing row is treated as an error so a partially stale migration plan can
// never leave only some archived subscription versions updated.
func (r *TrafficRepository) UpdateRuleVersionContents(ctx context.Context, updates map[int64]string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if len(updates) == 0 {
		return nil
	}

	ids := make([]int64, 0, len(updates))
	for id := range updates {
		if id <= 0 {
			return fmt.Errorf("rule version id must be positive: %d", id)
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin rule version content update: %w", err)
	}
	defer tx.Rollback()
	for _, id := range ids {
		result, err := tx.ExecContext(ctx, `UPDATE rule_versions SET content = ? WHERE id = ?`, updates[id], id)
		if err != nil {
			return fmt.Errorf("update rule version %d content: %w", id, err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("verify rule version %d content update: %w", id, err)
		}
		if updated != 1 {
			return fmt.Errorf("rule version %d not found", id)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit rule version content update: %w", err)
	}
	// Rule-version migrations can replace legacy plaintext secret material.
	// Compact after commit so the previous payload is not recoverable from WAL
	// frames or freed SQLite pages.
	if _, err := r.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("checkpoint rule version content update: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("compact rule version content update: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("finalize rule version content update: %w", err)
	}
	return nil
}

// 返回文件的最新规则版本。
func (r *TrafficRepository) ListRuleVersions(ctx context.Context, filename string, limit int) ([]RuleVersion, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	filename = strings.TrimSpace(filename)
	if filename == "" {
		return nil, errors.New("filename is required")
	}
	if err := ValidateSubscribeFilename(filename); err != nil {
		return nil, err
	}

	if limit <= 0 {
		limit = 10
	}

	rows, err := r.db.QueryContext(ctx, `SELECT version, content, created_by, created_at FROM rule_versions WHERE filename = ? ORDER BY version DESC LIMIT ?`, filename, limit)
	if err != nil {
		return nil, fmt.Errorf("query rule versions: %w", err)
	}
	defer rows.Close()

	var versions []RuleVersion
	for rows.Next() {
		var rv RuleVersion
		rv.Filename = filename
		if err := rows.Scan(&rv.Version, &rv.Content, &rv.CreatedBy, &rv.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan rule version: %w", err)
		}
		versions = append(versions, rv)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rule versions: %w", err)
	}

	return versions, nil
}

// 返回所提供规则文件的最新存储版本。
func (r *TrafficRepository) LatestRuleVersion(ctx context.Context, filename string) (RuleVersion, error) {
	versions, err := r.ListRuleVersions(ctx, filename, 1)
	if err != nil {
		return RuleVersion{}, err
	}
	if len(versions) == 0 {
		return RuleVersion{}, ErrRuleVersionNotFound
	}
	return versions[0], nil
}

// RuleVersion 表示 YAML 规则文件的存档版本。
type RuleVersion struct {
	Filename  string
	Version   int64
	Content   string
	CreatedBy string
	CreatedAt time.Time
}

// RuleVersionContent is the minimal stable record used by content migrations.
type RuleVersionContent struct {
	ID       int64
	Filename string
	Content  string
}
