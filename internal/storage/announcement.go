package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Announcement is one message published to the web console, Telegram Bot or Mini App.
type Announcement struct {
	ID         int64      `json:"id"`
	Type       string     `json:"type"`
	Title      string     `json:"title"`
	Body       string     `json:"body"`
	NodeID     int64      `json:"node_id,omitempty"`
	ViaBot     bool       `json:"via_bot"`
	ViaMiniapp bool       `json:"via_miniapp"`
	ViaWeb     bool       `json:"via_web"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

func (r *TrafficRepository) CreateAnnouncement(ctx context.Context, a Announcement) (int64, error) {
	return r.CreateAnnouncementWithTargets(ctx, a, nil)
}

func (r *TrafficRepository) CreateAnnouncementWithTargets(ctx context.Context, a Announcement, users []TGPackageUser) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var expiresAt any
	if a.ExpiresAt != nil {
		expiresAt = a.ExpiresAt.UTC()
	}
	result, err := tx.ExecContext(ctx,
		`INSERT INTO announcements (type, title, body, node_id, via_bot, via_miniapp, via_web, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.Type, a.Title, a.Body, a.NodeID, boolToInt(a.ViaBot), boolToInt(a.ViaMiniapp), boolToInt(a.ViaWeb), expiresAt)
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	if users != nil {
		if err := insertAnnouncementTargets(ctx, tx, id, users); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

func (r *TrafficRepository) ListActiveAnnouncements(ctx context.Context, miniappOnly bool) ([]Announcement, error) {
	query := `SELECT id, type, title, body, node_id, via_bot, via_miniapp, via_web, created_at, expires_at
	            FROM announcements
	           WHERE (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)`
	if miniappOnly {
		query += ` AND via_miniapp = 1`
	}
	query += ` ORDER BY created_at DESC`
	return r.queryAnnouncements(ctx, query)
}

func (r *TrafficRepository) ListPendingBotAnnouncements(ctx context.Context) ([]Announcement, error) {
	return r.queryAnnouncements(ctx,
		`SELECT id, type, title, body, node_id, via_bot, via_miniapp, via_web, created_at, expires_at
		   FROM announcements a
		  WHERE via_bot = 1 AND bot_delivered_at IS NULL
		    AND (expires_at IS NULL OR datetime(substr(expires_at,1,19))>CURRENT_TIMESTAMP)
		    AND NOT EXISTS(SELECT 1 FROM announcement_bot_recalls q WHERE q.announcement_id=a.id)
		  ORDER BY created_at ASC`)
}

func (r *TrafficRepository) MarkAnnouncementBotDelivered(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE announcements SET bot_delivered_at=CURRENT_TIMESTAMP WHERE id=? AND NOT EXISTS(SELECT 1 FROM announcement_bot_targets WHERE announcement_id=? AND state='pending')`, id, id)
	return err
}

// ListAnnouncementBotDeliveredRecipients returns recipients whose complete
// Telegram message has already been accepted by the Bot API. The composite
// primary key makes this durable state idempotent across poller restarts.
func (r *TrafficRepository) ListAnnouncementBotDeliveredRecipients(ctx context.Context, id int64) (map[int64]struct{}, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT telegram_id FROM announcement_bot_deliveries WHERE announcement_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	delivered := make(map[int64]struct{})
	for rows.Next() {
		var telegramID int64
		if err := rows.Scan(&telegramID); err != nil {
			return nil, err
		}
		delivered[telegramID] = struct{}{}
	}
	return delivered, rows.Err()
}

// MarkAnnouncementBotRecipientDelivered records one successful recipient. It
// is intentionally idempotent so a response retry cannot create duplicates.
func (r *TrafficRepository) MarkAnnouncementBotRecipientDelivered(ctx context.Context, id, telegramID int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx,
		`INSERT INTO announcement_bot_deliveries (announcement_id, telegram_id)
		 VALUES (?, ?)
		 ON CONFLICT(announcement_id, telegram_id) DO NOTHING`,
		id, telegramID)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE announcement_bot_targets SET state='sent',updated_at=CURRENT_TIMESTAMP WHERE announcement_id=? AND telegram_id=?`, id, telegramID); err != nil {
		return err
	}
	return tx.Commit()
}

var ErrWebAnnouncementDeleteUnavailable = errors.New("公告不存在，或包含其他发布渠道")

func (r *TrafficRepository) DeleteAnnouncement(ctx context.Context, id int64) error {
	return r.deleteAnnouncement(ctx, id, false)
}

func (r *TrafficRepository) DeleteWebOnlyAnnouncement(ctx context.Context, id int64) error {
	return r.deleteAnnouncement(ctx, id, true)
}

func (r *TrafficRepository) deleteAnnouncement(ctx context.Context, id int64, webOnly bool) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if webOnly {
		res, err := tx.ExecContext(ctx, `DELETE FROM announcements WHERE id=? AND via_web=1 AND via_bot=0 AND via_miniapp=0`, id)
		if err != nil {
			return err
		}
		deleted, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if deleted == 0 {
			return ErrWebAnnouncementDeleteUnavailable
		}
	}
	if err := deleteAnnouncementChildren(ctx, tx, id); err != nil {
		return err
	}
	if !webOnly {
		if _, err := tx.ExecContext(ctx, `DELETE FROM announcements WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func deleteAnnouncementChildren(ctx context.Context, tx *sql.Tx, id int64) error {
	for _, statement := range []string{
		`DELETE FROM announcement_web_reads WHERE announcement_id = ?`,
		`DELETE FROM announcement_web_edits WHERE announcement_id = ?`,
		`DELETE FROM announcement_bot_targets WHERE announcement_id = ?`,
		`DELETE FROM announcement_bot_batches WHERE announcement_id = ?`,
		`DELETE FROM announcement_bot_deliveries WHERE announcement_id = ?`,
		`DELETE FROM announcement_bot_messages WHERE announcement_id = ?`,
		`DELETE FROM announcement_bot_recalls WHERE announcement_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, statement, id); err != nil {
			return err
		}
	}
	return nil
}

var ErrMiniAppAnnouncementNotFound = errors.New("Mini App 公告不存在")

// DeleteMiniAppAnnouncement removes the Mini App publication while retaining
// any other channels. The result is true if the entire record was deleted.
func (r *TrafficRepository) DeleteMiniAppAnnouncement(ctx context.Context, id int64) (bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	updated, err := tx.ExecContext(ctx, `UPDATE announcements SET via_miniapp=0
		WHERE id=? AND via_miniapp=1 AND (via_web=1 OR via_bot=1)`, id)
	if err != nil {
		return false, err
	}
	count, err := updated.RowsAffected()
	if err != nil {
		return false, err
	}
	if count > 0 {
		return false, tx.Commit()
	}

	deleted, err := tx.ExecContext(ctx, `DELETE FROM announcements WHERE id=? AND via_miniapp=1 AND via_web=0 AND via_bot=0`, id)
	if err != nil {
		return false, err
	}
	count, err = deleted.RowsAffected()
	if err != nil {
		return false, err
	}
	if count == 0 {
		return false, ErrMiniAppAnnouncementNotFound
	}
	if err := deleteAnnouncementChildren(ctx, tx, id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (r *TrafficRepository) queryAnnouncements(ctx context.Context, query string, args ...any) ([]Announcement, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]Announcement, 0)
	for rows.Next() {
		var item Announcement
		var viaBot, viaMiniapp, viaWeb int
		var expiresAt sql.NullTime
		if err := rows.Scan(
			&item.ID,
			&item.Type,
			&item.Title,
			&item.Body,
			&item.NodeID,
			&viaBot,
			&viaMiniapp,
			&viaWeb,
			&item.CreatedAt,
			&expiresAt,
		); err != nil {
			return nil, err
		}
		item.ViaBot = viaBot != 0
		item.ViaMiniapp = viaMiniapp != 0
		item.ViaWeb = viaWeb != 0
		if expiresAt.Valid {
			value := expiresAt.Time
			item.ExpiresAt = &value
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
