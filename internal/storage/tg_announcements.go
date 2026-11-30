package storage

import (
	"context"
	"database/sql"
	"time"
)

const announcementTargetsSchema = `
CREATE TABLE IF NOT EXISTS announcement_bot_batches (
    announcement_id INTEGER PRIMARY KEY REFERENCES announcements(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS announcement_bot_targets (
    announcement_id INTEGER NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
    telegram_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','sent','failed')),
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (announcement_id,telegram_id)
);
`

func insertAnnouncementTargets(ctx context.Context, q trafficReadWriter, id int64, users []TGPackageUser) error {
	result, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO announcement_bot_batches(announcement_id) VALUES(?)`, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return nil
	}
	for _, user := range users {
		if _, err := q.ExecContext(ctx, `INSERT INTO announcement_bot_targets(announcement_id,telegram_id,username,state)
		 VALUES (?,?,?,CASE WHEN EXISTS(SELECT 1 FROM announcement_bot_deliveries WHERE announcement_id=? AND telegram_id=?) THEN 'sent' ELSE 'pending' END)`, id, user.TelegramID, user.Username, id, user.TelegramID); err != nil {
			return err
		}
	}
	return nil
}

func (r *TrafficRepository) HasAnnouncementTargets(ctx context.Context, id int64) (bool, error) {
	var frozen bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM announcement_bot_batches WHERE announcement_id=?)`, id).Scan(&frozen)
	return frozen, err
}

func (r *TrafficRepository) EnsureAnnouncementTargets(ctx context.Context, id int64, users []TGPackageUser) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertAnnouncementTargets(ctx, tx, id, users); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *TrafficRepository) PendingAnnouncementTargets(ctx context.Context, id int64) ([]int64, error) {
	if _, err := r.db.ExecContext(ctx, `UPDATE announcement_bot_targets AS t SET state='failed',updated_at=CURRENT_TIMESTAMP
	 WHERE announcement_id=? AND state='pending' AND NOT EXISTS(SELECT 1 FROM users u WHERE u.username=t.username AND u.telegram_id=t.telegram_id AND u.is_active=1 AND u.role='user')`, id); err != nil {
		return nil, err
	}
	rows, err := r.db.QueryContext(ctx, `SELECT telegram_id FROM announcement_bot_targets WHERE announcement_id=? AND state='pending' ORDER BY telegram_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []int64{}
	for rows.Next() {
		var tgID int64
		if err := rows.Scan(&tgID); err != nil {
			return nil, err
		}
		items = append(items, tgID)
	}
	return items, rows.Err()
}

func (r *TrafficRepository) MarkAnnouncementTargetFailed(ctx context.Context, id, tgID int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE announcement_bot_targets SET state='failed',updated_at=CURRENT_TIMESTAMP WHERE announcement_id=? AND telegram_id=? AND state='pending'`, id, tgID)
	return err
}

func (r *TrafficRepository) RetryAnnouncementTargets(ctx context.Context, id int64) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE announcement_bot_targets SET state='pending',updated_at=CURRENT_TIMESTAMP WHERE announcement_id=? AND state='failed'
	 AND EXISTS(SELECT 1 FROM announcements a WHERE a.id=? AND a.via_bot=1
	   AND (a.expires_at IS NULL OR datetime(substr(a.expires_at,1,19))>CURRENT_TIMESTAMP)
	   AND NOT EXISTS(SELECT 1 FROM announcement_bot_recalls q WHERE q.announcement_id=a.id))`, id, id)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n > 0 {
		if _, err = tx.ExecContext(ctx, `UPDATE announcements SET bot_delivered_at=NULL WHERE id=?`, id); err != nil {
			return 0, err
		}
	}
	return n, tx.Commit()
}

type AnnouncementOverview struct {
	Total         int `json:"total"`
	Active        int `json:"active"`
	WebActive     int `json:"web_active"`
	WebRead       int `json:"web_read"`
	BotSent       int `json:"bot_sent"`
	BotPending    int `json:"bot_pending"`
	BotFailed     int `json:"bot_failed"`
	MiniAppActive int `json:"miniapp_active"`
}

func (r *TrafficRepository) GetAnnouncementOverview(ctx context.Context) (AnnouncementOverview, error) {
	var out AnnouncementOverview
	err := r.db.QueryRowContext(ctx, `
		WITH dates AS (
			SELECT a.id,a.via_bot AND q.announcement_id IS NULL AS via_bot,a.via_miniapp,a.via_web,a.web_withdrawn_at,
			       a.expires_at AS telegram_expiry,`+webAnnouncementEffectiveExpiry+` AS web_expiry
			FROM announcements a LEFT JOIN announcement_web_edits e ON e.announcement_id=a.id
			LEFT JOIN announcement_bot_recalls q ON q.announcement_id=a.id
		), channels AS (
			SELECT id,
			       via_web=1 AND web_withdrawn_at IS NULL AND (web_expiry IS NULL OR datetime(substr(web_expiry,1,19))>CURRENT_TIMESTAMP) AS web,
			       via_bot=1 AND (telegram_expiry IS NULL OR datetime(substr(telegram_expiry,1,19))>CURRENT_TIMESTAMP) AS bot,
			       via_miniapp=1 AND (telegram_expiry IS NULL OR datetime(substr(telegram_expiry,1,19))>CURRENT_TIMESTAMP) AS miniapp
			FROM dates
		)
		SELECT COUNT(*), COUNT(*) FILTER (WHERE web OR bot OR miniapp),
		       COUNT(*) FILTER (WHERE web),
		       (SELECT COUNT(*) FROM announcement_web_reads),
		       (SELECT COUNT(*) FROM announcement_bot_deliveries),
		       (SELECT COUNT(*) FROM announcement_bot_targets t JOIN channels c ON c.id=t.announcement_id WHERE c.bot AND t.state='pending'),
		       (SELECT COUNT(*) FROM announcement_bot_targets t JOIN channels c ON c.id=t.announcement_id WHERE c.bot AND t.state='failed'),
		       COUNT(*) FILTER (WHERE miniapp)
		FROM channels`).Scan(&out.Total, &out.Active, &out.WebActive, &out.WebRead, &out.BotSent, &out.BotPending, &out.BotFailed, &out.MiniAppActive)
	return out, err
}

type TGAnnouncementDelivery struct {
	Announcement
	Pending      int                     `json:"pending"`
	Sent         int                     `json:"sent"`
	Failed       int                     `json:"failed"`
	WebRead      int                     `json:"web_read"`
	WebWithdrawn bool                    `json:"web_withdrawn"`
	Web          *WebAnnouncementEdition `json:"web,omitempty"`
	BotRecall    AnnouncementBotRecall   `json:"bot_recall"`
}

type AnnouncementBotRecall struct {
	Requested bool `json:"requested"`
	Available int  `json:"available"`
	Pending   int  `json:"pending"`
	Deleted   int  `json:"deleted"`
	Failed    int  `json:"failed"`
	Expired   int  `json:"expired"`
	Untracked int  `json:"untracked"`
}

func (r *TrafficRepository) ListTGAnnouncementDelivery(ctx context.Context) ([]TGAnnouncementDelivery, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT a.id,a.type,a.title,a.body,a.node_id,a.via_bot,a.via_miniapp,a.via_web,a.created_at,a.expires_at, a.web_withdrawn_at IS NOT NULL,
	  CASE WHEN q.announcement_id IS NULL THEN
	    (SELECT COUNT(*) FROM announcement_bot_targets WHERE announcement_id=a.id AND state='pending') ELSE 0 END,
	  (SELECT COUNT(*) FROM announcement_bot_deliveries WHERE announcement_id=a.id),
	  (SELECT COUNT(*) FROM announcement_bot_targets WHERE announcement_id=a.id AND state='failed'),
	  (SELECT COUNT(*) FROM announcement_web_reads WHERE announcement_id=a.id),
	  COALESCE(e.title,a.title), COALESCE(e.body,a.body), COALESCE(e.node_id,a.node_id), e.announcement_id IS NOT NULL, e.expires_at,
	  q.announcement_id IS NOT NULL,
	  (SELECT COUNT(*) FROM announcement_bot_messages m WHERE m.announcement_id=a.id AND m.recall_state='' AND `+botMessageRecallWindow+`),
	  (SELECT COUNT(*) FROM announcement_bot_messages m WHERE m.announcement_id=a.id AND m.recall_state='deleted'),
	  (SELECT COUNT(*) FROM announcement_bot_messages m WHERE m.announcement_id=a.id AND m.recall_state='failed' AND `+botMessageRecallWindow+`),
	  (SELECT COUNT(*) FROM announcement_bot_messages m WHERE m.announcement_id=a.id AND m.recall_state!='deleted' AND NOT (`+botMessageRecallWindow+`)),
	  (SELECT COUNT(*) FROM announcement_bot_deliveries d WHERE d.announcement_id=a.id
	    AND NOT EXISTS(SELECT 1 FROM announcement_bot_messages m WHERE m.announcement_id=a.id AND m.chat_id=d.telegram_id))
	  FROM announcements a LEFT JOIN announcement_web_edits e ON e.announcement_id=a.id
	  LEFT JOIN announcement_bot_recalls q ON q.announcement_id=a.id
	  ORDER BY a.created_at DESC,a.id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []TGAnnouncementDelivery{}
	for rows.Next() {
		var item TGAnnouncementDelivery
		var expires, webExpires sql.NullTime
		var web WebAnnouncementEdition
		var edited bool
		recall := &item.BotRecall
		if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Body, &item.NodeID, &item.ViaBot, &item.ViaMiniapp, &item.ViaWeb, &item.CreatedAt, &expires, &item.WebWithdrawn,
			&item.Pending, &item.Sent, &item.Failed, &item.WebRead, &web.Title, &web.Body, &web.NodeID, &edited, &webExpires,
			&recall.Requested, &recall.Available, &recall.Deleted, &recall.Failed, &recall.Expired, &recall.Untracked); err != nil {
			return nil, err
		}
		if recall.Requested {
			recall.Pending, recall.Available = recall.Available, 0
		}
		if expires.Valid {
			item.ExpiresAt = &expires.Time
		}
		if item.ViaWeb {
			if !edited {
				web.ExpiresAt = item.ExpiresAt
			} else if webExpires.Valid {
				web.ExpiresAt = &webExpires.Time
			}
			item.Web = &web
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

type TGAnnouncementRecipient struct {
	Username string    `json:"username"`
	State    string    `json:"state"`
	At       time.Time `json:"at"`
}

func (r *TrafficRepository) ListTGAnnouncementRecipients(ctx context.Context, id int64) ([]TGAnnouncementRecipient, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT t.username,t.state,t.updated_at,q.requested_at
		FROM announcement_bot_targets t LEFT JOIN announcement_bot_recalls q ON q.announcement_id=t.announcement_id
		WHERE t.announcement_id=? ORDER BY CASE t.state WHEN 'failed' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END,t.username LIMIT 200`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []TGAnnouncementRecipient{}
	for rows.Next() {
		var item TGAnnouncementRecipient
		var requestedAt sql.NullTime
		if err := rows.Scan(&item.Username, &item.State, &item.At, &requestedAt); err != nil {
			return nil, err
		}
		if item.State == "pending" && requestedAt.Valid {
			item.State, item.At = "cancelled", requestedAt.Time
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
