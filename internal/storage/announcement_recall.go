package storage

import (
	"context"
	"errors"
)

const announcementRecallSchema = `
CREATE TABLE IF NOT EXISTS announcement_bot_recalls (
    announcement_id INTEGER PRIMARY KEY REFERENCES announcements(id) ON DELETE CASCADE,
    requested_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS announcement_bot_messages (
    announcement_id INTEGER NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
    bot_id INTEGER NOT NULL,
    chat_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    sent_at INTEGER NOT NULL,
    recall_state TEXT NOT NULL DEFAULT '' CHECK(recall_state IN ('', 'deleted', 'failed')),
    PRIMARY KEY (announcement_id, bot_id, chat_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_announcement_bot_messages_pending
    ON announcement_bot_messages(bot_id, recall_state, sent_at);
`

const botMessageRecallWindow = `m.sent_at > unixepoch()-172800`

var ErrBotAnnouncementNotFound = errors.New("Bot 私信公告不存在")

type AnnouncementBotMessage struct {
	AnnouncementID int64 `json:"id"`
	BotID          int64 `json:"bot_id"`
	ChatID         int64 `json:"chat_id"`
	MessageID      int64 `json:"message_id"`
	SentAt         int64 `json:"sent_at"`
}

func (r *TrafficRepository) RecordAnnouncementBotMessage(ctx context.Context, m AnnouncementBotMessage) error {
	_, err := r.db.ExecContext(ctx, `INSERT OR IGNORE INTO announcement_bot_messages
		(announcement_id, bot_id, chat_id, message_id, sent_at)
		SELECT id,?,?,?,? FROM announcements WHERE id=? AND via_bot=1`,
		m.BotID, m.ChatID, m.MessageID, m.SentAt, m.AnnouncementID)
	return err
}

func (r *TrafficRepository) AnnouncementBotSendable(ctx context.Context, id int64) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM announcements a
		WHERE a.id=? AND a.via_bot=1 AND (a.expires_at IS NULL OR datetime(substr(a.expires_at,1,19))>CURRENT_TIMESTAMP)
		AND NOT EXISTS(SELECT 1 FROM announcement_bot_recalls q WHERE q.announcement_id=a.id))`, id).Scan(&ok)
	return ok, err
}

func (r *TrafficRepository) RequestAnnouncementBotRecall(ctx context.Context, id int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO announcement_bot_recalls(announcement_id)
		SELECT id FROM announcements WHERE id=? AND via_bot=1
		ON CONFLICT(announcement_id) DO UPDATE SET announcement_id=excluded.announcement_id`, id)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil {
		return err
	} else if count == 0 {
		return ErrBotAnnouncementNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE announcement_bot_messages AS m SET recall_state=''
		WHERE m.announcement_id=? AND m.recall_state='failed' AND `+botMessageRecallWindow, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *TrafficRepository) PendingAnnouncementBotRecalls(ctx context.Context, botID int64) ([]AnnouncementBotMessage, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT m.announcement_id,m.bot_id,m.chat_id,m.message_id,m.sent_at
		FROM announcement_bot_messages m JOIN announcement_bot_recalls q ON q.announcement_id=m.announcement_id
		WHERE m.bot_id=? AND m.recall_state='' AND `+botMessageRecallWindow+`
		ORDER BY m.sent_at,m.announcement_id,m.chat_id,m.message_id LIMIT 100`, botID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AnnouncementBotMessage{}
	for rows.Next() {
		var item AnnouncementBotMessage
		if err := rows.Scan(&item.AnnouncementID, &item.BotID, &item.ChatID, &item.MessageID, &item.SentAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *TrafficRepository) FinishAnnouncementBotRecall(ctx context.Context, m AnnouncementBotMessage, deleted bool) error {
	state := "failed"
	if deleted {
		state = "deleted"
	}
	_, err := r.db.ExecContext(ctx, `UPDATE announcement_bot_messages SET recall_state=?
		WHERE announcement_id=? AND bot_id=? AND chat_id=? AND message_id=?
		AND (recall_state='' OR (? AND recall_state='failed'))
		AND EXISTS(SELECT 1 FROM announcement_bot_recalls WHERE announcement_id=?)`,
		state, m.AnnouncementID, m.BotID, m.ChatID, m.MessageID, deleted, m.AnnouncementID)
	return err
}
