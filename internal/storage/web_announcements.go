package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const announcementWebSchema = `
CREATE TABLE IF NOT EXISTS announcement_web_reads (
    announcement_id INTEGER NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    read_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (announcement_id, username)
);
CREATE INDEX IF NOT EXISTS idx_announcement_web_reads_user ON announcement_web_reads(username);
CREATE TABLE IF NOT EXISTS announcement_web_edits (
    announcement_id INTEGER PRIMARY KEY REFERENCES announcements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    node_id INTEGER NOT NULL,
    expires_at TIMESTAMP
);
`

const webAnnouncementMember = `u.role='user' AND u.is_active=1`

const webAnnouncementNodeMatch = `
	u.package_id>0
	AND EXISTS(SELECT 1 FROM nodes WHERE id=selected.node_id)
	AND EXISTS(
		SELECT 1 FROM packages p, json_each(CASE WHEN json_valid(p.nodes) THEN p.nodes ELSE '[]' END) n
		WHERE p.id=u.package_id AND CAST(n.value AS INTEGER)=selected.node_id
	)`

const webAnnouncementScope = webAnnouncementMember + `
	AND (selected.node_id=0 OR (u.package_id=? AND ` + webAnnouncementNodeMatch + `))`

const webAnnouncementEffectiveExpiry = `CASE WHEN e.announcement_id IS NULL THEN a.expires_at ELSE e.expires_at END`

const webAnnouncementSelection = `(
	SELECT a.id,COALESCE(e.title,a.title) AS title,COALESCE(e.body,a.body) AS body,
		COALESCE(e.node_id,a.node_id) AS node_id,a.via_web,a.created_at,
		` + webAnnouncementEffectiveExpiry + ` AS expires_at,a.web_withdrawn_at
	FROM announcements a LEFT JOIN announcement_web_edits e ON e.announcement_id=a.id
) selected`

// Announcement expiry is persisted in UTC. The first 19 characters work for
// both the driver's time.Time.String encoding and SQLite date strings.
const activeWebAnnouncement = `selected.via_web=1 AND selected.web_withdrawn_at IS NULL
	AND (selected.expires_at IS NULL OR datetime(substr(selected.expires_at,1,19))>CURRENT_TIMESTAMP)`

func webAnnouncementPackageActive(start, end sql.NullTime, now time.Time) bool {
	return (!start.Valid || !start.Time.After(now)) && (!end.Valid || end.Time.After(now))
}

func (r *TrafficRepository) CountWebAnnouncementAudience(ctx context.Context, nodeID int64) (int, error) {
	if nodeID == 0 {
		var count int
		err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users u WHERE `+webAnnouncementMember).Scan(&count)
		return count, err
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT u.package_start_date,u.package_end_date
		FROM users u CROSS JOIN (SELECT ? AS node_id) selected
		WHERE `+webAnnouncementMember+` AND `+webAnnouncementNodeMatch, nodeID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	count, now := 0, time.Now()
	for rows.Next() {
		var start, end sql.NullTime
		if err := rows.Scan(&start, &end); err != nil {
			return 0, err
		}
		if webAnnouncementPackageActive(start, end, now) {
			count++
		}
	}
	return count, rows.Err()
}

func (r *TrafficRepository) webAnnouncementActivePackage(ctx context.Context, username string) (int64, error) {
	var packageID int64
	var start, end sql.NullTime
	err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE(u.package_id,0),u.package_start_date,u.package_end_date FROM users u
		WHERE u.username=? AND `+webAnnouncementMember, username).Scan(&packageID, &start, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil || !webAnnouncementPackageActive(start, end, time.Now()) {
		return 0, err
	}
	return packageID, nil
}

type WebAnnouncementPopup struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// UnreadWebAnnouncement returns the next popup, or checks a specific popup
// that is already open without replacing it with a newer announcement.
func (r *TrafficRepository) UnreadWebAnnouncement(ctx context.Context, username string, id int64) (*WebAnnouncementPopup, error) {
	packageID, err := r.webAnnouncementActivePackage(ctx, username)
	if err != nil {
		return nil, err
	}
	var popup WebAnnouncementPopup
	err = r.db.QueryRowContext(ctx, `
		SELECT selected.id,selected.title,selected.body
		FROM `+webAnnouncementSelection+` JOIN users u ON u.username=?
		WHERE `+activeWebAnnouncement+` AND `+webAnnouncementScope+`
		  AND (?=0 OR selected.id=?)
		  AND NOT EXISTS (
		    SELECT 1 FROM announcement_web_reads read WHERE read.announcement_id=selected.id AND read.username=u.username
		  )
		ORDER BY selected.created_at DESC,selected.id DESC LIMIT 1`, username, packageID, id, id).Scan(&popup.ID, &popup.Title, &popup.Body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &popup, nil
}

type WebAnnouncementEdition struct {
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	NodeID    int64      `json:"node_id"`
	ExpiresAt *time.Time `json:"expires_at"`
}

var ErrWebAnnouncementNotFound = errors.New("网页公告不存在")

func (r *TrafficRepository) EditWebAnnouncement(ctx context.Context, id int64, edit WebAnnouncementEdition) error {
	var expiresAt any
	if edit.ExpiresAt != nil {
		expiresAt = edit.ExpiresAt.UTC()
	}
	result, err := r.db.ExecContext(ctx, `
		INSERT INTO announcement_web_edits (announcement_id,title,body,node_id,expires_at)
		SELECT id,?,?,?,? FROM announcements WHERE id=? AND via_web=1
		ON CONFLICT(announcement_id) DO UPDATE SET title=excluded.title,body=excluded.body,
			node_id=excluded.node_id,expires_at=excluded.expires_at`, edit.Title, edit.Body, edit.NodeID, expiresAt, id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed == 0 {
		return ErrWebAnnouncementNotFound
	}
	return err
}

func (r *TrafficRepository) WithdrawWebAnnouncement(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE announcements
		SET web_withdrawn_at=CURRENT_TIMESTAMP WHERE id=? AND via_web=1 AND web_withdrawn_at IS NULL`, id)
	return err
}

func (r *TrafficRepository) MarkWebAnnouncementRead(ctx context.Context, username string, announcementID int64) error {
	packageID, err := r.webAnnouncementActivePackage(ctx, username)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO announcement_web_reads (announcement_id,username)
		SELECT selected.id,u.username FROM `+webAnnouncementSelection+` JOIN users u ON u.username=?
		WHERE selected.id=? AND `+activeWebAnnouncement+` AND `+webAnnouncementScope, username, announcementID, packageID)
	return err
}
