package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

func (r *TrafficRepository) UpdateRemoteServer(ctx context.Context, id int64, name, domain string, trafficLimit *int64, trafficResetDay int, connectionMode, xrayMode, trafficStatsMode, trafficSource string, ipv6Enabled *bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return errors.New("remote server id is required")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("remote server name is required")
	}
	leasedCtx, release, err := r.AcquireRemoteServerMutationLease(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	ctx = leasedCtx

	var existingID int64
	var deletedAt sql.NullTime
	if err := r.db.QueryRowContext(ctx, `SELECT id, deleted_at FROM remote_servers WHERE name = ? AND id != ? LIMIT 1`, name, id).Scan(&existingID, &deletedAt); err == nil {
		if deletedAt.Valid {
			return ErrRemoteServerRecycledExists
		}
		return ErrRemoteServerExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check remote server name: %w", err)
	}

	// 动态构建 SET 子句
	setClauses := []string{"name = ?", "domain = ?", "traffic_limit = COALESCE(?, traffic_limit)", "traffic_reset_day = ?"}
	args := []any{name, domain, trafficLimit, trafficResetDay}

	if connectionMode != "" {
		setClauses = append(setClauses, "connection_mode = ?")
		args = append(args, connectionMode)
	}
	if xrayMode != "" {
		setClauses = append(setClauses, "xray_mode = ?")
		args = append(args, xrayMode)
	}
	if mode := strings.TrimSpace(trafficStatsMode); mode == "both" || mode == "upload" || mode == "download" || mode == "max" {
		setClauses = append(setClauses, "traffic_stats_mode = ?")
		args = append(args, mode)
	}
	// 服务器流量统计源切换 — 默认 'xray' 保留向后兼容,切到 'system' 后 GetServerTrafficUsed 改读 system_*_cycle
	if src := strings.TrimSpace(trafficSource); src == "xray" || src == "system" {
		setClauses = append(setClauses, "traffic_source = ?")
		args = append(args, src)
	}
	// IPv6 启用开关:指针非 nil 才更新(前端编辑对话框切换时下发)
	if ipv6Enabled != nil {
		setClauses = append(setClauses, "ipv6_enabled = ?")
		args = append(args, *ipv6Enabled)
	}
	setClauses = append(setClauses, "updated_at = CURRENT_TIMESTAMP")
	args = append(args, id)

	stmt := `UPDATE remote_servers SET ` + strings.Join(setClauses, ", ") + ` WHERE id = ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, args...)
	if err != nil {
		return fmt.Errorf("update remote server: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}

	if affected == 0 {
		return ErrRemoteServerNotFound
	}

	return nil
}

// Package quotas and server grants are stored independently.
// UpdateRemoteServerTrafficDisplayLimit updates the display allowance and,
// when statsMode is non-empty, the traffic billing mode
// (both=upload+download, upload=outbound only, download=inbound only,
// max=larger direction) in the same statement.
func (r *TrafficRepository) UpdateRemoteServerTrafficDisplayLimit(ctx context.Context, id, limit int64, statsMode string) error {
	statsMode = strings.TrimSpace(statsMode)
	if statsMode != "" && statsMode != "both" && statsMode != "upload" && statsMode != "download" && statsMode != "max" {
		return fmt.Errorf("invalid traffic stats mode %q", statsMode)
	}
	result, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET traffic_limit = ?, traffic_stats_mode = COALESCE(NULLIF(?, ''), traffic_stats_mode), updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, limit, statsMode, id)
	if err != nil {
		return fmt.Errorf("update server traffic display limit: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrRemoteServerNotFound
	}
	return nil
}

func (r *TrafficRepository) UpdateRemoteServerTrafficOffset(ctx context.Context, id int64, offset int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET traffic_used_offset = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, offset, id)
	if err != nil {
		return fmt.Errorf("update traffic_used_offset: %w", err)
	}
	return nil
}

// UpdateRemoteServerTrafficMeta 仅更新流量限额与重置日(联邦轮询透传拥有方的限额信息用)。
func (r *TrafficRepository) UpdateRemoteServerTrafficMeta(ctx context.Context, id int64, trafficLimit int64, trafficResetDay int) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET traffic_limit = ?, traffic_reset_day = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, trafficLimit, trafficResetDay, id)
	if err != nil {
		return fmt.Errorf("update traffic meta: %w", err)
	}
	return nil
}

func (r *TrafficRepository) UpdateRemoteServerStealMode(ctx context.Context, id int64, stealMode string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	stealSelf := stealMode == "tunnel" || stealMode == "fallback"
	result, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET steal_mode = ?, steal_self = ?, use_443 = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, stealMode, stealSelf, stealSelf, id)
	if err != nil {
		return fmt.Errorf("update steal_mode: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrRemoteServerNotFound
	}
	return nil
}

func (r *TrafficRepository) UpdateRemoteServerNginxMode(ctx context.Context, id int64, nginxMode string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	nginxMode = strings.TrimSpace(nginxMode)
	if nginxMode != "managed" && nginxMode != "reuse_existing" {
		return errors.New("invalid nginx mode")
	}
	result, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET nginx_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, nginxMode, id)
	if err != nil {
		return fmt.Errorf("update nginx_mode: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrRemoteServerNotFound
	}
	return nil
}

func (r *TrafficRepository) UpdateRemoteServerSiteConfig(ctx context.Context, id int64, siteType, siteValue string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	siteType = strings.TrimSpace(siteType)
	if siteType == "" {
		siteType = "static"
	}
	if siteType != "static" && siteType != "proxy" {
		return errors.New("invalid site_type")
	}
	siteValue = strings.TrimSpace(siteValue)
	result, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET site_type = ?, site_value = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, siteType, siteValue, id)
	if err != nil {
		return fmt.Errorf("update site_config: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrRemoteServerNotFound
	}
	return nil
}

// UpdateRemoteServerDomain updates only the remote server domain (e.g. when WSS creation sets/updates the node domain).
func (r *TrafficRepository) UpdateRemoteServerDomain(ctx context.Context, id int64, domain string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	result, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET domain = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, domain, id)
	if err != nil {
		return fmt.Errorf("update domain: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrRemoteServerNotFound
	}
	return nil
}

// SetRemoteServerCountryCodeIfEmpty persists the first auto-detected region for a server
// without overwriting an already-set region (so dynamic IP changes keep the initial region).
func (r *TrafficRepository) SetRemoteServerCountryCodeIfEmpty(ctx context.Context, id int64, countryCode string) error {
	if r == nil || r.db == nil || id <= 0 {
		return nil
	}
	code := strings.ToUpper(strings.TrimSpace(countryCode))
	if code == "" {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET country_code = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL AND COALESCE(country_code, '') = ''`, code, id)
	return err
}

// UpdateRemoteServerCountryCode explicitly sets or clears a server's region code from Server Management.
func (r *TrafficRepository) UpdateRemoteServerCountryCode(ctx context.Context, id int64, countryCode string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}
	code := strings.ToUpper(strings.TrimSpace(countryCode))
	result, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET country_code = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, code, id)
	if err != nil {
		return fmt.Errorf("update remote server country_code: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if affected == 0 {
		return ErrRemoteServerNotFound
	}
	return nil
}

func (r *TrafficRepository) DeleteNodesByOriginalServer(ctx context.Context, serverName string) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	result, err := r.db.ExecContext(ctx, `DELETE FROM nodes WHERE original_server = ?`, serverName)
	if err != nil {
		return 0, fmt.Errorf("delete nodes by original_server: %w", err)
	}
	affected, _ := result.RowsAffected()
	return affected, nil
}

// 通过 ID 删除远程服务器。
// ReorderRemoteServers 按给定顺序写 sort_order(单调递增,从 10、20、30… 起步,留间隙便于以后单点插入)。
// ids 里没有给到的服务器维持当前 sort_order,会自然排到列表后面。
func (r *TrafficRepository) ReorderRemoteServers(ctx context.Context, ids []int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if len(ids) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `UPDATE remote_servers SET sort_order = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`)
	if err != nil {
		return fmt.Errorf("prepare reorder: %w", err)
	}
	defer stmt.Close()
	for i, id := range ids {
		if _, err := stmt.ExecContext(ctx, (i+1)*10, id); err != nil {
			return fmt.Errorf("reorder id=%d: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reorder: %w", err)
	}
	return nil
}

type remoteServerDeletionQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func validateRemoteServerDeletion(ctx context.Context, querier remoteServerDeletionQuerier, id int64, allowRecycled bool) (string, error) {
	query := `SELECT name FROM remote_servers WHERE id = ? AND deleted_at IS NULL`
	if allowRecycled {
		query = `SELECT name FROM remote_servers WHERE id = ? AND deleted_at IS NOT NULL`
	}
	var name string
	switch err := querier.QueryRowContext(ctx, query, id).Scan(&name); err {
	case nil:
		// ok
	case sql.ErrNoRows:
		return "", ErrRemoteServerNotFound
	default:
		return "", fmt.Errorf("lookup remote server: %w", err)
	}

	var sameNameCount int
	if err := querier.QueryRowContext(ctx, `SELECT COUNT(*) FROM remote_servers WHERE name = ?`, name).Scan(&sameNameCount); err != nil {
		return "", fmt.Errorf("count same-name remote servers: %w", err)
	}
	if sameNameCount > 1 {
		return "", errors.New("duplicate remote server name; rename servers before deletion")
	}

	// Forwarding routes own durable resources on the server. Removing the
	// server record while any reference remains would orphan those resources.
	var forwardingReferenced int
	if err := querier.QueryRowContext(ctx, `SELECT EXISTS(
	    SELECT 1 FROM tunnel_template_hops WHERE server_id = ?
	    UNION ALL
	    SELECT 1 FROM user_forward_hops WHERE server_id = ?
	    UNION ALL
	    SELECT 1 FROM server_port_allocations WHERE server_id = ?
	)`, id, id, id).Scan(&forwardingReferenced); err != nil {
		return "", fmt.Errorf("check forwarding server references: %w", err)
	}
	if forwardingReferenced != 0 {
		return "", ErrForwardingConflict
	}

	// An inactive direct grant is deletable only after remote reconciliation
	// has confirmed the same generation inactive. Missing or mismatched source
	// rows fail closed rather than being silently discarded.
	var unsafeDirectGrant int
	if err := querier.QueryRowContext(ctx, `SELECT EXISTS(
	    SELECT 1 FROM user_node_grants g
	    JOIN nodes n ON n.id = g.node_id
	    LEFT JOIN user_inbound_access_sources s ON s.id = g.access_source_id
	    WHERE COALESCE(n.original_server, '') = ? AND (
	        s.id IS NULL OR s.source_type != 'direct'
	        OR s.server_id != ? OR s.node_id != g.node_id OR s.source_id != g.id
	        OR s.desired_state != 'inactive'
	        OR s.observed_state != 'inactive'
	        OR s.applied_generation != s.generation
	    )
	    UNION ALL
	    SELECT 1 FROM user_inbound_access_sources s
	    WHERE s.server_id = ? AND s.source_type = 'direct' AND (
	        s.desired_state != 'inactive'
	        OR s.observed_state != 'inactive'
	        OR s.applied_generation != s.generation
	        OR NOT EXISTS(
	            SELECT 1 FROM user_node_grants g
	            JOIN nodes n ON n.id = g.node_id
	            WHERE g.id = s.source_id AND g.access_source_id = s.id
	              AND g.node_id = s.node_id
	              AND COALESCE(n.original_server, '') = ?
	        )
	    )
	)`, name, id, id, name).Scan(&unsafeDirectGrant); err != nil {
		return "", fmt.Errorf("check direct node grant server references: %w", err)
	}
	if unsafeDirectGrant != 0 {
		return "", errors.New("remote server has active or unreconciled direct node grants; revoke them before deletion")
	}
	var userCreatedNodes int
	if err := querier.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_managed_node_creations WHERE server_id=?`, id).Scan(&userCreatedNodes); err != nil {
		return "", fmt.Errorf("check user-created server nodes: %w", err)
	}
	if userCreatedNodes != 0 {
		return "", errors.New("remote server has user-created nodes; revoke their server grants first")
	}
	// Check templates last. Explicit permanent removal can detach these
	// references, but must never mask a different deletion constraint.
	var referenced bool
	if err := querier.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM packages p WHERE `+serverPackageReferenceSQL+`)`, id, name).Scan(&referenced); err != nil {
		return "", fmt.Errorf("check package references: %w", err)
	}
	if referenced {
		return name, ErrRemoteServerPackageReference
	}
	return name, nil
}

// ValidateRemoteServerDeletion checks every durable constraint used by
// DeleteRemoteServer without changing data. Callers that perform remote side
// effects must hold an exclusive server mutation lease across this preflight,
// the remote operation, and the final DeleteRemoteServer call.
func (r *TrafficRepository) ValidateRemoteServerDeletion(ctx context.Context, id int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}

	leasedCtx, release, err := r.AcquireRemoteServerMutationLease(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	_, err = validateRemoteServerDeletion(leasedCtx, r.db, id, false)
	return err
}

type RemoteServerTunnelTemplateConflict struct {
	ID       int64  `json:"id"`
	PublicID string `json:"public_id"`
	Name     string `json:"name"`
}

type RemoteServerForwardConflict struct {
	ID            int64  `json:"id"`
	PublicID      string `json:"public_id"`
	Username      string `json:"username"`
	Name          string `json:"name"`
	DesiredState  string `json:"desired_state"`
	ObservedState string `json:"observed_state"`
	LastError     string `json:"last_error,omitempty"`
}

type RemoteServerDeletionConflicts struct {
	TunnelTemplates        []RemoteServerTunnelTemplateConflict `json:"tunnel_templates,omitempty"`
	Forwards               []RemoteServerForwardConflict        `json:"forwards,omitempty"`
	PortAllocations        int64                                `json:"port_allocations,omitempty"`
	Packages               []string                             `json:"packages,omitempty"`
	TunnelTemplatePackages []string                             `json:"tunnel_template_packages,omitempty"`
	DirectNodeGrants       int64                                `json:"direct_node_grants,omitempty"`
	UserCreatedNodes       int64                                `json:"user_created_nodes,omitempty"`
	DuplicateServerNames   bool                                 `json:"duplicate_server_names,omitempty"`
}

// GetRemoteServerDeletionConflicts reports the concrete templates, forward
// rules, port allocations, packages, and grants blocking deletion of server id.
func (r *TrafficRepository) GetRemoteServerDeletionConflicts(ctx context.Context, id int64) (*RemoteServerDeletionConflicts, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return nil, errors.New("remote server id is required")
	}
	var name string
	if err := r.db.QueryRowContext(ctx, `SELECT name FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, id).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRemoteServerNotFound
		}
		return nil, err
	}
	conflicts := &RemoteServerDeletionConflicts{}

	var sameNameCount int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remote_servers WHERE name = ?`, name).Scan(&sameNameCount); err == nil && sameNameCount > 1 {
		conflicts.DuplicateServerNames = true
	}

	tplRows, err := r.db.QueryContext(ctx, `SELECT DISTINCT tt.id, tt.public_id, tt.name
FROM tunnel_template_hops th
JOIN tunnel_templates tt ON tt.id = th.tunnel_id
WHERE th.server_id = ?
ORDER BY tt.id ASC`, id)
	if err != nil {
		return nil, fmt.Errorf("query tunnel template conflicts: %w", err)
	}
	for tplRows.Next() {
		var item RemoteServerTunnelTemplateConflict
		if scanErr := tplRows.Scan(&item.ID, &item.PublicID, &item.Name); scanErr != nil {
			tplRows.Close()
			return nil, scanErr
		}
		conflicts.TunnelTemplates = append(conflicts.TunnelTemplates, item)
	}
	if err := tplRows.Err(); err != nil {
		tplRows.Close()
		return nil, err
	}
	tplRows.Close()

	fwdRows, err := r.db.QueryContext(ctx, `SELECT DISTINCT f.id, f.public_id, f.username, f.name, f.desired_state, f.observed_state, COALESCE(f.last_error_detail, '')
FROM user_forward_hops fh
JOIN user_forward_rules f ON f.id = fh.forward_id
WHERE fh.server_id = ?
ORDER BY f.id ASC`, id)
	if err != nil {
		return nil, fmt.Errorf("query forward rule conflicts: %w", err)
	}
	for fwdRows.Next() {
		var item RemoteServerForwardConflict
		if scanErr := fwdRows.Scan(&item.ID, &item.PublicID, &item.Username, &item.Name, &item.DesiredState, &item.ObservedState, &item.LastError); scanErr != nil {
			fwdRows.Close()
			return nil, scanErr
		}
		conflicts.Forwards = append(conflicts.Forwards, item)
	}
	if err := fwdRows.Err(); err != nil {
		fwdRows.Close()
		return nil, err
	}
	fwdRows.Close()

	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_port_allocations WHERE server_id = ?`, id).Scan(&conflicts.PortAllocations); err != nil {
		return nil, fmt.Errorf("count port allocation conflicts: %w", err)
	}

	pkgRows, err := r.db.QueryContext(ctx, `SELECT DISTINCT p.name FROM packages p
WHERE `+serverPackageReferenceSQL+`
ORDER BY p.id ASC`, id, name)
	if err != nil {
		return nil, fmt.Errorf("query package server conflicts: %w", err)
	}
	for pkgRows.Next() {
		var pkgName string
		if scanErr := pkgRows.Scan(&pkgName); scanErr != nil {
			pkgRows.Close()
			return nil, scanErr
		}
		conflicts.Packages = append(conflicts.Packages, pkgName)
	}
	if err := pkgRows.Err(); err != nil {
		pkgRows.Close()
		return nil, err
	}
	pkgRows.Close()

	if len(conflicts.TunnelTemplates) > 0 {
		tplPkgRows, err := r.db.QueryContext(ctx, `SELECT DISTINCT p.name FROM packages p
WHERE EXISTS(
    SELECT 1 FROM json_each(COALESCE(p.forwarding_grants, '[]')) entry
    JOIN tunnel_template_hops th ON th.tunnel_id = CAST(json_extract(entry.value, '$.tunnel_id') AS INTEGER)
    WHERE th.server_id = ?
)
ORDER BY p.id ASC`, id)
		if err != nil {
			return nil, fmt.Errorf("query forwarding package conflicts: %w", err)
		}
		for tplPkgRows.Next() {
			var pkgName string
			if scanErr := tplPkgRows.Scan(&pkgName); scanErr != nil {
				tplPkgRows.Close()
				return nil, scanErr
			}
			conflicts.TunnelTemplatePackages = append(conflicts.TunnelTemplatePackages, pkgName)
		}
		if err := tplPkgRows.Err(); err != nil {
			tplPkgRows.Close()
			return nil, err
		}
		tplPkgRows.Close()
	}

	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_node_grants g
JOIN nodes n ON n.id = g.node_id
LEFT JOIN user_inbound_access_sources s ON s.id = g.access_source_id
WHERE COALESCE(n.original_server, '') = ? AND (
    s.id IS NULL OR s.source_type != 'direct'
    OR s.server_id != ? OR s.node_id != g.node_id OR s.source_id != g.id
    OR s.desired_state != 'inactive' OR s.observed_state != 'inactive'
    OR s.applied_generation != s.generation
)`, name, id).Scan(&conflicts.DirectNodeGrants); err != nil {
		return nil, fmt.Errorf("count direct node grant conflicts: %w", err)
	}
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_managed_node_creations WHERE server_id = ?`, id).Scan(&conflicts.UserCreatedNodes); err != nil {
		return nil, fmt.Errorf("count user-created node conflicts: %w", err)
	}

	return conflicts, nil
}

// ClearOrphanedServerPortAllocations removes stale port allocations on serverID
// whose owning forward hop no longer exists.
func (r *TrafficRepository) ClearOrphanedServerPortAllocations(ctx context.Context, serverID int64) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}
	if serverID <= 0 {
		return 0, errors.New("remote server id is required")
	}
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	res, err := r.db.ExecContext(ctx, `DELETE FROM server_port_allocations
WHERE server_id = ?
  AND (owner_type != 'forward_hop' OR owner_id NOT IN (SELECT id FROM user_forward_hops))`, serverID)
	if err != nil {
		return 0, fmt.Errorf("clear orphaned server port allocations: %w", err)
	}
	affected, _ := res.RowsAffected()
	return affected, nil
}

func (r *TrafficRepository) DeleteRemoteServer(ctx context.Context, id int64) error {
	return r.deleteRemoteServerByID(ctx, id, deleteActiveServer)
}

type remoteServerDeleteMode int

const (
	deleteActiveServer remoteServerDeleteMode = iota
	deleteRecycledServer
	deleteAndDetachPackages
)

// DeleteRemoteServerAndDetachPackages is reserved for an administrator's
// explicit permanent deletion. Other callers retain strict dependency checks.
func (r *TrafficRepository) DeleteRemoteServerAndDetachPackages(ctx context.Context, id int64) error {
	return r.deleteRemoteServerByID(ctx, id, deleteAndDetachPackages)
}

func (r *TrafficRepository) deleteRemoteServerByID(ctx context.Context, id int64, mode remoteServerDeleteMode) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return errors.New("remote server id is required")
	}
	leasedCtx, release, err := r.AcquireRemoteServerMutationLease(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	ctx = leasedCtx

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete-server tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // commit 成功后 rollback 为 no-op

	// Re-check inside the delete transaction. A compound remote-uninstall flow
	// runs the same validation before touching the Agent, but the final database
	// mutation must remain independently safe for every caller.
	name, err := validateRemoteServerDeletion(ctx, tx, id, mode == deleteRecycledServer)
	if mode == deleteAndDetachPackages && errors.Is(err, ErrRemoteServerPackageReference) {
		if err := detachServerPackages(ctx, tx, id, name); err != nil {
			return err
		}
		name, err = validateRemoteServerDeletion(ctx, tx, id, false)
	}
	if err != nil {
		return err
	}

	// 1) 用户子账户:按 routed_node_id 关联,经 nodes.original_server 反查该服务器的(routed)节点。必须在删 nodes 之前。
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM user_subaccounts WHERE routed_node_id IN (SELECT id FROM nodes WHERE original_server = ?)`, name); err != nil {
		return fmt.Errorf("delete user_subaccounts: %w", err)
	}
	// 节点测速与自助节点授权同样引用即将删除的 node/offer/grant。SQLite
	// 历史库不一定启用了外键，按依赖顺序显式清理，避免留下不可见的授权和统计。
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM speed_test_results WHERE node_id IN (SELECT id FROM nodes WHERE original_server = ?)`, name); err != nil {
		return fmt.Errorf("delete speed_test_results: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_node_selection_usage WHERE selection_id IN (
		SELECT id FROM user_node_selections WHERE
		grant_id IN (SELECT id FROM user_server_grants WHERE server_id = ?)
		OR offer_id IN (SELECT id FROM self_service_node_offers WHERE server_id = ?)
	)`, id, id); err != nil {
		return fmt.Errorf("delete user_node_selection_usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_node_selections WHERE
		grant_id IN (SELECT id FROM user_server_grants WHERE server_id = ?)
		OR offer_id IN (SELECT id FROM self_service_node_offers WHERE server_id = ?)`, id, id); err != nil {
		return fmt.Errorf("delete user_node_selections: %w", err)
	}
	// Reconciled inactive direct grants are tombstones, not live entitlement.
	// Remove their grant rows before nodes, then their access sources. Keeping
	// both operations inside this transaction prevents either orphan shape.
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_inbound_configs WHERE id IN (
		SELECT g.credential_config_id FROM user_node_grants g
		JOIN nodes n ON n.id = g.node_id
		JOIN user_inbound_access_sources s ON s.id = g.access_source_id
		WHERE COALESCE(n.original_server, '') = ?
		  AND s.source_type = 'direct'
		  AND s.desired_state = 'inactive'
		  AND s.observed_state = 'inactive'
		  AND s.applied_generation = s.generation
		  AND g.credential_config_id IS NOT NULL
	)`, name); err != nil {
		return fmt.Errorf("delete inactive direct credential tombstones: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_node_grants WHERE id IN (
		SELECT g.id FROM user_node_grants g
		JOIN nodes n ON n.id = g.node_id
		JOIN user_inbound_access_sources s ON s.id = g.access_source_id
		WHERE COALESCE(n.original_server, '') = ?
		  AND s.source_type = 'direct'
		  AND s.desired_state = 'inactive'
		  AND s.observed_state = 'inactive'
		  AND s.applied_generation = s.generation
	)`, name); err != nil {
		return fmt.Errorf("delete inactive direct node grant tombstones: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_inbound_access_sources
		WHERE server_id = ? AND source_type = 'direct'
		  AND desired_state = 'inactive' AND observed_state = 'inactive'
		  AND applied_generation = generation`, id); err != nil {
		return fmt.Errorf("delete inactive direct access source tombstones: %w", err)
	}
	// 2) 该服务器入站同步出来的所有节点(普通 + routed),按 original_server 名字。
	if _, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE original_server = ?`, name); err != nil {
		return fmt.Errorf("delete nodes: %w", err)
	}
	// 3) server_id 关联的数据:活跃运营(凭据/出站/xray 快照/批量记录/到期通知 flag)+ 历史流量统计。
	//    服务器删除后这些全是孤儿,一并清掉。表名为内部常量,非用户输入,无注入风险。
	//    注:证书(certificates.remote_server_id)按用户要求保留不动;dns_providers / custom_rules 为全局可复用资源,不在此列。
	for _, table := range []string{
		// 活跃运营配置
		"remote_server_installations",
		"remote_server_install_tickets",
		"user_inbound_configs",
		"user_outbounds",
		"server_xray_config_snapshots",
		"batch_inbounds",
		"batch_outbounds",
		"traffic_threshold_notified",
		// 历史流量统计
		"node_traffic",
		"user_traffic",
		"user_email_traffic",
		"traffic_snapshots",
		"node_traffic_snapshots",
		"user_traffic_snapshots",
		"user_email_traffic_snapshots",
		"server_system_traffic_snapshots",
		"line_speedtest_results",
		// 自助节点与管理侧资源
		"self_service_node_offers",
		"user_server_grants",
		"user_inbound_access_sources",
		"managed_inbound_resources",
		"managed_access_audit",
		"remote_server_guard_secrets",
		"shared_servers",
		"federated_servers",
		// 删除任务最后清理；若事务失败，已确认的 Agent 状态仍可重试。
		"remote_server_deletion_tasks",
	} {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE server_id = ?`, table), id); err != nil {
			return fmt.Errorf("delete %s: %w", table, err)
		}
	}
	// 4) 服务器行本身。
	res, err := tx.ExecContext(ctx, `DELETE FROM remote_servers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete remote server: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete-server tx: %w", err)
	}

	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrRemoteServerNotFound
	}
	return nil
}

type OfflineServerInfo struct {
	ID   int64
	Name string
	IP   string
}

// 如果服务器在给定时间内未发送心跳，MarkOfflineRemoteServers 会将服务器标记为离线。
func (r *TrafficRepository) MarkOfflineRemoteServers(ctx context.Context, timeout time.Duration) ([]OfflineServerInfo, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	// 使用 UTC 时间进行比较，因为 SQLite CURRENT_TIMESTAMP 存储的是 UTC 时间
	cutoff := time.Now().UTC().Add(-timeout)

	// 首先，查询哪些服务器将被标记为离线以进行日志记录
	queryStmt := `SELECT id, name, COALESCE(ip_address, ''), last_heartbeat FROM remote_servers WHERE status = ? AND last_heartbeat < ? AND deleted_at IS NULL`
	rows, err := r.db.QueryContext(ctx, queryStmt, RemoteServerStatusConnected, cutoff)
	if err != nil {
		return nil, fmt.Errorf("query servers to mark offline: %w", err)
	}
	defer rows.Close()

	var serversToMarkOffline []struct {
		ID            int64
		Name          string
		IP            string
		LastHeartbeat time.Time
	}
	for rows.Next() {
		var s struct {
			ID            int64
			Name          string
			IP            string
			LastHeartbeat time.Time
		}
		if err := rows.Scan(&s.ID, &s.Name, &s.IP, &s.LastHeartbeat); err != nil {
			continue
		}
		serversToMarkOffline = append(serversToMarkOffline, s)
	}

	// 记录哪些服务器将被标记为离线
	for _, s := range serversToMarkOffline {
		// 使用 UTC 时间计算时间差，因为 LastHeartbeat 是 UTC 时间
		sinceLast := time.Now().UTC().Sub(s.LastHeartbeat)
		log.Printf("[Offline Detection] Marking server %s (ID=%d) as OFFLINE: last_heartbeat was %v ago (threshold: %v)",
			s.Name, s.ID, sinceLast.Round(time.Second), timeout)
	}

	// 现在执行更新
	const stmt = `UPDATE remote_servers SET status = ?, offline_since = CURRENT_TIMESTAMP, offline_notified = 0, updated_at = CURRENT_TIMESTAMP WHERE status = ? AND last_heartbeat < ? AND deleted_at IS NULL`

	result, err := r.db.ExecContext(ctx, stmt, RemoteServerStatusOffline, RemoteServerStatusConnected, cutoff)
	if err != nil {
		return nil, fmt.Errorf("mark offline remote servers: %w", err)
	}

	var offlineServers []OfflineServerInfo
	if affected, _ := result.RowsAffected(); affected > 0 {
		log.Printf("[Offline Detection] Marked %d server(s) as offline", affected)
		for _, s := range serversToMarkOffline {
			offlineServers = append(offlineServers, OfflineServerInfo{ID: s.ID, Name: s.Name, IP: s.IP})
		}
	}

	return offlineServers, nil
}

// TakeOfflineServersToNotify 取出"离线已满容忍阈值 tolerance、且本次离线周期尚未发过下线通知"的服务器,
// 原子地把它们标记为 offline_notified=1 并返回(供 collector 发下线通知)。
// 这是"容忍阈值"防抖的核心:离线后要持续离线满 tolerance 才通知 —— 阈值内又上线的(抖动/主控重启后 agent
// 快速重连)其 offline_since 已被清空,永远走不到这里,故一条通知都不发。tolerance<=0 时 cutoff=now,
// 相当于"下一轮 collector tick 即发"(接近即时)。
func (r *TrafficRepository) TakeOfflineServersToNotify(ctx context.Context, tolerance time.Duration) ([]OfflineServerInfo, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if tolerance < 0 {
		tolerance = 0
	}
	cutoff := time.Now().UTC().Add(-tolerance)

	const q = `SELECT id, name, COALESCE(ip_address, '') FROM remote_servers
		WHERE status = ? AND offline_notified = 0 AND offline_since IS NOT NULL AND offline_since <= ? AND deleted_at IS NULL`
	rows, err := r.db.QueryContext(ctx, q, RemoteServerStatusOffline, cutoff)
	if err != nil {
		return nil, fmt.Errorf("query offline servers to notify: %w", err)
	}
	var list []OfflineServerInfo
	for rows.Next() {
		var s OfflineServerInfo
		if err := rows.Scan(&s.ID, &s.Name, &s.IP); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan offline server to notify: %w", err)
		}
		list = append(list, s)
	}
	rows.Close()
	if len(list) == 0 {
		return nil, nil
	}

	// 标记为已通知,避免下轮重复发。用同一 cutoff + 同一 WHERE,只会命中上面选出的那批。
	const upd = `UPDATE remote_servers SET offline_notified = 1, updated_at = CURRENT_TIMESTAMP
		WHERE status = ? AND offline_notified = 0 AND offline_since IS NOT NULL AND offline_since <= ? AND deleted_at IS NULL`
	if _, err := r.db.ExecContext(ctx, upd, RemoteServerStatusOffline, cutoff); err != nil {
		return nil, fmt.Errorf("mark offline_notified: %w", err)
	}
	return list, nil
}
