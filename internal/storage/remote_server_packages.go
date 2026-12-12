package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var ErrRemoteServerPackageReference = errors.New("服务器或其节点仍被套餐引用")

const serverPackageReferenceSQL = `EXISTS(
    SELECT 1 FROM json_each(COALESCE(p.server_grants, '[]')) entry
    WHERE CAST(json_extract(entry.value, '$.server_id') AS INTEGER)=?
) OR EXISTS(
    SELECT 1 FROM json_each(COALESCE(p.nodes, '[]')) entry
    JOIN nodes n ON n.id = CAST(entry.value AS INTEGER)
    WHERE COALESCE(n.original_server, '') = ?
)`

// Only edit the affected templates. Keep this in the same transaction as
// server deletion, before the node IDs disappear. Preserve all fields of
// other grants (including fields unknown to this version of the panel).
func detachServerPackages(ctx context.Context, tx *sql.Tx, id int64, name string) error {
	_, err := tx.ExecContext(ctx, `WITH removed AS (SELECT id FROM nodes WHERE original_server = ?)
UPDATE packages AS p SET
    server_grants = (SELECT json_group_array(json(value)) FROM json_each(p.server_grants)
                     WHERE value IS NOT NULL AND CAST(json_extract(value, '$.server_id') AS INTEGER) IS NOT ?),
    nodes = (SELECT json_group_array(value) FROM json_each(p.nodes)
             WHERE value IS NOT NULL AND CAST(value AS INTEGER) NOT IN (SELECT id FROM removed)),
    node_multipliers = (SELECT json_group_object(key, value) FROM json_each(p.node_multipliers)
                        WHERE key IS NOT NULL AND CAST(key AS INTEGER) NOT IN (SELECT id FROM removed)),
    node_speed_limits = (SELECT json_group_object(key, value) FROM json_each(p.node_speed_limits)
                         WHERE key IS NOT NULL AND CAST(key AS INTEGER) NOT IN (SELECT id FROM removed)),
    node_traffic_limits = (SELECT json_group_object(key, value) FROM json_each(p.node_traffic_limits)
                           WHERE key IS NOT NULL AND CAST(key AS INTEGER) NOT IN (SELECT id FROM removed)),
    node_device_limits = (SELECT json_group_object(key, value) FROM json_each(p.node_device_limits)
                          WHERE key IS NOT NULL AND CAST(key AS INTEGER) NOT IN (SELECT id FROM removed)),
    outbound_node_ids = (SELECT json_group_array(value) FROM json_each(p.outbound_node_ids)
                         WHERE value IS NOT NULL AND CAST(value AS INTEGER) NOT IN (SELECT id FROM removed)),
    outbound_server_ids = (SELECT json_group_array(value) FROM json_each(p.outbound_server_ids)
                           WHERE value IS NOT NULL AND CAST(value AS INTEGER) IS NOT ?),
    outbound_policies_json = CASE WHEN COALESCE(p.outbound_policies_json, '') IN ('', 'null')
        THEN p.outbound_policies_json ELSE (
            SELECT json_group_array(json_replace(rule.value,
                '$.node_ids', (SELECT json_group_array(value) FROM json_each(rule.value, '$.node_ids')
                               WHERE CAST(value AS INTEGER) NOT IN (SELECT id FROM removed)),
                '$.server_ids', (SELECT json_group_array(value) FROM json_each(rule.value, '$.server_ids')
                                 WHERE CAST(value AS INTEGER) IS NOT ?)))
            FROM json_each(p.outbound_policies_json) rule
        ) END,
    updated_at = CURRENT_TIMESTAMP
WHERE `+serverPackageReferenceSQL, name, id, id, id, id, name)
	if err != nil {
		return fmt.Errorf("解除服务器与套餐的关联失败: %w", err)
	}
	return nil
}
