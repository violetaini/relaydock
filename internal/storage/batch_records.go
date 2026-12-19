package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// GetInboundTagServerMap 批量获取所有 inbound tag → server_id 映射
func (r *TrafficRepository) GetInboundTagServerMap(ctx context.Context) (map[string]int64, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	const query = `SELECT tag, server_id FROM batch_inbounds`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("get inbound tag server map: %w", err)
	}
	defer rows.Close()
	result := make(map[string]int64)
	for rows.Next() {
		var tag string
		var serverID int64
		if err := rows.Scan(&tag, &serverID); err != nil {
			return nil, err
		}
		result[tag] = serverID
	}
	return result, nil
}

// 批量入站 CRUD 操作

// 创建新的批次入站记录。
func (r *TrafficRepository) CreateBatchInbound(ctx context.Context, batch *BatchInbound) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if batch == nil {
		return errors.New("batch inbound is required")
	}

	batch.BatchID = strings.TrimSpace(batch.BatchID)
	if batch.BatchID == "" {
		return errors.New("batch id is required")
	}

	batch.Tag = strings.TrimSpace(batch.Tag)
	if batch.Tag == "" {
		return errors.New("tag is required")
	}

	if batch.ServerID <= 0 {
		return errors.New("server id is required")
	}

	const stmt = `INSERT INTO batch_inbounds (batch_id, tag, server_id, protocol, port, created_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`

	result, err := r.db.ExecContext(ctx, stmt, batch.BatchID, batch.Tag, batch.ServerID, batch.Protocol, batch.Port)
	if err != nil {
		return fmt.Errorf("create batch inbound: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("get last insert id: %w", err)
	}

	batch.ID = id
	return nil
}

// 返回具有给定批次 ID 的所有批次入站。
func (r *TrafficRepository) GetBatchInboundsByBatchID(ctx context.Context, batchID string) ([]BatchInbound, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	batchID = strings.TrimSpace(batchID)
	if batchID == "" {
		return nil, errors.New("batch id is required")
	}

	const query = `SELECT id, batch_id, tag, server_id, protocol, port, created_at FROM batch_inbounds WHERE batch_id = ?`
	rows, err := r.db.QueryContext(ctx, query, batchID)
	if err != nil {
		return nil, fmt.Errorf("get batch inbounds by batch id: %w", err)
	}
	defer rows.Close()

	var batches []BatchInbound
	for rows.Next() {
		var batch BatchInbound
		if err := rows.Scan(&batch.ID, &batch.BatchID, &batch.Tag, &batch.ServerID, &batch.Protocol, &batch.Port, &batch.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan batch inbound: %w", err)
		}
		batches = append(batches, batch)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate batch inbounds: %w", err)
	}

	return batches, nil
}

// 返回具有给定标签的所有批次入站。
func (r *TrafficRepository) GetBatchInboundsByTag(ctx context.Context, tag string) ([]BatchInbound, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	tag = strings.TrimSpace(tag)
	if tag == "" {
		return nil, errors.New("tag is required")
	}

	const query = `SELECT id, batch_id, tag, server_id, protocol, port, created_at FROM batch_inbounds WHERE tag = ?`
	rows, err := r.db.QueryContext(ctx, query, tag)
	if err != nil {
		return nil, fmt.Errorf("get batch inbounds by tag: %w", err)
	}
	defer rows.Close()

	var batches []BatchInbound
	for rows.Next() {
		var batch BatchInbound
		if err := rows.Scan(&batch.ID, &batch.BatchID, &batch.Tag, &batch.ServerID, &batch.Protocol, &batch.Port, &batch.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan batch inbound: %w", err)
		}
		batches = append(batches, batch)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate batch inbounds: %w", err)
	}

	return batches, nil
}

// 删除具有给定批次 ID 的所有批次入站。
func (r *TrafficRepository) DeleteBatchInboundsByBatchID(ctx context.Context, batchID string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	batchID = strings.TrimSpace(batchID)
	if batchID == "" {
		return errors.New("batch id is required")
	}

	const stmt = `DELETE FROM batch_inbounds WHERE batch_id = ?`
	_, err := r.db.ExecContext(ctx, stmt, batchID)
	if err != nil {
		return fmt.Errorf("delete batch inbounds by batch id: %w", err)
	}

	return nil
}

// 删除具有给定标签的所有批次入站。
func (r *TrafficRepository) DeleteBatchInboundsByTag(ctx context.Context, tag string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	tag = strings.TrimSpace(tag)
	if tag == "" {
		return errors.New("tag is required")
	}

	const stmt = `DELETE FROM batch_inbounds WHERE tag = ?`
	_, err := r.db.ExecContext(ctx, stmt, tag)
	if err != nil {
		return fmt.Errorf("delete batch inbounds by tag: %w", err)
	}

	return nil
}

// 批量出站 CRUD 操作

// CreateBatchOutb​​ound 创建新的批量出站记录。
func (r *TrafficRepository) CreateBatchOutbound(ctx context.Context, batch *BatchOutbound) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if batch == nil {
		return errors.New("batch outbound is required")
	}

	batch.BatchID = strings.TrimSpace(batch.BatchID)
	if batch.BatchID == "" {
		return errors.New("batch id is required")
	}

	batch.Tag = strings.TrimSpace(batch.Tag)
	if batch.Tag == "" {
		return errors.New("tag is required")
	}

	if batch.ServerID <= 0 {
		return errors.New("server id is required")
	}

	const stmt = `INSERT INTO batch_outbounds (batch_id, tag, server_id, protocol, created_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`

	result, err := r.db.ExecContext(ctx, stmt, batch.BatchID, batch.Tag, batch.ServerID, batch.Protocol)
	if err != nil {
		return fmt.Errorf("create batch outbound: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("get last insert id: %w", err)
	}

	batch.ID = id
	return nil
}

// GetBatchOutb​​oundsByBatchID 返回具有给定批次 ID 的所有批次出站。
func (r *TrafficRepository) GetBatchOutboundsByBatchID(ctx context.Context, batchID string) ([]BatchOutbound, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	batchID = strings.TrimSpace(batchID)
	if batchID == "" {
		return nil, errors.New("batch id is required")
	}

	const query = `SELECT id, batch_id, tag, server_id, protocol, created_at FROM batch_outbounds WHERE batch_id = ?`
	rows, err := r.db.QueryContext(ctx, query, batchID)
	if err != nil {
		return nil, fmt.Errorf("get batch outbounds by batch id: %w", err)
	}
	defer rows.Close()

	var batches []BatchOutbound
	for rows.Next() {
		var batch BatchOutbound
		if err := rows.Scan(&batch.ID, &batch.BatchID, &batch.Tag, &batch.ServerID, &batch.Protocol, &batch.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan batch outbound: %w", err)
		}
		batches = append(batches, batch)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate batch outbounds: %w", err)
	}

	return batches, nil
}

// GetBatchOutb​​oundsByTag 返回具有给定标签的所有批次出站。
func (r *TrafficRepository) GetBatchOutboundsByTag(ctx context.Context, tag string) ([]BatchOutbound, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	tag = strings.TrimSpace(tag)
	if tag == "" {
		return nil, errors.New("tag is required")
	}

	const query = `SELECT id, batch_id, tag, server_id, protocol, created_at FROM batch_outbounds WHERE tag = ?`
	rows, err := r.db.QueryContext(ctx, query, tag)
	if err != nil {
		return nil, fmt.Errorf("get batch outbounds by tag: %w", err)
	}
	defer rows.Close()

	var batches []BatchOutbound
	for rows.Next() {
		var batch BatchOutbound
		if err := rows.Scan(&batch.ID, &batch.BatchID, &batch.Tag, &batch.ServerID, &batch.Protocol, &batch.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan batch outbound: %w", err)
		}
		batches = append(batches, batch)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate batch outbounds: %w", err)
	}

	return batches, nil
}

// DeleteBatchOutb​​oundsByBatchID 删除具有给定批次 ID 的所有批次出站。
func (r *TrafficRepository) DeleteBatchOutboundsByBatchID(ctx context.Context, batchID string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	batchID = strings.TrimSpace(batchID)
	if batchID == "" {
		return errors.New("batch id is required")
	}

	const stmt = `DELETE FROM batch_outbounds WHERE batch_id = ?`
	_, err := r.db.ExecContext(ctx, stmt, batchID)
	if err != nil {
		return fmt.Errorf("delete batch outbounds by batch id: %w", err)
	}

	return nil
}

// DeleteBatchOutb​​oundsByTag 删除具有给定标签的所有批次出站。
func (r *TrafficRepository) DeleteBatchOutboundsByTag(ctx context.Context, tag string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	tag = strings.TrimSpace(tag)
	if tag == "" {
		return errors.New("tag is required")
	}

	const stmt = `DELETE FROM batch_outbounds WHERE tag = ?`
	_, err := r.db.ExecContext(ctx, stmt, tag)
	if err != nil {
		return fmt.Errorf("delete batch outbounds by tag: %w", err)
	}

	return nil
}
