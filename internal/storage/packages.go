package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 返回所有包模板
// aliveNodeIDs 把传入 id 列表查 nodes 表,返回"实际存在"的 id 集合。
// 出错返回 nil + err,调用方应回退到不过滤,避免单次 SQL 故障让套餐 API 整体崩。
// 用途:套餐 nodes JSON 数组里可能有指向已删节点的孤儿 id(历史 BUG / 节点删除时套餐没联动清理),
// 加载套餐时静默过滤,防止前端 tooltip / 关联节点 dialog 拿不到 name 显示成 "node-272" fallback。
func (r *TrafficRepository) aliveNodeIDs(ctx context.Context, ids []int64) (map[int64]bool, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	if len(ids) == 0 {
		return map[int64]bool{}, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	query := fmt.Sprintf("SELECT id FROM nodes WHERE id IN (%s)", strings.Join(placeholders, ","))
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query alive node ids: %w", err)
	}
	defer rows.Close()
	alive := make(map[int64]bool, len(ids))
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan alive node id: %w", err)
		}
		alive[id] = true
	}
	return alive, nil
}

// filterAliveNodeIDs 保序过滤孤儿。query 失败时返回原 ids(不过滤,保活)。
func (r *TrafficRepository) filterAliveNodeIDs(ctx context.Context, ids []int64) []int64 {
	if len(ids) == 0 {
		return ids
	}
	alive, err := r.aliveNodeIDs(ctx, ids)
	if err != nil {
		return ids
	}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if alive[id] {
			out = append(out, id)
		}
	}
	return out
}

func decodePackageBundle(rawServers, rawForwarding string, pkg *Package) error {
	pkg.ServerGrants = []PackageServerGrant{}
	pkg.ForwardingGrants = []PackageForwardingGrant{}
	if strings.TrimSpace(rawServers) != "" {
		if err := json.Unmarshal([]byte(rawServers), &pkg.ServerGrants); err != nil {
			return fmt.Errorf("decode package server grants: %w", err)
		}
	}
	if strings.TrimSpace(rawForwarding) != "" {
		if err := json.Unmarshal([]byte(rawForwarding), &pkg.ForwardingGrants); err != nil {
			return fmt.Errorf("decode package forwarding grants: %w", err)
		}
	}
	if pkg.ServerGrants == nil {
		pkg.ServerGrants = []PackageServerGrant{}
	}
	if pkg.ForwardingGrants == nil {
		pkg.ForwardingGrants = []PackageForwardingGrant{}
	}
	return nil
}

func encodePackageBundle(pkg Package) (string, string, error) {
	servers, err := json.Marshal(pkg.ServerGrants)
	if err != nil {
		return "", "", fmt.Errorf("serialize package server grants: %w", err)
	}
	forwarding, err := json.Marshal(pkg.ForwardingGrants)
	if err != nil {
		return "", "", fmt.Errorf("serialize package forwarding grants: %w", err)
	}
	return string(servers), string(forwarding), nil
}

func (r *TrafficRepository) ListPackages(ctx context.Context) ([]Package, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `
		SELECT id, name, COALESCE(description, ''), traffic_limit_bytes, COALESCE(node_module_traffic_limit_bytes, 0), COALESCE(server_module_traffic_limit_bytes, 0), COALESCE(forwarding_module_traffic_limit_bytes, 0), COALESCE(subscribe_module_traffic_limit_bytes, 0), cycle_days,
		       is_reset, reset_day, COALESCE(node_traffic_reset_period, 'monthly'), COALESCE(nodes, '[]'), COALESCE(subscribe_file_ids, '[]'), COALESCE(speed_limit_mbps, 0), COALESCE(device_limit, 0),
		       COALESCE(auto_speed_limit_json, ''), COALESCE(short_code, ''), COALESCE(traffic_mode, 'oneway'), COALESCE(template_filename, ''), COALESCE(node_multipliers, '{}'), COALESCE(node_speed_limits, '{}'), COALESCE(node_traffic_limits, '{}'), COALESCE(node_device_limits, '{}'),
		       COALESCE(subscribe_multipliers, '{}'), COALESCE(subscribe_speed_limits, '{}'), COALESCE(subscribe_traffic_limits, '{}'), COALESCE(subscribe_device_limits, '{}'),
		       COALESCE(server_grants, '[]'), COALESCE(forwarding_grants, '[]'), COALESCE(block_cn_ip, 0), COALESCE(outbound_policy_json, ''), COALESCE(outbound_scope_mode, 'all'), COALESCE(outbound_node_ids, '[]'), COALESCE(outbound_server_ids, '[]'), COALESCE(outbound_policies_json, ''), created_at, updated_at
		FROM packages
		ORDER BY created_at DESC
	`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list packages: %w", err)
	}
	defer rows.Close()

	var packages []Package
	for rows.Next() {
		var pkg Package
		var isReset, blockCNIP int
		var nodesJSON, subscribeFileIDsJSON, autoSpeedJSON, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON string
		var outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON string
		err := rows.Scan(&pkg.ID, &pkg.Name, &pkg.Description, &pkg.TrafficLimitBytes,
			&pkg.NodeModuleTrafficLimitBytes, &pkg.ServerModuleTrafficLimitBytes, &pkg.ForwardingModuleTrafficLimitBytes, &pkg.SubscribeModuleTrafficLimitBytes,
			&pkg.CycleDays, &isReset, &pkg.ResetDay, &pkg.NodeTrafficResetPeriod, &nodesJSON, &subscribeFileIDsJSON, &pkg.SpeedLimitMbps, &pkg.DeviceLimit,
			&autoSpeedJSON, &pkg.ShortCode, &pkg.TrafficMode, &pkg.TemplateFilename, &nodeMultJSON, &nodeSpeedJSON, &nodeTrafficJSON, &nodeDeviceJSON,
			&subMultJSON, &subSpeedJSON, &subTrafficJSON, &subDeviceJSON,
			&serverGrantsJSON, &forwardingGrantsJSON, &blockCNIP, &outboundPolicyJSON, &outboundScopeMode, &outboundNodeIDsJSON, &outboundServerIDsJSON, &outboundPoliciesJSON, &pkg.CreatedAt, &pkg.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("scan package: %w", err)
		}
		pkg.BlockCNIP = blockCNIP != 0
		populatePackageOutbound(&pkg, outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON)
		if err := populateScannedPackage(&pkg, isReset, nodesJSON, subscribeFileIDsJSON, autoSpeedJSON, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON); err != nil {
			return nil, fmt.Errorf("package %d: %w", pkg.ID, err)
		}

		packages = append(packages, pkg)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate packages: %w", err)
	}

	// 静默过滤孤儿 node id — union 一次 SQL 查所有 pkg.Nodes 涉及的 id 是否在 nodes 表存在,
	// 然后保序剔除已删 id。query 失败时不过滤(返回原 pkg.Nodes)避免单次故障让 API 崩。
	idUnion := make([]int64, 0)
	seen := make(map[int64]bool)
	for _, pkg := range packages {
		for _, id := range pkg.Nodes {
			if !seen[id] {
				idUnion = append(idUnion, id)
				seen[id] = true
			}
		}
	}
	if len(idUnion) > 0 {
		if alive, err := r.aliveNodeIDs(ctx, idUnion); err == nil {
			for i := range packages {
				if len(packages[i].Nodes) == 0 {
					continue
				}
				out := make([]int64, 0, len(packages[i].Nodes))
				for _, id := range packages[i].Nodes {
					if alive[id] {
						out = append(out, id)
					}
				}
				packages[i].Nodes = out
			}
		}
	}

	return packages, nil
}

// 按 ID 返回包
func (r *TrafficRepository) GetPackage(ctx context.Context, id int64) (*Package, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	const query = `
		SELECT id, name, COALESCE(description, ''), traffic_limit_bytes, COALESCE(node_module_traffic_limit_bytes, 0), COALESCE(server_module_traffic_limit_bytes, 0), COALESCE(forwarding_module_traffic_limit_bytes, 0), COALESCE(subscribe_module_traffic_limit_bytes, 0), cycle_days,
		       is_reset, reset_day, COALESCE(node_traffic_reset_period, 'monthly'), COALESCE(nodes, '[]'), COALESCE(subscribe_file_ids, '[]'), COALESCE(speed_limit_mbps, 0), COALESCE(device_limit, 0),
		       COALESCE(auto_speed_limit_json, ''), COALESCE(short_code, ''), COALESCE(traffic_mode, 'oneway'), COALESCE(template_filename, ''), COALESCE(node_multipliers, '{}'), COALESCE(node_speed_limits, '{}'), COALESCE(node_traffic_limits, '{}'), COALESCE(node_device_limits, '{}'),
		       COALESCE(subscribe_multipliers, '{}'), COALESCE(subscribe_speed_limits, '{}'), COALESCE(subscribe_traffic_limits, '{}'), COALESCE(subscribe_device_limits, '{}'),
		       COALESCE(server_grants, '[]'), COALESCE(forwarding_grants, '[]'), COALESCE(block_cn_ip, 0), COALESCE(outbound_policy_json, ''), COALESCE(outbound_scope_mode, 'all'), COALESCE(outbound_node_ids, '[]'), COALESCE(outbound_server_ids, '[]'), COALESCE(outbound_policies_json, ''), created_at, updated_at
		FROM packages
		WHERE id = ?
	`

	var pkg Package
	var isReset, blockCNIP int
	var nodesJSON, subscribeFileIDsJSON, autoSpeedJSON, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON string
	var outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON string
	err := r.db.QueryRowContext(ctx, query, id).Scan(&pkg.ID, &pkg.Name, &pkg.Description,
		&pkg.TrafficLimitBytes, &pkg.NodeModuleTrafficLimitBytes, &pkg.ServerModuleTrafficLimitBytes, &pkg.ForwardingModuleTrafficLimitBytes, &pkg.SubscribeModuleTrafficLimitBytes,
		&pkg.CycleDays, &isReset, &pkg.ResetDay, &pkg.NodeTrafficResetPeriod, &nodesJSON, &subscribeFileIDsJSON,
		&pkg.SpeedLimitMbps, &pkg.DeviceLimit, &autoSpeedJSON, &pkg.ShortCode, &pkg.TrafficMode,
		&pkg.TemplateFilename, &nodeMultJSON, &nodeSpeedJSON, &nodeTrafficJSON, &nodeDeviceJSON,
		&subMultJSON, &subSpeedJSON, &subTrafficJSON, &subDeviceJSON,
		&serverGrantsJSON, &forwardingGrantsJSON, &blockCNIP, &outboundPolicyJSON, &outboundScopeMode, &outboundNodeIDsJSON, &outboundServerIDsJSON, &outboundPoliciesJSON, &pkg.CreatedAt, &pkg.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrPackageNotFound
		}
		return nil, fmt.Errorf("get package: %w", err)
	}
	pkg.BlockCNIP = blockCNIP != 0
	populatePackageOutbound(&pkg, outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON)

	if err := populateScannedPackage(&pkg, isReset, nodesJSON, subscribeFileIDsJSON, autoSpeedJSON, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON); err != nil {
		return nil, err
	}

	// 静默过滤孤儿 node id(同 ListPackages,query 失败时不过滤保活)
	pkg.Nodes = r.filterAliveNodeIDs(ctx, pkg.Nodes)

	return &pkg, nil
}

// 按名称返回包
func (r *TrafficRepository) GetPackageByName(ctx context.Context, name string) (*Package, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("package name is required")
	}

	const query = `
		SELECT id, name, COALESCE(description, ''), traffic_limit_bytes, COALESCE(node_module_traffic_limit_bytes, 0), COALESCE(server_module_traffic_limit_bytes, 0), COALESCE(forwarding_module_traffic_limit_bytes, 0), COALESCE(subscribe_module_traffic_limit_bytes, 0), cycle_days,
		       is_reset, reset_day, COALESCE(node_traffic_reset_period, 'monthly'), COALESCE(nodes, '[]'), COALESCE(subscribe_file_ids, '[]'), COALESCE(speed_limit_mbps, 0), COALESCE(device_limit, 0),
		       COALESCE(auto_speed_limit_json, ''), COALESCE(short_code, ''), COALESCE(traffic_mode, 'oneway'), COALESCE(template_filename, ''), COALESCE(node_multipliers, '{}'), COALESCE(node_speed_limits, '{}'), COALESCE(node_traffic_limits, '{}'), COALESCE(node_device_limits, '{}'),
		       COALESCE(subscribe_multipliers, '{}'), COALESCE(subscribe_speed_limits, '{}'), COALESCE(subscribe_traffic_limits, '{}'), COALESCE(subscribe_device_limits, '{}'),
		       COALESCE(server_grants, '[]'), COALESCE(forwarding_grants, '[]'), COALESCE(block_cn_ip, 0), COALESCE(outbound_policy_json, ''), COALESCE(outbound_scope_mode, 'all'), COALESCE(outbound_node_ids, '[]'), COALESCE(outbound_server_ids, '[]'), COALESCE(outbound_policies_json, ''), created_at, updated_at
		FROM packages
		WHERE name = ?
	`

	var pkg Package
	var isReset, blockCNIP int
	var nodesJSON, subscribeFileIDsJSON, autoSpeedJSON, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON string
	var outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON string
	err := r.db.QueryRowContext(ctx, query, name).Scan(&pkg.ID, &pkg.Name, &pkg.Description,
		&pkg.TrafficLimitBytes, &pkg.NodeModuleTrafficLimitBytes, &pkg.ServerModuleTrafficLimitBytes, &pkg.ForwardingModuleTrafficLimitBytes, &pkg.SubscribeModuleTrafficLimitBytes,
		&pkg.CycleDays, &isReset, &pkg.ResetDay, &pkg.NodeTrafficResetPeriod, &nodesJSON, &subscribeFileIDsJSON,
		&pkg.SpeedLimitMbps, &pkg.DeviceLimit, &autoSpeedJSON, &pkg.ShortCode, &pkg.TrafficMode,
		&pkg.TemplateFilename, &nodeMultJSON, &nodeSpeedJSON, &nodeTrafficJSON, &nodeDeviceJSON,
		&subMultJSON, &subSpeedJSON, &subTrafficJSON, &subDeviceJSON,
		&serverGrantsJSON, &forwardingGrantsJSON, &blockCNIP, &outboundPolicyJSON, &outboundScopeMode, &outboundNodeIDsJSON, &outboundServerIDsJSON, &outboundPoliciesJSON, &pkg.CreatedAt, &pkg.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrPackageNotFound
		}
		return nil, fmt.Errorf("get package by name: %w", err)
	}
	pkg.BlockCNIP = blockCNIP != 0
	populatePackageOutbound(&pkg, outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON)

	if err := populateScannedPackage(&pkg, isReset, nodesJSON, subscribeFileIDsJSON, autoSpeedJSON, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON); err != nil {
		return nil, err
	}
	return &pkg, nil
}

func populateScannedPackage(pkg *Package, isReset int, nodesJSON, subscribeFileIDsJSON, autoSpeedJSON, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON string) error {
	pkg.IsReset = isReset != 0
	pkg.TrafficLimitGB = float64(pkg.TrafficLimitBytes) / (1024 * 1024 * 1024)
	pkg.NodeModuleTrafficLimitGB = float64(pkg.NodeModuleTrafficLimitBytes) / (1024 * 1024 * 1024)
	pkg.ServerModuleTrafficLimitGB = float64(pkg.ServerModuleTrafficLimitBytes) / (1024 * 1024 * 1024)
	pkg.ForwardingModuleTrafficLimitGB = float64(pkg.ForwardingModuleTrafficLimitBytes) / (1024 * 1024 * 1024)
	pkg.SubscribeModuleTrafficLimitGB = float64(pkg.SubscribeModuleTrafficLimitBytes) / (1024 * 1024 * 1024)

	pkg.Nodes = []int64{}
	if nodesJSON != "" && nodesJSON != "[]" {
		if err := json.Unmarshal([]byte(nodesJSON), &pkg.Nodes); err != nil {
			pkg.Nodes = []int64{}
		}
	}
	pkg.SubscribeFileIDs = []int64{}
	if subscribeFileIDsJSON != "" && subscribeFileIDsJSON != "[]" {
		if err := json.Unmarshal([]byte(subscribeFileIDsJSON), &pkg.SubscribeFileIDs); err != nil {
			pkg.SubscribeFileIDs = []int64{}
		}
	}
	if autoSpeedJSON != "" {
		json.Unmarshal([]byte(autoSpeedJSON), &pkg.AutoSpeedRules)
	}
	if nodeMultJSON != "" && nodeMultJSON != "{}" {
		json.Unmarshal([]byte(nodeMultJSON), &pkg.NodeMultipliers)
	}
	if nodeSpeedJSON != "" && nodeSpeedJSON != "{}" {
		unmarshalStringKeyedMap(nodeSpeedJSON, &pkg.NodeSpeedLimits)
	}
	if nodeTrafficJSON != "" && nodeTrafficJSON != "{}" {
		unmarshalStringKeyedMap(nodeTrafficJSON, &pkg.NodeTrafficLimits)
	}
	if nodeDeviceJSON != "" && nodeDeviceJSON != "{}" {
		unmarshalStringKeyedIntMap(nodeDeviceJSON, &pkg.NodeDeviceLimits)
	}
	if subMultJSON != "" && subMultJSON != "{}" {
		json.Unmarshal([]byte(subMultJSON), &pkg.SubscribeMultipliers)
	}
	if subSpeedJSON != "" && subSpeedJSON != "{}" {
		unmarshalStringKeyedMap(subSpeedJSON, &pkg.SubscribeSpeedLimits)
	}
	if subTrafficJSON != "" && subTrafficJSON != "{}" {
		unmarshalStringKeyedMap(subTrafficJSON, &pkg.SubscribeTrafficLimits)
	}
	if subDeviceJSON != "" && subDeviceJSON != "{}" {
		unmarshalStringKeyedIntMap(subDeviceJSON, &pkg.SubscribeDeviceLimits)
	}
	return decodePackageBundle(serverGrantsJSON, forwardingGrantsJSON, pkg)
}

// 创建一个新的包模板
func (r *TrafficRepository) CreatePackage(ctx context.Context, pkg Package) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("traffic repository not initialized")
	}

	name := strings.TrimSpace(pkg.Name)
	if name == "" {
		return 0, errors.New("package name is required")
	}

	// 检查同名的包是否已经存在
	if existing, err := r.GetPackageByName(ctx, name); err == nil && existing != nil {
		return 0, ErrPackageExists
	}
	if err := r.validateAndNormalizePackageBundle(ctx, &pkg); err != nil {
		return 0, err
	}

	// 将节点序列化为 JSON
	nodesJSON, err := json.Marshal(pkg.Nodes)
	if err != nil {
		return 0, fmt.Errorf("serialize nodes: %w", err)
	}
	subscribeFileIDsJSON, err := json.Marshal(pkg.SubscribeFileIDs)
	if err != nil {
		return 0, fmt.Errorf("serialize subscribe_file_ids: %w", err)
	}

	var autoSpeedJSON string
	if len(pkg.AutoSpeedRules) > 0 {
		b, _ := json.Marshal(pkg.AutoSpeedRules)
		autoSpeedJSON = string(b)
	}

	// node_multipliers 序列化:仅保留 nodes 列表里的 key,nil/空 map → "{}"
	nodeMultJSON := serializeNodeMultipliers(pkg.NodeMultipliers, pkg.Nodes)
	// per-node 限速 / 客户端数:跟 nodes 白名单过滤,0 值保留(显式不限速)
	nodeSpeedJSON := serializeNodeFloatMap(pkg.NodeSpeedLimits, pkg.Nodes)
	nodeTrafficJSON := serializeNodeFloatMap(pkg.NodeTrafficLimits, pkg.Nodes)
	nodeDeviceJSON := serializeNodeIntMap(pkg.NodeDeviceLimits, pkg.Nodes)
	subMultJSON := serializeNodeMultipliers(pkg.SubscribeMultipliers, pkg.SubscribeFileIDs)
	subSpeedJSON := serializeNodeFloatMap(pkg.SubscribeSpeedLimits, pkg.SubscribeFileIDs)
	subTrafficJSON := serializeNodeFloatMap(pkg.SubscribeTrafficLimits, pkg.SubscribeFileIDs)
	subDeviceJSON := serializeNodeIntMap(pkg.SubscribeDeviceLimits, pkg.SubscribeFileIDs)
	serverGrantsJSON, forwardingGrantsJSON, err := encodePackageBundle(pkg)
	if err != nil {
		return 0, err
	}

	// 生成短码
	shortCode, err := generatePackageShortCode()
	if err != nil {
		return 0, err
	}

	const query = `
		INSERT INTO packages (name, description, traffic_limit_bytes, node_module_traffic_limit_bytes, server_module_traffic_limit_bytes, forwarding_module_traffic_limit_bytes, subscribe_module_traffic_limit_bytes, cycle_days, is_reset, reset_day, node_traffic_reset_period, nodes, subscribe_file_ids, speed_limit_mbps, device_limit, auto_speed_limit_json, short_code, traffic_mode, template_filename, node_multipliers, node_speed_limits, node_traffic_limits, node_device_limits, subscribe_multipliers, subscribe_speed_limits, subscribe_traffic_limits, subscribe_device_limits, server_grants, forwarding_grants, block_cn_ip, outbound_policy_json, outbound_scope_mode, outbound_node_ids, outbound_server_ids, outbound_policies_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	isReset := 0
	if pkg.IsReset {
		isReset = 1
	}
	outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON, blockCNIPVal := encodePackageOutbound(pkg)

	trafficMode := pkg.TrafficMode
	if trafficMode == "" {
		trafficMode = "oneway"
	}

	result, err := r.db.ExecContext(ctx, query, name, pkg.Description, pkg.TrafficLimitBytes,
		pkg.NodeModuleTrafficLimitBytes, pkg.ServerModuleTrafficLimitBytes, pkg.ForwardingModuleTrafficLimitBytes, pkg.SubscribeModuleTrafficLimitBytes,
		pkg.CycleDays, isReset, pkg.ResetDay, pkg.NodeTrafficResetPeriod, string(nodesJSON), string(subscribeFileIDsJSON), pkg.SpeedLimitMbps, pkg.DeviceLimit, autoSpeedJSON, shortCode, trafficMode, pkg.TemplateFilename, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON, blockCNIPVal, outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON)
	if err != nil {
		return 0, fmt.Errorf("create package: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get last insert id: %w", err)
	}

	r.invalidateTrafficBillingCache()
	return id, nil
}

// 更新现有包模板
func (r *TrafficRepository) UpdatePackage(ctx context.Context, pkg Package) error {
	_, err := r.UpdatePackageBundle(ctx, pkg)
	return err
}

// UpdatePackageBundle stores the template and atomically synchronizes its
// materialized server/forwarding grants for every currently assigned user.
func (r *TrafficRepository) UpdatePackageBundle(ctx context.Context, pkg Package) (map[string][]string, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	if pkg.ID <= 0 {
		return nil, errors.New("package ID is required")
	}

	name := strings.TrimSpace(pkg.Name)
	if name == "" {
		return nil, errors.New("package name is required")
	}
	if err := r.validateAndNormalizePackageBundle(ctx, &pkg); err != nil {
		return nil, err
	}
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	if err := r.packageUpdateConflictsWithManagedSelections(ctx, pkg.ID, pkg.Nodes); err != nil {
		return nil, err
	}

	// 将节点序列化为 JSON
	nodesJSON, err := json.Marshal(pkg.Nodes)
	if err != nil {
		return nil, fmt.Errorf("serialize nodes: %w", err)
	}
	subscribeFileIDsJSON, err := json.Marshal(pkg.SubscribeFileIDs)
	if err != nil {
		return nil, fmt.Errorf("serialize subscribe_file_ids: %w", err)
	}

	var autoSpeedJSON string
	if len(pkg.AutoSpeedRules) > 0 {
		b, _ := json.Marshal(pkg.AutoSpeedRules)
		autoSpeedJSON = string(b)
	}

	nodeMultJSON := serializeNodeMultipliers(pkg.NodeMultipliers, pkg.Nodes)
	nodeSpeedJSON := serializeNodeFloatMap(pkg.NodeSpeedLimits, pkg.Nodes)
	nodeTrafficJSON := serializeNodeFloatMap(pkg.NodeTrafficLimits, pkg.Nodes)
	nodeDeviceJSON := serializeNodeIntMap(pkg.NodeDeviceLimits, pkg.Nodes)
	subMultJSON := serializeNodeMultipliers(pkg.SubscribeMultipliers, pkg.SubscribeFileIDs)
	subSpeedJSON := serializeNodeFloatMap(pkg.SubscribeSpeedLimits, pkg.SubscribeFileIDs)
	subTrafficJSON := serializeNodeFloatMap(pkg.SubscribeTrafficLimits, pkg.SubscribeFileIDs)
	subDeviceJSON := serializeNodeIntMap(pkg.SubscribeDeviceLimits, pkg.SubscribeFileIDs)
	serverGrantsJSON, forwardingGrantsJSON, err := encodePackageBundle(pkg)
	if err != nil {
		return nil, err
	}

	const query = `
		UPDATE packages
		SET name = ?, description = ?, traffic_limit_bytes = ?, node_module_traffic_limit_bytes = ?, server_module_traffic_limit_bytes = ?, forwarding_module_traffic_limit_bytes = ?, subscribe_module_traffic_limit_bytes = ?, cycle_days = ?,
		    is_reset = ?, reset_day = ?, node_traffic_reset_period = ?, nodes = ?, subscribe_file_ids = ?, speed_limit_mbps = ?, device_limit = ?,
		    auto_speed_limit_json = ?, traffic_mode = ?, template_filename = ?, node_multipliers = ?,
		    node_speed_limits = ?, node_traffic_limits = ?, node_device_limits = ?,
		    subscribe_multipliers = ?, subscribe_speed_limits = ?, subscribe_traffic_limits = ?, subscribe_device_limits = ?,
		    server_grants = ?, forwarding_grants = ?, block_cn_ip = ?, outbound_policy_json = ?, outbound_scope_mode = ?, outbound_node_ids = ?, outbound_server_ids = ?, outbound_policies_json = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`

	isReset := 0
	if pkg.IsReset {
		isReset = 1
	}
	outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON, blockCNIPVal := encodePackageOutbound(pkg)

	trafficMode := pkg.TrafficMode
	if trafficMode == "" {
		trafficMode = "oneway"
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, query, name, pkg.Description, pkg.TrafficLimitBytes,
		pkg.NodeModuleTrafficLimitBytes, pkg.ServerModuleTrafficLimitBytes, pkg.ForwardingModuleTrafficLimitBytes, pkg.SubscribeModuleTrafficLimitBytes,
		pkg.CycleDays, isReset, pkg.ResetDay, pkg.NodeTrafficResetPeriod, string(nodesJSON), string(subscribeFileIDsJSON), pkg.SpeedLimitMbps, pkg.DeviceLimit, autoSpeedJSON, trafficMode, pkg.TemplateFilename, nodeMultJSON, nodeSpeedJSON, nodeTrafficJSON, nodeDeviceJSON, subMultJSON, subSpeedJSON, subTrafficJSON, subDeviceJSON, serverGrantsJSON, forwardingGrantsJSON, blockCNIPVal, outboundPolicyJSON, outboundScopeMode, outboundNodeIDsJSON, outboundServerIDsJSON, outboundPoliciesJSON, pkg.ID)
	if err != nil {
		return nil, fmt.Errorf("update package: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("rows affected: %w", err)
	}

	if affected == 0 {
		return nil, ErrPackageNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users
SET node_traffic_reset_period = ?, updated_at = CURRENT_TIMESTAMP
WHERE package_id = ? AND authorization_mode = 'package'`, pkg.NodeTrafficResetPeriod, pkg.ID); err != nil {
		return nil, fmt.Errorf("sync package node traffic reset period: %w", err)
	}
	warnings := make(map[string][]string)
	rows, err := tx.QueryContext(ctx, `SELECT username, package_start_date, package_end_date FROM users WHERE package_id=?`, pkg.ID)
	if err != nil {
		return nil, err
	}
	type packageUserWindow struct {
		username string
		startsAt time.Time
		endsAt   time.Time
	}
	var assigned []packageUserWindow
	windowBackfillAt := time.Now().UTC()
	for rows.Next() {
		var item packageUserWindow
		var starts, ends sql.NullTime
		if err := rows.Scan(&item.username, &starts, &ends); err != nil {
			_ = rows.Close()
			return nil, err
		}
		switch {
		case starts.Valid:
			item.startsAt = starts.Time
		case ends.Valid:
			item.startsAt = ends.Time.AddDate(0, 0, -pkg.CycleDays)
		default:
			item.startsAt = windowBackfillAt
		}
		if ends.Valid {
			item.endsAt = ends.Time
		} else {
			item.endsAt = item.startsAt.AddDate(0, 0, pkg.CycleDays)
		}
		assigned = append(assigned, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, item := range assigned {
		// Legacy assignments could predate package windows. Persist the same
		// synthesized window used by materialized grants so fixed nodes and bundle
		// children cannot acquire different lifetimes after a template update.
		if _, err := tx.ExecContext(ctx, `UPDATE users SET
    package_start_date = COALESCE(package_start_date, ?),
    package_end_date = COALESCE(package_end_date, ?),
    updated_at = CURRENT_TIMESTAMP
WHERE username = ? AND package_id = ?`, item.startsAt, item.endsAt, item.username, pkg.ID); err != nil {
			return nil, fmt.Errorf("backfill package assignment window for %s: %w", item.username, err)
		}
		ws, syncErr := r.syncPackageBundleGrantsTx(ctx, tx, item.username, pkg.ID, &pkg, item.startsAt, item.endsAt)
		if syncErr != nil {
			return nil, syncErr
		}
		if len(ws) > 0 {
			warnings[item.username] = ws
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	r.invalidateTrafficBillingCache()
	return warnings, nil
}

// 根据 ID 删除包模板
func (r *TrafficRepository) DeletePackage(ctx context.Context, id int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if id <= 0 {
		return errors.New("package ID is required")
	}
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete package: %w", err)
	}
	defer tx.Rollback()
	var assignedUsers int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE package_id=?`, id).Scan(&assignedUsers); err != nil {
		return fmt.Errorf("check package assignments before delete: %w", err)
	}
	if assignedUsers > 0 {
		return fmt.Errorf("package is still assigned to %d users", assignedUsers)
	}
	// Disabled package-sourced rows are reconciliation tombstones. Delete the
	// package only after proving no enabled source remains, then detach those
	// tombstones from the soon-to-be-deleted template without granting access.
	var enabledSources int
	if err := tx.QueryRowContext(ctx, `SELECT
(SELECT COUNT(*) FROM user_server_grants WHERE source_type='package' AND source_package_id=? AND enabled=1) +
(SELECT COUNT(*) FROM user_tunnel_grants WHERE source_type='package' AND source_package_id=? AND enabled=1)`, id, id).Scan(&enabledSources); err != nil {
		return fmt.Errorf("check package bundle grants before delete: %w", err)
	}
	if enabledSources > 0 {
		return fmt.Errorf("package still has %d enabled materialized grants", enabledSources)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_server_grants SET source_type='manual',source_package_id=NULL,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE source_type='package' AND source_package_id=? AND enabled=0`, id); err != nil {
		return fmt.Errorf("detach package server tombstones: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_tunnel_grants SET source_type='manual',source_package_id=NULL,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE source_type='package' AND source_package_id=? AND enabled=0`, id); err != nil {
		return fmt.Errorf("detach package forwarding tombstones: %w", err)
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete package: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}

	if affected == 0 {
		return ErrPackageNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete package: %w", err)
	}

	r.invalidateTrafficBillingCache()
	return nil
}

// 将包分配给用户
func (r *TrafficRepository) AssignPackageToUser(ctx context.Context, username string, packageID int64, startDate time.Time, endDate time.Time, isReset bool, resetDay int) error {
	_, err := r.AssignPackageBundleToUser(ctx, username, packageID, startDate, endDate, isReset, resetDay)
	return err
}

// AssignPackageBundleToUser atomically updates the package assignment and all
// source-tracked grants materialized from the bundle.
func (r *TrafficRepository) AssignPackageBundleToUser(ctx context.Context, username string, packageID int64, startDate time.Time, endDate time.Time, isReset bool, resetDay int) ([]string, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username is required")
	}

	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()
	if pending, err := r.IsUserDeletionPending(ctx, username); err != nil {
		return nil, err
	} else if pending {
		return nil, ErrUserDeletionPending
	}

	// 验证套餐存在。授权模式和所有实体化授权在同一事务内切换。
	pkg, err := r.GetPackage(ctx, packageID)
	if err != nil {
		return nil, err
	}
	var isResetInt int
	if isReset {
		isResetInt = 1
	}

	// Package aggregate traffic/speed limits are retired. Clear legacy user
	// overrides on every assignment so stale rows cannot re-enter policy.
	const query = `
		UPDATE users
		SET traffic_limit_override = NULL, speed_limit_override = NULL,
		    package_id = ?, authorization_mode = 'package', package_start_date = ?, package_end_date = ?, is_reset = ?, reset_day = ?, node_traffic_reset_period = ?, updated_at = CURRENT_TIMESTAMP
		WHERE username = ?
	`

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var oldPackageID int64
	var oldStartDate, oldEndDate sql.NullTime
	var nodeTrafficOverridesJSON string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(package_id, 0), package_start_date, package_end_date, COALESCE(node_traffic_limit_overrides, '{}') FROM users WHERE username = ?`, username).
		Scan(&oldPackageID, &oldStartDate, &oldEndDate, &nodeTrafficOverridesJSON); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	} else if err != nil {
		return nil, err
	}
	if _, err := userAuthorizationMode(ctx, tx, username); err != nil {
		return nil, err
	}
	manual, err := activeManualAuthorizationExists(ctx, tx, username)
	if err != nil {
		return nil, err
	}
	if manual {
		return nil, ErrAuthorizationModeConflict
	}
	if err := packageNodesConflictWithManualSelections(ctx, tx, username, pkg.Nodes); err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, query, packageID, startDate, endDate, isResetInt, resetDay, pkg.NodeTrafficResetPeriod, username)
	if err != nil {
		return nil, fmt.Errorf("assign package to user: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("rows affected: %w", err)
	}

	if affected == 0 {
		return nil, ErrUserNotFound
	}
	var nodeTrafficOverrides map[int64]float64
	unmarshalStringKeyedMap(nodeTrafficOverridesJSON, &nodeTrafficOverrides)
	hasNodeTrafficQuota := false
	for nodeID, limitGB := range pkg.NodeTrafficLimits {
		if override, ok := nodeTrafficOverrides[nodeID]; ok {
			limitGB = override
		}
		hasNodeTrafficQuota = hasNodeTrafficQuota || limitGB > 0
	}
	if !hasNodeTrafficQuota {
		for nodeID, limitGB := range nodeTrafficOverrides {
			if limitGB > 0 {
				for _, packageNodeID := range pkg.Nodes {
					if nodeID == packageNodeID {
						hasNodeTrafficQuota = true
						break
					}
				}
			}
			if hasNodeTrafficQuota {
				break
			}
		}
	}
	windowChanged := oldPackageID != packageID || !oldStartDate.Valid || !oldEndDate.Valid ||
		!oldStartDate.Time.Equal(startDate) || !oldEndDate.Time.Equal(endDate)
	if ctx.Value(renewingManagementPackage) != true && hasNodeTrafficQuota && windowChanged && (oldPackageID != packageID || !isReset) {
		var cycleResetAt *time.Time
		if isReset {
			resetAt := startDate.UTC()
			cycleResetAt = &resetAt
		}
		if err := resetUserTrafficCycleTx(ctx, tx, username, cycleResetAt); err != nil {
			return nil, fmt.Errorf("start fixed-node traffic quota cycle: %w", err)
		}
	}
	if err := finishTGPackageInviteTx(ctx, tx, username, packageID, endDate); err != nil {
		return nil, err
	}
	warnings, err := r.syncPackageBundleGrantsTx(ctx, tx, username, oldPackageID, pkg, startDate, endDate)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO managed_access_audit
 (actor, action, entity_type, entity_id, username, server_id, details_json, created_at)
 SELECT 'system','assigned',?, ?, ?,0,'{}',?
 WHERE (SELECT action FROM managed_access_audit WHERE username=? AND entity_type=? ORDER BY id DESC LIMIT 1)='expired'`,
		ManagementPackageHistory, packageID, username, time.Now().UTC(), username, ManagementPackageHistory); err != nil {
		return nil, fmt.Errorf("record package assignment: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	r.invalidateTrafficBillingCache()
	return warnings, nil
}

// 删除用户的包分配
func (r *TrafficRepository) RemovePackageFromUser(ctx context.Context, username string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	r.managedNodeMu.Lock()
	defer r.managedNodeMu.Unlock()

	var packageID int64
	if err := r.db.QueryRowContext(ctx, `SELECT COALESCE(package_id, 0) FROM users WHERE username = ?`, username).Scan(&packageID); errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	} else if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if ctx.Value(expiringManagementPackage) == true && packageID > 0 {
		var end sql.NullTime
		var isReset bool
		var resetDay int
		if err := tx.QueryRowContext(ctx, `SELECT package_end_date, is_reset, reset_day FROM users WHERE username=?`, username).Scan(&end, &isReset, &resetDay); err != nil {
			return err
		}
		if end.Valid && !end.Time.After(time.Now()) {
			if err := appendManagedAccessAuditTx(ctx, tx, ManagedAccessAudit{Actor: "system", Action: "expired", EntityType: ManagementPackageHistory, EntityID: packageID, Username: username,
				Details: map[string]any{"At": end.Time.UTC(), "IsReset": isReset, "ResetDay": resetDay}}); err != nil {
				return err
			}
		}
	}
	const query = `
		UPDATE users
		SET package_id = NULL, authorization_mode = 'custom', package_start_date = NULL, package_end_date = NULL, is_reset = 0, reset_day = 1, node_traffic_reset_period = 'monthly',
		    traffic_limit_override = NULL, speed_limit_override = NULL, updated_at = CURRENT_TIMESTAMP
		WHERE username = ?
	`

	result, err := tx.ExecContext(ctx, query, username)
	if err != nil {
		return fmt.Errorf("remove package from user: %w", err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}

	if affected == 0 {
		return ErrUserNotFound
	}
	if packageID > 0 {
		if err := revokePackageBundleGrantsTx(ctx, tx, username, packageID, time.Now().UTC()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	r.invalidateTrafficBillingCache()
	return nil
}
