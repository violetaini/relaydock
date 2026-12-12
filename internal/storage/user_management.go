package storage

import (
	"context"
	"encoding/json"
	"time"
)

type managementPackageContextKey int

const (
	expiringManagementPackage managementPackageContextKey = iota
	renewingManagementPackage
)

func WithManagementPackageExpiry(ctx context.Context) context.Context {
	return context.WithValue(ctx, expiringManagementPackage, true)
}

func WithManagementPackageRenewal(ctx context.Context) context.Context {
	return context.WithValue(ctx, renewingManagementPackage, true)
}

const ManagementPackageHistory = "user_package_history"

type ExpiredManagementPackage struct {
	ID       int64
	At       time.Time
	IsReset  bool
	ResetDay int
}

func (r *TrafficRepository) ListExpiredManagementPackages(ctx context.Context) (map[string]ExpiredManagementPackage, error) {
	rows, err := r.db.QueryContext(ctx, `
SELECT a.username, a.entity_id, a.details_json
FROM managed_access_audit a JOIN users u ON u.username=a.username
JOIN packages p ON p.id=a.entity_id
WHERE a.entity_type=? AND a.action='expired' AND COALESCE(u.package_id,0)=0
  AND a.created_at >= u.created_at
  AND a.id=(SELECT MAX(b.id) FROM managed_access_audit b WHERE b.username=a.username AND b.entity_type=a.entity_type)`, ManagementPackageHistory)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]ExpiredManagementPackage{}
	for rows.Next() {
		var name, raw string
		var item ExpiredManagementPackage
		if err := rows.Scan(&name, &item.ID, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			return nil, err
		}
		if !item.At.IsZero() {
			result[name] = item
		}
	}
	return result, rows.Err()
}

// UserManagementResource contains labels and authorization state only. It must
// never expose node configurations, subscription URLs or user credentials.
type UserManagementResource struct {
	Username  string     `json:"-"`
	Kind      string     `json:"kind"`
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Source    string     `json:"source"`
	PackageID int64      `json:"-"`
	Limit     int64      `json:"-"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	State     string     `json:"state"`
}

// ListUserManagementResources uses one query for all users, including materialized
// package grants. Inactive accounts retain their authorization inventory.
func (r *TrafficRepository) ListUserManagementResources(ctx context.Context) ([]UserManagementResource, error) {
	rows, err := r.db.QueryContext(ctx, `
 SELECT s.username,'node',s.node_id,n.node_name,
 CASE WHEN s.source_type='package' THEN 'package' WHEN s.source_type='selection' THEN 'server' ELSE 'manual' END,
 COALESCE(g.source_package_id,sg.source_package_id,0),s.expires_at,
 CASE WHEN s.last_error<>'' AND s.generation<>s.applied_generation THEN 'provision_failed'
 WHEN s.generation<>s.applied_generation THEN 'pending' ELSE s.observed_state END,0
 FROM user_inbound_access_sources s JOIN nodes n ON n.id=s.node_id
 LEFT JOIN remote_servers rs ON rs.id=s.server_id
 LEFT JOIN user_node_grants g ON g.access_source_id=s.id
 LEFT JOIN user_node_selections sel ON sel.access_source_id=s.id
 LEFT JOIN user_server_grants sg ON sg.id=sel.grant_id
 WHERE s.desired_state='active' AND (rs.id IS NULL OR rs.deleted_at IS NULL)
 UNION ALL
 SELECT g.username,'server',g.server_id,r.name,g.source_type,COALESCE(g.source_package_id,0),g.expires_at,'authorized',g.traffic_limit_bytes
 FROM user_server_grants g JOIN remote_servers r ON r.id=g.server_id WHERE g.enabled=1 AND r.deleted_at IS NULL
 UNION ALL
 SELECT us.username,'subscription',f.id,f.name,COALESCE(us.source_type,'manual'),COALESCE(us.source_package_id,0),NULL,'authorized',0
 FROM user_subscriptions us JOIN subscribe_files f ON f.id=us.subscription_id
 UNION ALL
 SELECT g.username,'forwarding',g.tunnel_id,t.name,g.source_type,COALESCE(g.source_package_id,0),g.expires_at,'authorized',g.traffic_limit_bytes
 FROM user_tunnel_grants g JOIN tunnel_templates t ON t.id=g.tunnel_id WHERE g.enabled=1
 ORDER BY 1,2,3`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []UserManagementResource{}
	for rows.Next() {
		var v UserManagementResource
		if err := rows.Scan(&v.Username, &v.Kind, &v.ID, &v.Name, &v.Source, &v.PackageID, &v.ExpiresAt, &v.State, &v.Limit); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}

type UserManagementTrafficDay struct {
	Date  string `json:"date"`
	Bytes int64  `json:"bytes"`
}

func (r *TrafficRepository) ListUserManagementTrafficDays(ctx context.Context, firstDay string) ([]UserManagementTrafficDay, error) {
	rows, err := r.db.QueryContext(ctx, `
 SELECT date,billed_bytes FROM user_billed_traffic_daily
 WHERE date >= ? ORDER BY date`, firstDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	days := []UserManagementTrafficDay{}
	for rows.Next() {
		var item UserManagementTrafficDay
		if err := rows.Scan(&item.Date, &item.Bytes); err != nil {
			return nil, err
		}
		days = append(days, item)
	}
	return days, rows.Err()
}
