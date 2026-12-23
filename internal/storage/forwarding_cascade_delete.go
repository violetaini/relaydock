package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// TunnelTemplateDeleteImpact describes everything a cascade template
// deletion touches: the template (plus its bidirectional partner), the
// forwards riding on it, the user grants, and the packages referencing it.
type TunnelTemplateDeleteImpact struct {
	Templates []TunnelTemplateDeleteRef  `json:"templates"`
	Forwards  []TunnelTemplateForwardRef `json:"forwards"`
	Grants    []TunnelTemplateGrantRef   `json:"grants"`
	Packages  []TunnelTemplatePackageRef `json:"packages"`
}

type TunnelTemplateDeleteRef struct {
	ID       int64  `json:"id"`
	PublicID string `json:"public_id"`
	Name     string `json:"name"`
	Partner  bool   `json:"partner,omitempty"`
}

type TunnelTemplateForwardRef struct {
	ID            int64  `json:"id"`
	PublicID      string `json:"public_id"`
	Name          string `json:"name"`
	Username      string `json:"username"`
	TunnelID      int64  `json:"tunnel_id"`
	DesiredState  string `json:"desired_state"`
	ObservedState string `json:"observed_state"`
}

type TunnelTemplateGrantRef struct {
	ID              int64  `json:"id"`
	Username        string `json:"username"`
	TunnelID        int64  `json:"tunnel_id"`
	SourceType      string `json:"source_type"`
	SourcePackageID *int64 `json:"source_package_id,omitempty"`
}

type TunnelTemplatePackageRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// RemainingGrants is how many forwarding grant entries the package keeps
	// after this template's entries are removed. The package itself is kept.
	RemainingGrants int `json:"remaining_grants"`
}

// templateDeleteSet returns the template plus its bidirectional partner.
func (r *TrafficRepository) templateDeleteSet(ctx context.Context, publicID string) ([]*TunnelTemplate, error) {
	primary, err := r.GetTunnelTemplate(ctx, publicID)
	if err != nil {
		return nil, err
	}
	set := []*TunnelTemplate{primary}
	partner, err := r.findReversePartner(ctx, primary)
	if err != nil {
		return nil, err
	}
	if partner != nil {
		set = append(set, partner)
	}
	return set, nil
}

func tunnelIDPlaceholders(ids []int64) (string, []any) {
	parts := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		parts[i] = "?"
		args[i] = id
	}
	return strings.Join(parts, ","), args
}

// GetTunnelTemplateDeleteImpact reports what deleting the template (and its
// bidirectional partner) will cascade to, without changing anything.
func (r *TrafficRepository) GetTunnelTemplateDeleteImpact(ctx context.Context, publicID string) (*TunnelTemplateDeleteImpact, error) {
	if err := forwardingInitialized(r); err != nil {
		return nil, err
	}
	set, err := r.templateDeleteSet(ctx, publicID)
	if err != nil {
		return nil, err
	}
	impact := &TunnelTemplateDeleteImpact{
		Templates: []TunnelTemplateDeleteRef{},
		Forwards:  []TunnelTemplateForwardRef{},
		Grants:    []TunnelTemplateGrantRef{},
		Packages:  []TunnelTemplatePackageRef{},
	}
	ids := make([]int64, 0, len(set))
	for i, t := range set {
		ids = append(ids, t.ID)
		impact.Templates = append(impact.Templates, TunnelTemplateDeleteRef{ID: t.ID, PublicID: t.PublicID, Name: t.Name, Partner: i > 0})
	}
	placeholders, args := tunnelIDPlaceholders(ids)

	rows, err := r.db.QueryContext(ctx, `SELECT f.id,f.public_id,f.name,f.username,g.tunnel_id,f.desired_state,f.observed_state
FROM user_forward_rules f JOIN user_tunnel_grants g ON g.id=f.grant_id
WHERE g.tunnel_id IN (`+placeholders+`) AND f.desired_state!='deleted' ORDER BY f.id`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ref TunnelTemplateForwardRef
		if err := rows.Scan(&ref.ID, &ref.PublicID, &ref.Name, &ref.Username, &ref.TunnelID, &ref.DesiredState, &ref.ObservedState); err != nil {
			rows.Close()
			return nil, err
		}
		impact.Forwards = append(impact.Forwards, ref)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	rows, err = r.db.QueryContext(ctx, `SELECT id,username,tunnel_id,COALESCE(source_type,'manual'),source_package_id
FROM user_tunnel_grants WHERE tunnel_id IN (`+placeholders+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ref TunnelTemplateGrantRef
		if err := rows.Scan(&ref.ID, &ref.Username, &ref.TunnelID, &ref.SourceType, &ref.SourcePackageID); err != nil {
			rows.Close()
			return nil, err
		}
		impact.Grants = append(impact.Grants, ref)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	packages, err := r.packagesReferencingTunnels(ctx, ids)
	if err != nil {
		return nil, err
	}
	impact.Packages = packages
	return impact, nil
}

// packagesReferencingTunnels lists packages whose forwarding_grants mention
// any of the tunnel ids, with the grant count left after removal.
func (r *TrafficRepository) packagesReferencingTunnels(ctx context.Context, tunnelIDs []int64) ([]TunnelTemplatePackageRef, error) {
	idSet := map[int64]bool{}
	for _, id := range tunnelIDs {
		idSet[id] = true
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id,name,COALESCE(forwarding_grants,'[]') FROM packages ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TunnelTemplatePackageRef{}
	for rows.Next() {
		var id int64
		var name, raw string
		if err := rows.Scan(&id, &name, &raw); err != nil {
			return nil, err
		}
		var grants []PackageForwardingGrant
		if err := json.Unmarshal([]byte(raw), &grants); err != nil {
			continue
		}
		remaining := 0
		hit := false
		for _, g := range grants {
			if idSet[g.TunnelID] {
				hit = true
			} else {
				remaining++
			}
		}
		if hit {
			out = append(out, TunnelTemplatePackageRef{ID: id, Name: name, RemainingGrants: remaining})
		}
	}
	return out, rows.Err()
}

// DeleteTunnelTemplateCascade removes the template and its bidirectional
// partner together with everything referencing them, in one transaction:
// package forwarding-grant entries for these tunnels are stripped (the
// package itself is kept, even when no forwarding grants remain), user
// tunnel grants are deleted, and template hops/templates are deleted.
// Forwards must already be torn down by the caller (node cleanup); any
// forward still not deleted aborts the cascade so no unmanaged node
// configuration is left behind. Already-deleted forward rows keep their
// history but lose the grant link via grant deletion ordering below.
func (r *TrafficRepository) DeleteTunnelTemplateCascade(ctx context.Context, publicID, actor string) (*TunnelTemplateDeleteImpact, error) {
	impact, err := r.GetTunnelTemplateDeleteImpact(ctx, publicID)
	if err != nil {
		return nil, err
	}
	if len(impact.Forwards) > 0 {
		return nil, fmt.Errorf("%w: 仍有 %d 条转发未清理", ErrForwardingConflict, len(impact.Forwards))
	}
	ids := make([]int64, 0, len(impact.Templates))
	for _, t := range impact.Templates {
		ids = append(ids, t.ID)
	}
	idSet := map[int64]bool{}
	for _, id := range ids {
		idSet[id] = true
	}
	placeholders, args := tunnelIDPlaceholders(ids)

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Re-check inside the transaction: a forward created after the impact
	// snapshot must abort rather than be orphaned.
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules f
JOIN user_tunnel_grants g ON g.id=f.grant_id
WHERE g.tunnel_id IN (`+placeholders+`) AND f.desired_state!='deleted'`, args...).Scan(&live); err != nil {
		return nil, err
	}
	if live > 0 {
		return nil, fmt.Errorf("%w: 仍有 %d 条转发未清理", ErrForwardingConflict, live)
	}

	// Strip this tunnel from every package's forwarding grants; packages
	// themselves (and their other modules) stay untouched.
	rows, err := tx.QueryContext(ctx, `SELECT id,COALESCE(forwarding_grants,'[]') FROM packages`)
	if err != nil {
		return nil, err
	}
	type packageUpdate struct {
		id  int64
		raw string
	}
	var updates []packageUpdate
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var grants []PackageForwardingGrant
		if err := json.Unmarshal([]byte(raw), &grants); err != nil {
			continue
		}
		kept := make([]PackageForwardingGrant, 0, len(grants))
		changed := false
		for _, g := range grants {
			if idSet[g.TunnelID] {
				changed = true
				continue
			}
			kept = append(kept, g)
		}
		if changed {
			encoded, err := json.Marshal(kept)
			if err != nil {
				rows.Close()
				return nil, err
			}
			updates = append(updates, packageUpdate{id: id, raw: string(encoded)})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, u := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE packages SET forwarding_grants=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, u.raw, u.id); err != nil {
			return nil, fmt.Errorf("strip package forwarding grant: %w", err)
		}
	}

	// Deleted forward rows referencing these grants: archive usage is kept
	// under the grant id, so remove the forward rows' grant link by deleting
	// the rows only when fully finalized (hops already gone). Rows still in
	// cleanup keep blocking above via desired_state check only when not
	// deleted; deleted+cleanup_pending rows are handled by the caller
	// retrying node cleanup before cascade.
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_forward_usage WHERE forward_id IN(
SELECT f.id FROM user_forward_rules f JOIN user_tunnel_grants g ON g.id=f.grant_id
WHERE g.tunnel_id IN (`+placeholders+`) AND f.desired_state='deleted')`, args...); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_forward_rules WHERE grant_id IN(
SELECT id FROM user_tunnel_grants WHERE tunnel_id IN (`+placeholders+`)) AND desired_state='deleted'`, args...); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_tunnel_grants WHERE tunnel_id IN (`+placeholders+`)`, args...); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_template_hops WHERE tunnel_id IN (`+placeholders+`)`, args...); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_templates WHERE id IN (`+placeholders+`)`, args...); err != nil {
		return nil, err
	}

	details, _ := json.Marshal(map[string]any{
		"templates": impact.Templates,
		"grants":    len(impact.Grants),
		"packages":  impact.Packages,
	})
	for _, t := range impact.Templates {
		action := "cascade_delete"
		if t.Partner {
			action = "cascade_delete_reverse"
		}
		if err := insertForwardAudit(ctx, tx, actor, action, "tunnel_template", t.ID, "", string(details)); err != nil {
			return nil, fmt.Errorf("audit cascade delete: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit cascade delete: %w", err)
	}
	return impact, nil
}
