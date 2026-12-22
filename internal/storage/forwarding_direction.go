package storage

import (
	"context"
	"fmt"
	"strings"
)

const (
	TunnelDirectionSingle        = "single"
	TunnelDirectionBidirectional = "bidirectional"
)

// mirrorHops returns the reverse route: hop groups reversed, members and
// strategy preserved within each group.
func mirrorHops(hops []TunnelTemplateHop) []TunnelTemplateHop {
	out := make([]TunnelTemplateHop, len(hops))
	for i, hop := range hops {
		members := hop.EffectiveMembers()
		copied := make([]TunnelHopMember, len(members))
		for j, m := range members {
			copied[j] = TunnelHopMember{ServerID: m.ServerID, Priority: j, Weight: m.Weight, ConnectHost: m.ConnectHost}
			if copied[j].Weight <= 0 {
				copied[j].Weight = 1
			}
		}
		out[len(hops)-1-i] = TunnelTemplateHop{
			Position: len(hops) - 1 - i,
			Strategy: hop.EffectiveStrategy(),
			Members:  copied,
		}
	}
	return out
}

func hopsMirror(a, b []TunnelTemplateHop) bool {
	if len(a) < 2 || len(a) != len(b) {
		return false
	}
	for i := range a {
		am := a[i].EffectiveMembers()
		bm := b[len(b)-1-i].EffectiveMembers()
		if len(am) != len(bm) {
			return false
		}
		ids := map[int64]int{}
		for _, m := range am {
			ids[m.ServerID]++
		}
		for _, m := range bm {
			ids[m.ServerID]--
			if ids[m.ServerID] < 0 {
				return false
			}
		}
	}
	return true
}

// findReversePartner locates the same-name mirrored template, if any.
func (r *TrafficRepository) findReversePartner(ctx context.Context, primary *TunnelTemplate) (*TunnelTemplate, error) {
	all, err := r.ListTunnelTemplates(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		c := &all[i]
		if c.ID == primary.ID {
			continue
		}
		if strings.TrimSpace(c.Name) == strings.TrimSpace(primary.Name) && hopsMirror(primary.Hops, c.Hops) {
			return c, nil
		}
	}
	return nil, nil
}

// SwitchTunnelTemplateDirection toggles a template between single and
// bidirectional. Bidirectional creates (or returns) the mirrored partner
// template; single deletes the partner, refusing when it still carries
// forwards, grants, or package references. A single-hop template can only
// be single-directional.
func (r *TrafficRepository) SwitchTunnelTemplateDirection(ctx context.Context, publicID, direction, partnerPublicID, actor string) (*TunnelTemplate, *TunnelTemplate, error) {
	if err := forwardingInitialized(r); err != nil {
		return nil, nil, err
	}
	primary, err := r.GetTunnelTemplate(ctx, publicID)
	if err != nil {
		return nil, nil, err
	}
	switch direction {
	case TunnelDirectionBidirectional:
		if len(primary.Hops) < 2 {
			return nil, nil, fmt.Errorf("%w: 单体隧道（只有 1 台服务器）只能单向", ErrForwardingInvalid)
		}
		if partner, err := r.findReversePartner(ctx, primary); err != nil {
			return nil, nil, err
		} else if partner != nil {
			return primary, partner, nil
		}
		reverse := *primary
		reverse.ID = 0
		reverse.PublicID = ""
		reverse.Hops = mirrorHops(primary.Hops)
		reverse.CreatedBy = actor
		partner, err := r.createTunnelTemplatePreservingFlags(ctx, reverse)
		if err != nil {
			return nil, nil, err
		}
		return primary, partner, nil
	case TunnelDirectionSingle:
		var partner *TunnelTemplate
		if strings.TrimSpace(partnerPublicID) != "" {
			partner, err = r.GetTunnelTemplate(ctx, partnerPublicID)
			if err != nil {
				return nil, nil, err
			}
			if partner.ID == primary.ID {
				return nil, nil, fmt.Errorf("%w: 反向模板不能是自身", ErrForwardingInvalid)
			}
		} else {
			partner, err = r.findReversePartner(ctx, primary)
			if err != nil {
				return nil, nil, err
			}
		}
		if partner == nil {
			return primary, nil, nil
		}
		if err := r.deletePartnerTemplate(ctx, partner, actor); err != nil {
			return nil, nil, err
		}
		return primary, nil, nil
	default:
		return nil, nil, fmt.Errorf("%w: direction must be single or bidirectional", ErrForwardingInvalid)
	}
}

func (r *TrafficRepository) createTunnelTemplatePreservingFlags(ctx context.Context, t TunnelTemplate) (*TunnelTemplate, error) {
	if err := normalizeTemplate(&t); err != nil {
		return nil, err
	}
	t.PublicID = forwardingID("tun_")
	t.CreatedBy = strings.TrimSpace(t.CreatedBy)
	if t.CreatedBy == "" {
		return nil, ErrForwardingInvalid
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := validateTunnelServersTx(ctx, tx, t.Hops); err != nil {
		return nil, err
	}
	managed, custom := 0, 0
	if t.AllowManagedTarget {
		managed = 1
	}
	if t.AllowCustomPublicTarget {
		custom = 1
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO tunnel_templates(public_id,name,description,state,network,billing_mode,traffic_multiplier_milli,max_total_forwards,allow_managed_target,allow_custom_public_target,port_range_start,port_range_end,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.PublicID, t.Name, t.Description, t.State, t.Network, t.BillingMode, t.TrafficMultiplierMilli, t.MaxTotalForwards, managed, custom, t.PortRangeStart, t.PortRangeEnd, t.CreatedBy)
	if err != nil {
		return nil, fmt.Errorf("create reverse tunnel template: %w", err)
	}
	t.ID, _ = res.LastInsertId()
	if err := insertTunnelHopRowsTx(ctx, tx, t.ID, t.Hops); err != nil {
		return nil, fmt.Errorf("create reverse tunnel hop: %w", err)
	}
	if err := insertForwardAudit(ctx, tx, t.CreatedBy, "create_reverse", "tunnel_template", t.ID, "", ""); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetTunnelTemplate(ctx, t.PublicID)
}

func (r *TrafficRepository) deletePartnerTemplate(ctx context.Context, partner *TunnelTemplate, actor string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var forwards int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id IN(SELECT id FROM user_tunnel_grants WHERE tunnel_id=?) AND desired_state!='deleted'`, partner.ID).Scan(&forwards); err != nil {
		return err
	}
	if forwards > 0 {
		return fmt.Errorf("%w: 反向隧道仍有 %d 条转发，请先删除反向转发再切换为单向", ErrForwardingConflict, forwards)
	}
	var grants int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_tunnel_grants WHERE tunnel_id=?`, partner.ID).Scan(&grants); err != nil {
		return err
	}
	if grants > 0 {
		return fmt.Errorf("%w: 反向隧道仍有 %d 份授权，请先撤销反向授权再切换为单向", ErrForwardingConflict, grants)
	}
	var packageRefs int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM packages
WHERE EXISTS(SELECT 1 FROM json_each(COALESCE(forwarding_grants, '[]')) entry
WHERE CAST(json_extract(entry.value, '$.tunnel_id') AS INTEGER)=?)`, partner.ID).Scan(&packageRefs); err != nil {
		return err
	}
	if packageRefs > 0 {
		return fmt.Errorf("%w: 反向隧道仍被 %d 个套餐引用，请先调整套餐再切换为单向", ErrForwardingConflict, packageRefs)
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tunnel_template_hops WHERE tunnel_id=?`, partner.ID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tunnel_templates WHERE id=?`, partner.ID); err != nil {
		return err
	}
	_ = insertForwardAudit(ctx, tx, actor, "delete_reverse", "tunnel_template", partner.ID, "", "")
	return tx.Commit()
}
