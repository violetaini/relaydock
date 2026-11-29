package handler

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

const userOperationEntity = "user_management_operation"

type managementRenewalTarget struct {
	Username string    `json:"username"`
	Kind     string    `json:"kind"`
	ID       int64     `json:"id"`
	Name     string    `json:"name"`
	Before   time.Time `json:"before"`
	After    time.Time `json:"after"`
	Reopen   bool      `json:"reopen,omitempty"`
}

type managementRenewalRequest struct {
	Days      int                     `json:"days"`
	Usernames []string                `json:"usernames"`
	Preview   bool                    `json:"preview"`
	AsOf      time.Time               `json:"as_of"`
	Target    managementRenewalTarget `json:"target"`
}

func renewalTarget(username, kind string, id int64, name string, before, now time.Time, days int) managementRenewalTarget {
	return managementRenewalTarget{Username: username, Kind: kind, ID: id, Name: name, Before: before, After: renewalEnd(before, now, days)}
}

func renewalEnd(before, now time.Time, days int) time.Time {
	if before.Before(now) {
		before = now
	}
	return before.In(time.Local).AddDate(0, 0, days)
}

func (h *ServiceAuthorizationHandler) renewalCandidates(ctx context.Context, u storage.User, history storage.ExpiredManagementPackage, now time.Time, days int) ([]managementRenewalTarget, error) {
	if u.Role != storage.RoleUser || storage.IsReservedUsername(u.Username) {
		return nil, errors.New("仅限普通用户")
	}
	if u.PackageID > 0 && u.PackageEndDate != nil {
		pkg, err := h.repo.GetPackage(ctx, u.PackageID)
		if err != nil {
			return nil, err
		}
		return []managementRenewalTarget{renewalTarget(u.Username, "package", pkg.ID, pkg.Name, *u.PackageEndDate, now, days)}, nil
	}
	if u.AuthorizationMode != storage.AuthorizationModeCustom {
		return nil, nil
	}
	custom, err := h.captureCustomSnapshot(ctx, u.Username)
	if err != nil {
		return nil, err
	}
	if history.ID > 0 && len(custom.fixed)+len(custom.servers)+len(custom.forwarding) == 0 {
		pkg, err := h.repo.GetPackage(ctx, history.ID)
		if err != nil {
			return nil, err
		}
		item := renewalTarget(u.Username, "package", pkg.ID, pkg.Name, history.At, now, days)
		item.Reopen = true
		return []managementRenewalTarget{item}, nil
	}
	var rows []managementRenewalTarget
	for _, item := range custom.fixed {
		if item.ExpiresAt == nil {
			continue
		}
		node, err := h.repo.GetNodeByID(ctx, item.NodeID)
		if err != nil {
			return nil, err
		}
		rows = append(rows, renewalTarget(u.Username, "node", item.NodeID, node.NodeName, *item.ExpiresAt, now, days))
	}
	for _, item := range custom.servers {
		if item.ExpiresAt == nil {
			continue
		}
		server, err := h.repo.GetRemoteServer(ctx, item.ServerID)
		if err != nil {
			return nil, err
		}
		rows = append(rows, renewalTarget(u.Username, "server", item.ServerID, server.Name, *item.ExpiresAt, now, days))
	}
	for _, item := range custom.forwarding {
		if item.ExpiresAt == nil {
			continue
		}
		tunnel, err := h.repo.GetTunnelTemplateByID(ctx, item.TunnelID)
		if err != nil {
			return nil, err
		}
		rows = append(rows, renewalTarget(u.Username, "forwarding", item.TunnelID, tunnel.Name, *item.ExpiresAt, now, days))
	}
	return rows, nil
}

func (h *ServiceAuthorizationHandler) HandleManagementRenewal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req managementRenewalRequest
	if decodeServiceAuthorizationJSON(w, r, &req) != nil {
		return
	}
	if req.Days < 1 || req.Days > 3650 {
		writeBadRequest(w, "延长天数必须在 1–3650 之间")
		return
	}
	ctx := r.Context()
	now := time.Now().Truncate(time.Second)
	if req.Preview {
		if len(req.Usernames) < 1 || len(req.Usernames) > 200 {
			writeBadRequest(w, "每次选择 1–200 位用户")
			return
		}
		history, err := h.repo.ListExpiredManagementPackages(ctx)
		if err != nil {
			writeError(w, 500, err)
			return
		}
		targets := []managementRenewalTarget{}
		skipped := []string{}
		seen := map[string]bool{}
		for _, name := range req.Usernames {
			if seen[name] {
				continue
			}
			seen[name] = true
			u, err := h.repo.GetUser(ctx, name)
			if err != nil || u.Role != storage.RoleUser || storage.IsReservedUsername(name) {
				skipped = append(skipped, name)
				continue
			}
			rows, err := h.renewalCandidates(ctx, u, history[name], now, req.Days)
			if err != nil {
				writeError(w, 500, err)
				return
			}
			if len(rows) == 0 {
				skipped = append(skipped, name)
			}
			targets = append(targets, rows...)
		}
		writeJSON(w, 200, map[string]any{"as_of": now, "targets": targets, "skipped": skipped})
		return
	}
	target := req.Target
	if target.Username == "" || target.ID <= 0 || req.AsOf.Before(now.Add(-30*time.Minute)) || req.AsOf.After(now.Add(time.Minute)) {
		writeBadRequest(w, "续期预览已失效，请重新预览")
		return
	}
	var updated *managementRenewalTarget
	var warnings []string
	packageIDs := []int64{}
	if target.Kind == "package" {
		packageIDs = append(packageIDs, target.ID)
	}
	err := withStableUserPackageAuthorizationLease(ctx, h.repo, target.Username, packageIDs, func(leased context.Context, u storage.User) error {
		history := storage.ExpiredManagementPackage{}
		if target.Reopen {
			all, err := h.repo.ListExpiredManagementPackages(leased)
			if err != nil {
				return err
			}
			history = all[u.Username]
		}
		rows, err := h.renewalCandidates(leased, u, history, req.AsOf, req.Days)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.Kind != target.Kind || row.ID != target.ID || !row.Before.Equal(target.Before) || row.Reopen != target.Reopen {
				continue
			}
			updated = &row
			if row.Kind == "package" {
				start := now
				if !row.Reopen && u.PackageStartDate != nil {
					start = *u.PackageStartDate
				}
				isReset, resetDay := u.IsReset, u.ResetDay
				if row.Reopen {
					isReset, resetDay = history.IsReset, history.ResetDay
				}
				if resetDay < 1 || resetDay > 31 {
					resetDay = min(now.Day(), 28)
				}
				h.packages.forgetReconciledPackage(u.Username)
				defer h.packages.forgetReconciledPackage(u.Username)
				warnings, err = h.packages.assignAndProvisionLocked(storage.WithManagementPackageRenewal(leased), u.Username, row.ID, start, row.After, isReset, resetDay)
				return err
			}
			snapshot, err := h.captureCustomSnapshot(leased, u.Username)
			if err != nil {
				return err
			}
			custom := customRequestFromSnapshot(snapshot)
			switch row.Kind {
			case "node":
				for i, grant := range *custom.FixedNodeGrants {
					if grant.NodeID == row.ID {
						(*custom.FixedNodeGrants)[i].ExpiresAt = &row.After
					}
				}
			case "server":
				for i, grant := range *custom.ServerGrants {
					if grant.ServerID == row.ID {
						(*custom.ServerGrants)[i].ExpiresAt = &row.After
					}
				}
			case "forwarding":
				for i, grant := range *custom.ForwardingGrants {
					if grant.TunnelID == row.ID {
						(*custom.ForwardingGrants)[i].ExpiresAt = &row.After
					}
				}
			}
			leased = context.WithValue(leased, managementGrantScopeKey{}, managementGrantScope{Kind: row.Kind, IDs: map[int64]bool{row.ID: true}})
			warnings, _, err = h.applyCustom(leased, u.Username, custom, managedActor(r))
			return err
		}
		return errors.New("授权已变更，请重新预览")
	})
	outcome := "completed"
	if len(warnings) > 0 {
		outcome = "pending"
	}
	if err != nil {
		outcome = "failed"
	}
	recordUserManagementOperation(r, h.repo, target.Username, "renew", outcome, target.Kind, target.ID)
	if err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "target": updated, "warnings": warnings})
}

func recordUserManagementOperation(r *http.Request, repo *storage.TrafficRepository, username, action, outcome, kind string, resourceID int64) {
	batch, _, _ := strings.Cut(r.Header.Get("Idempotency-Key"), ":")
	if len(batch) > 64 || strings.ContainsAny(batch, " \r\n\t") {
		batch = ""
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := repo.AppendManagedAccessAudit(ctx, storage.ManagedAccessAudit{
		Actor: managedActor(r), Action: action, EntityType: userOperationEntity, EntityID: resourceID, Username: username,
		Details: map[string]any{"outcome": outcome, "resource_kind": kind, "batch_id": batch},
	}); err != nil {
		log.Printf("user management operation audit failed: %v", err)
	}
}

func NewUserManagementOperationsHandler(repo *storage.TrafficRepository) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		rows, err := repo.ListManagedAccessAudit(r.Context(), "", userOperationEntity, 0, 500)
		if err != nil {
			writeError(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{"items": rows})
	})
}
