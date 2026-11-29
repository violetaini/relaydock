package handler

import (
	"context"
	"math"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

type managementDashboard struct {
	Due        int                                `json:"due"`
	Renewal    int                                `json:"renewal"`
	Restricted int                                `json:"restricted"`
	SyncIssues int                                `json:"sync_issues"`
	Expired    int                                `json:"expired"`
	Quota      int                                `json:"quota"`
	Exhausted  int                                `json:"exhausted"`
	Unassigned int                                `json:"unassigned"`
	New        int                                `json:"new"`
	Today      string                             `json:"today"`
	Traffic    []storage.UserManagementTrafficDay `json:"traffic"`
}

type managementQuotaNotice struct {
	Name      string `json:"name"`
	Exhausted bool   `json:"exhausted"`
}

func managementExpiryDates(user storage.User, pkg *storage.Package, resources []storage.UserManagementResource, now time.Time) (upcoming, expired *managementExpiry) {
	add := func(kind string, id int64, name string, at *time.Time) {
		if at == nil || at.IsZero() {
			return
		}
		past := !at.After(now)
		days := int(math.Ceil(math.Abs(at.Sub(now).Hours()) / 24))
		item := &managementExpiry{Kind: kind, ID: id, Name: name, At: *at, Days: days, Expired: past}
		if past && (expired == nil || at.After(expired.At)) {
			expired = item
		}
		if !past && (upcoming == nil || at.Before(upcoming.At)) {
			upcoming = item
		}
	}
	if pkg != nil {
		add("package", pkg.ID, pkg.Name, user.PackageEndDate)
	}
	for _, item := range resources {
		// Nodes selected via a server inherit its expiry. Prefer the owning
		// entitlement in the list, just as the detail overview does.
		if item.Kind == "node" && item.Source == "server" {
			continue
		}
		add(item.Kind, item.ID, item.Name, item.ExpiresAt)
	}
	return upcoming, expired
}

func managementMayHaveQuota(user storage.User, pkg *storage.Package, resources []storage.UserManagementResource) bool {
	if pkg != nil {
		if pkg.TrafficLimitBytes > 0 || pkg.NodeModuleTrafficLimitBytes > 0 || pkg.ServerModuleTrafficLimitBytes > 0 ||
			pkg.ForwardingModuleTrafficLimitBytes > 0 || pkg.SubscribeModuleTrafficLimitBytes > 0 {
			return true
		}
		for _, gb := range pkg.SubscribeTrafficLimits {
			if gb > 0 {
				return true
			}
		}
	}
	for _, item := range resources {
		if item.Limit > 0 {
			return true
		}
		if item.Kind == "node" {
			if gb, _ := nodeTrafficLimitGB(&user, pkg, item.ID); gb > 0 {
				return true
			}
		}
	}
	return false
}

func loadManagementQuotaSummary(ctx context.Context, repo *storage.TrafficRepository, user storage.User, pkg *storage.Package, nodes []storage.Node, servers []storage.RemoteServer) (*managementQuotaItem, *managementQuotaNotice, error) {
	resources, err := userManagementUsageWithInventory(ctx, repo, user, nodes, servers, pkg)
	if err != nil {
		return nil, nil, err
	}
	resources, layers, err := managementPackageQuota(ctx, repo, user, resources)
	if err != nil {
		return nil, nil, err
	}
	var tightest *managementQuotaItem
	var notice *managementQuotaNotice
	var highest float64
	consider := func(item managementQuotaItem) {
		if item.Limit <= 0 {
			return
		}
		ratio := float64(item.Used) / float64(item.Limit)
		if tightest != nil && ratio <= highest {
			return
		}
		highest = ratio
		copy := item
		tightest = &copy
		if ratio >= 0.8 {
			notice = &managementQuotaNotice{Name: item.Name, Exhausted: trafficLimitExceeded(item.Used, item.Limit)}
		}
	}
	for _, layer := range layers {
		for _, item := range layer.Items {
			if layer.Key != "resource" {
				consider(item)
			}
		}
	}
	for _, item := range resources {
		consider(managementQuotaItem{Kind: item.Kind, ID: item.ID, Name: item.Name, Used: item.Used, Limit: item.Limit})
	}
	return tightest, notice, nil
}
