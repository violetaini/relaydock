package handler

import (
	"errors"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

type homeUserEntry struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	Detail   string `json:"detail,omitempty"`
	Used     int64  `json:"used,omitempty"`
}

type adminHomeUsers struct {
	Online           *int                       `json:"online"`
	ReportingServers int                        `json:"reporting_servers"`
	Attention        map[string][]homeUserEntry `json:"attention"`
	TopUsage         []homeUserEntry            `json:"top_usage"`
}

func (home *adminHomeUsers) collect(item managementUser, upcoming, expired *managementExpiry, due, exhausted bool, syncIssue string) {
	name := item.Nickname
	if name == "" {
		name = item.Username
	}
	add := func(kind, detail string) {
		if len(home.Attention[kind]) < 3 {
			home.Attention[kind] = append(home.Attention[kind], homeUserEntry{Username: item.Username, Name: name, Detail: detail})
		}
	}
	if expired != nil {
		add("renewal", expired.Name+" · 已到期")
	} else if due {
		add("renewal", upcoming.Name+" · "+upcoming.At.Format("01/02")+" 到期")
	}
	if exhausted {
		add("exhausted", item.QuotaNotice.Name)
	}
	if syncIssue != "" {
		add("sync_issues", syncIssue)
	}
	if item.TrafficUsed > 0 {
		home.TopUsage = append(home.TopUsage, homeUserEntry{Username: item.Username, Name: name, Used: item.TrafficUsed})
	}
}

func (home *adminHomeUsers) finish(users map[string]storage.User, now time.Time) {
	sort.Slice(home.TopUsage, func(i, j int) bool {
		if home.TopUsage[i].Used == home.TopUsage[j].Used {
			return home.TopUsage[i].Username < home.TopUsage[j].Username
		}
		return home.TopUsage[i].Used > home.TopUsage[j].Used
	})
	if len(home.TopUsage) > 5 {
		home.TopUsage = home.TopUsage[:5]
	}
	home.Online, home.ReportingServers = homeUserActivity(users, now)
}

func homeUserActivity(users map[string]storage.User, now time.Time) (*int, int) {
	active := make(map[string]bool)
	reporting := 0
	managementConnectionReports.Range(func(_, value any) bool {
		report := value.(managementConnectionReport)
		if now.Sub(report.At) > managementConnectionMaxAge || report.At.After(now.Add(time.Second)) {
			return true
		}
		reporting++
		for key, count := range report.Counts {
			if split := strings.LastIndexByte(key, '|'); split > 0 && count > 0 {
				if user, ok := users[key[:split]]; ok && user.Role == storage.RoleUser && user.IsActive && !report.At.Before(user.CreatedAt) {
					active[user.Username] = true
				}
			}
		}
		return true
	})
	if reporting > 0 {
		count := len(active)
		return &count, reporting
	}
	return nil, 0
}

type portalServiceUsage struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Used  int64  `json:"used"`
	Limit int64  `json:"limit"`
	Reset string `json:"reset,omitempty"`
}

func NewPortalOverviewHandler(repo *storage.TrafficRepository) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		ctx := r.Context()
		user, err := repo.GetUser(ctx, auth.UsernameFromContext(ctx))
		if err != nil || user.Role != storage.RoleUser {
			writeBadRequest(w, "无法读取当前用户的服务")
			return
		}
		resources, err := userManagementUsage(ctx, repo, user)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, errors.New("暂时无法读取服务用量"))
			return
		}
		resources, layers, err := managementPackageQuota(ctx, repo, user, resources)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, errors.New("暂时无法读取额度"))
			return
		}
		now := time.Now()
		if len(layers) == 0 {
			individual := managementQuotaLayer{Key: "resource", Title: "单独授权", Items: []managementQuotaItem{}}
			for _, resource := range resources {
				if resource.Limit > 0 {
					individual.Items = append(individual.Items, managementQuotaItem{Kind: resource.Kind, ID: resource.ID, Name: resource.Name, Used: resource.Used, Limit: resource.Limit, Reset: resource.Reset})
				}
			}
			individual.Total = len(individual.Items)
			if individual.Total > 0 {
				layers = append(layers, individual)
			}
		}
		status := "unassigned"
		ready, limited, expired, pending := 0, 0, 0, 0
		counts := map[string]int{}
		type resourceKey struct {
			kind string
			id   int64
		}
		seen := map[resourceKey]bool{}
		for _, entry := range resources {
			if entry.Kind == "package" {
				continue
			}
			key := resourceKey{entry.Kind, entry.ID}
			if seen[key] {
				continue
			}
			seen[key] = true
			switch {
			case entry.State == "expired" || entry.ExpiresAt != nil && !entry.ExpiresAt.After(now):
				expired++
			case entry.State == "over_limit" || entry.State == "quota_exceeded" || entry.Limit > 0 && entry.Used >= entry.Limit:
				limited++
			case entry.ProvisionError || entry.ServerOffline:
				pending++
			case entry.State == "active" || entry.State == "authorized":
				ready++
				counts[entry.Kind]++
			default:
				pending++
			}
		}
		switch {
		case !user.IsActive:
			status = "paused"
		case ready > 0 && limited+expired+pending > 0:
			status = "partial"
		case ready > 0:
			status = "active"
		case limited > 0:
			status = "limited"
		case expired > 0 || user.PackageEndDate != nil && !user.PackageEndDate.After(now):
			status = "expired"
		case pending > 0 || user.PackageID > 0:
			status = "pending"
		}
		overview := buildManagementOverview(user, 0, resources, now, layers...)
		if status == "unassigned" {
			if previous, err := repo.ListExpiredManagementPackages(ctx); err == nil {
				if item, exists := previous[user.Username]; exists {
					status = "expired"
					overview.Expiry = &managementExpiry{Kind: "package", ID: item.ID, At: item.At, Days: int(math.Ceil(now.Sub(item.At).Hours() / 24)), Expired: true}
					if pkg, err := repo.GetPackage(ctx, item.ID); err == nil && pkg != nil {
						overview.Expiry.Name = pkg.Name
					}
				}
			}
		}
		top := make([]portalServiceUsage, 0, len(overview.TopUsage))
		for _, item := range overview.TopUsage {
			top = append(top, portalServiceUsage{ID: item.ID, Kind: item.Kind, Name: item.Name, Used: item.Used, Limit: item.Limit, Reset: item.Reset})
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"status": status, "available": counts, "expiry": overview.Expiry, "quota_layers": layers, "usage": top})
	})
}
