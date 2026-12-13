package handler

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

// connCountsByServer stores each server's latest reported group->active connection counts with report timestamps.
var connCountsByServer sync.Map // serverID(int64) -> managementConnectionReport

func recordServerConnCounts(serverID int64, counts map[string]int64, now time.Time) {
	recordManagementConnections(serverID, counts, now)
	if serverID <= 0 {
		return
	}
	if counts == nil {
		connCountsByServer.Delete(serverID)
		return
	}
	copied := make(map[string]int64, len(counts))
	for key, value := range counts {
		if value < 0 {
			connCountsByServer.Delete(serverID)
			return
		}
		copied[key] = value
	}
	connCountsByServer.Store(serverID, managementConnectionReport{At: now.UTC(), Counts: copied})
}

func clearServerConnCounts(serverID int64) {
	if serverID <= 0 {
		return
	}
	connCountsByServer.Delete(serverID)
	managementConnectionReports.Delete(serverID)
}

// AggregateUserConnCountsWithRepo aggregates active per-user connection counts across servers,
// skipping expired server reports and resolving fallback raw-email keys through billing attribution.
func AggregateUserConnCountsWithRepo(ctx context.Context, repo *storage.TrafficRepository) map[string]int64 {
	return aggregateUserConnCountsAt(ctx, repo, time.Now().UTC())
}

func aggregateUserConnCountsAt(ctx context.Context, repo *storage.TrafficRepository, now time.Time) map[string]int64 {
	out := make(map[string]int64)
	connCountsByServer.Range(func(key, value interface{}) bool {
		serverID, _ := key.(int64)
		var counts map[string]int64
		switch report := value.(type) {
		case managementConnectionReport:
			if now.Sub(report.At) > managementConnectionMaxAge || report.At.After(now.Add(time.Second)) {
				return true
			}
			counts = report.Counts
		case map[string]int64:
			counts = report
		default:
			return true
		}

		var unresolved map[string]int64
		for group, n := range counts {
			if n <= 0 || strings.HasPrefix(group, "wireguard-probe|") {
				continue
			}
			if strings.HasPrefix(group, "email|") {
				rawEmail := strings.TrimSpace(group[len("email|"):])
				if rawEmail != "" {
					if unresolved == nil {
						unresolved = make(map[string]int64)
					}
					unresolved[rawEmail] += n
				}
				continue
			}
			if i := strings.LastIndex(group, "|"); i > 0 {
				out[group[:i]] += n
				continue
			}
			if rawEmail := strings.TrimSpace(group); rawEmail != "" {
				if unresolved == nil {
					unresolved = make(map[string]int64)
				}
				unresolved[rawEmail] += n
			}
		}

		if len(unresolved) > 0 {
			resolveUnresolvedConnEmails(ctx, repo, serverID, unresolved, out)
		}
		return true
	})
	return out
}

func resolveUnresolvedConnEmails(ctx context.Context, repo *storage.TrafficRepository, serverID int64, unresolved, out map[string]int64) {
	emails := make([]string, 0, len(unresolved))
	for email := range unresolved {
		emails = append(emails, email)
	}
	var resolved map[string]storage.UserTrafficBilling
	if repo != nil && serverID > 0 {
		resolved, _ = repo.ResolveUserTrafficBilling(ctx, serverID, emails)
	}
	for email, n := range unresolved {
		if strings.HasPrefix(email, "_arcway_wireguard_probe_") {
			continue
		}
		username := ""
		if resolved != nil {
			username = resolved[email].Username
		} else if !strings.HasPrefix(email, "_admin__") {
			if i := strings.Index(email, "__"); i > 0 {
				username = email[:i]
			} else {
				username = email
			}
		}
		if username != "" {
			out[username] += n
		}
	}
}
