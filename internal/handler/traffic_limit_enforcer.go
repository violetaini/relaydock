package handler

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

type TrafficLimitEnforcer struct {
	repo           *storage.TrafficRepository
	remoteManage   *RemoteManageHandler
	pusher         *LimiterConfigPusher
	nodeQuotaMu    sync.Mutex
	nodeQuotaState map[string]string
}

func NewTrafficLimitEnforcer(repo *storage.TrafficRepository, remoteManage *RemoteManageHandler, pusher *LimiterConfigPusher) *TrafficLimitEnforcer {
	return &TrafficLimitEnforcer{repo: repo, remoteManage: remoteManage, pusher: pusher, nodeQuotaState: make(map[string]string)}
}

func nodeQuotaState(user *storage.User, pkg *storage.Package, usage map[int64]int64, pkgQuota PackageQuotaState) string {
	limits := effectiveNodeTrafficLimits(user, pkg)
	if len(limits) == 0 && !pkgQuota.PackageOver && !pkgQuota.NodeModuleOver &&
		!pkgQuota.SubscribeModuleOver && !pkgQuota.ServerModuleOver && !pkgQuota.ForwardingModuleOver &&
		len(pkgQuota.SubscribeNodeDenied) == 0 {
		return ""
	}
	ids := make([]int64, 0, len(limits))
	for nodeID := range limits {
		ids = append(ids, nodeID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var state strings.Builder
	if pkgQuota.PackageOver {
		state.WriteString("pkg:1;")
	}
	if pkgQuota.NodeModuleOver {
		state.WriteString("module:1;")
	}
	if pkgQuota.SubscribeModuleOver {
		state.WriteString("submodule:1;")
	}
	if pkgQuota.ServerModuleOver {
		state.WriteString("srvmodule:1;")
	}
	if pkgQuota.ForwardingModuleOver {
		state.WriteString("fwdmodule:1;")
	}
	if len(pkgQuota.SubscribeNodeDenied) > 0 {
		subDeniedIDs := make([]int64, 0, len(pkgQuota.SubscribeNodeDenied))
		for nodeID, denied := range pkgQuota.SubscribeNodeDenied {
			if denied {
				subDeniedIDs = append(subDeniedIDs, nodeID)
			}
		}
		sort.Slice(subDeniedIDs, func(i, j int) bool { return subDeniedIDs[i] < subDeniedIDs[j] })
		for _, nodeID := range subDeniedIDs {
			state.WriteString("subnode:")
			state.WriteString(strconv.FormatInt(nodeID, 10))
			state.WriteByte(';')
		}
	}
	for _, nodeID := range ids {
		state.WriteString(strconv.FormatInt(nodeID, 10))
		state.WriteByte(':')
		if userNodeTrafficExceeded(user, pkg, usage, nodeID) {
			state.WriteByte('1')
		} else {
			state.WriteByte('0')
		}
		state.WriteByte(';')
	}
	return state.String()
}

func (e *TrafficLimitEnforcer) refreshNodeQuotas(ctx context.Context, user storage.User, pkg *storage.Package) {
	if e == nil || e.pusher == nil {
		return
	}
	pkgQuota, quotaErr := evaluatePackageQuotaState(ctx, e.repo, &user, pkg)
	if quotaErr != nil {
		log.Printf("[TrafficLimitEnforcer] Failed to evaluate package quota for %s: %v", user.Username, quotaErr)
		return
	}
	limits := effectiveNodeTrafficLimits(&user, pkg)
	hasSubQuota := pkgQuota.SubscribeModuleLimitBytes > 0 || (pkg != nil && hasNonZeroLimit(pkg.SubscribeTrafficLimits))
	hasQuota := len(limits) > 0 || pkgQuota.PackageLimitBytes > 0 || pkgQuota.NodeModuleLimitBytes > 0 ||
		hasSubQuota || pkgQuota.ServerModuleLimitBytes > 0 || pkgQuota.ForwardingModuleLimitBytes > 0
	usage := map[int64]int64{}
	if len(limits) > 0 {
		nodeIDs := make([]int64, 0, len(limits))
		for nodeID := range limits {
			nodeIDs = append(nodeIDs, nodeID)
		}
		var err error
		usage, err = e.repo.GetUserNodeTraffic(ctx, user.Username, nodeIDs, pkg)
		if err != nil {
			log.Printf("[TrafficLimitEnforcer] Failed to read node quota usage for %s: %v", user.Username, err)
			return
		}
	}
	state := nodeQuotaState(&user, pkg, usage, pkgQuota)
	e.nodeQuotaMu.Lock()
	previous, seen := e.nodeQuotaState[user.Username]
	e.nodeQuotaMu.Unlock()
	// A package that never had a fixed-node quota needs no initial policy push.
	// Keep the empty transition only when it clears a previously published deny.
	if !hasQuota && (!seen || previous == "") {
		return
	}
	if seen && previous == state {
		return
	}
	if err := e.pusher.PushToAllServersForUserChecked(ctx, user.Username); err != nil {
		log.Printf("[TrafficLimitEnforcer] Failed to publish node quota state for %s: %v", user.Username, err)
		return
	}
	e.nodeQuotaMu.Lock()
	e.nodeQuotaState[user.Username] = state
	e.nodeQuotaMu.Unlock()
}

func (e *TrafficLimitEnforcer) Start(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	log.Printf("[TrafficLimitEnforcer] Starting with interval: %v", interval)
	e.CheckAll(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.CheckAll(ctx)
		}
	}
}

// shouldResetNaturalPeriod checks the boundary of the current natural month,
// quarter, or year. Quarterly boundaries start in January/April/July/October;
// yearly boundaries start in January. A day beyond the boundary month's length
// is clamped to its final day.
func shouldResetNaturalPeriod(now time.Time, isReset bool, resetDay int, period string, lastResetAt *time.Time) bool {
	if !isReset || resetDay <= 0 || resetDay > 31 {
		return false
	}
	period, err := storage.NormalizeNodeTrafficResetPeriod(period)
	if err != nil {
		return false
	}
	boundaryMonth := now.Month()
	switch period {
	case storage.NodeTrafficResetQuarterly:
		boundaryMonth = time.Month(((int(now.Month())-1)/3)*3 + 1)
	case storage.NodeTrafficResetYearly:
		boundaryMonth = time.January
	}
	lastDayOfMonth := time.Date(now.Year(), boundaryMonth+1, 0, 0, 0, 0, 0, now.Location()).Day()
	effectiveDay := resetDay
	if effectiveDay > lastDayOfMonth {
		effectiveDay = lastDayOfMonth
	}
	boundary := time.Date(now.Year(), boundaryMonth, effectiveDay, 0, 0, 0, 0, now.Location())
	if now.Before(boundary) {
		return false
	}
	if lastResetAt == nil {
		return true
	}
	last := lastResetAt.In(now.Location())
	samePeriod := last.Year() == now.Year()
	switch period {
	case storage.NodeTrafficResetMonthly:
		samePeriod = samePeriod && last.Month() == now.Month()
	case storage.NodeTrafficResetQuarterly:
		samePeriod = samePeriod && (int(last.Month())-1)/3 == (int(now.Month())-1)/3
	}
	return !samePeriod
}

func shouldResetThisMonth(now time.Time, isReset bool, resetDay int, lastResetAt *time.Time) bool {
	if !isReset || resetDay <= 0 || resetDay > 31 {
		return false
	}
	lastDayOfMonth := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, now.Location()).Day()
	effectiveDay := resetDay
	if effectiveDay > lastDayOfMonth {
		effectiveDay = lastDayOfMonth
	}
	if now.Day() < effectiveDay {
		return false
	}
	return lastResetAt == nil || lastResetAt.Year() != now.Year() || lastResetAt.Month() != now.Month()
}

func (e *TrafficLimitEnforcer) CheckAll(ctx context.Context) {
	users, err := e.repo.ListUsersWithPackage(ctx)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] Failed to list users: %v", err)
		return
	}
	billableTraffic, err := e.repo.ListUserBillableTraffic(ctx)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] Failed to list billable traffic: %v", err)
		return
	}

	pkgCache := make(map[int64]*storage.Package)
	now := time.Now()

	for _, user := range users {
		// 套餐到期检查：到期后移除入站并清除套餐绑定
		if user.PackageEndDate != nil && now.After(*user.PackageEndDate) {
			expired := false
			expiredPackageID := int64(0)
			expiredAt := time.Time{}
			cleanupErr := withStableUserPackageAuthorizationLease(ctx, e.repo, user.Username, []int64{user.PackageID}, func(leasedCtx context.Context, latest storage.User) error {
				if latest.AuthorizationMode != storage.AuthorizationModePackage || latest.PackageID <= 0 ||
					latest.PackageEndDate == nil || now.Before(*latest.PackageEndDate) {
					return nil
				}
				expired = true
				expiredPackageID = latest.PackageID
				expiredAt = *latest.PackageEndDate
				// User-owned routed children are suspended before the package row is
				// cleared. A remote failure therefore leaves the expired assignment in
				// place as durable retry authority for the next enforcer pass.
				if err := suspendUserPrivateRouted(leasedCtx, e.remoteManage, e.repo, e.pusher, latest.Username); err != nil {
					return fmt.Errorf("suspend private routed access: %w", err)
				}
				if err := unbindUserPackageLocked(storage.WithManagementPackageExpiry(leasedCtx), e.repo, e.remoteManage, e.pusher, latest.Username, true); err != nil {
					return err
				}
				return nil
			})
			if cleanupErr != nil && !expired {
				log.Printf("[TrafficLimitEnforcer] User %s expiry state could not be revalidated: %v", user.Username, cleanupErr)
				continue
			}
			if !expired {
				continue
			}
			log.Printf("[TrafficLimitEnforcer] User %s package expired at %s, removing from inbounds and clearing package",
				user.Username, expiredAt.Format("2006-01-02"))
			if cleanupErr != nil {
				// Keep the expired package assignment as retry authority whenever a
				// remote revoke or child cleanup is incomplete.
				log.Printf("[TrafficLimitEnforcer] User %s expiry cleanup incomplete, retained for retry: %v", user.Username, cleanupErr)
				continue
			}
			// 套餐过期 tg 通知 — 用户的当前 package_id 在 RemovePackageFromUser 之前的快照里
			pkgName := ""
			if p, perr := e.repo.GetPackage(ctx, expiredPackageID); perr == nil && p != nil {
				pkgName = p.Name
			}
			SendPackageExpiredNotification(ctx, user.Username, pkgName)
			// 套餐过期跟 user delete 一样,需要通知所有 agent limiter 同步移除该用户
			// 否则 agent 内存里的 limiter UserInfo 还有这个用户,旧 IP 复用时仍能匹配 bucket。
			if e.pusher != nil {
				go e.pusher.PushToAllServersForUser(context.Background(), user.Username)
			}
			continue
		}

		pkg, ok := pkgCache[user.PackageID]
		if !ok {
			p, err := e.repo.GetPackage(ctx, user.PackageID)
			if err != nil {
				log.Printf("[TrafficLimitEnforcer] Failed to get package %d: %v", user.PackageID, err)
				continue
			}
			pkg = p
			pkgCache[user.PackageID] = pkg
		}

		// 自愈:is_reset=true 但 reset_day 非法(历史上 assign 接口不校验、套餐保存又会把它清成 0)。
		// 这类用户在 shouldResetThisMonth 第一道门就被静默挡掉,永远不会重置。补成当天(封顶 28,
		// 避开月末不存在的日期),与 TG 续期路径的兜底一致。写回 DB 后下一轮即合法,不会反复打日志。
		if user.IsReset && (user.ResetDay < 1 || user.ResetDay > 31) {
			day := now.Day()
			if day > 28 {
				day = 28
			}
			log.Printf("[TrafficLimitEnforcer] User %s has is_reset=true but invalid reset_day=%d, fixing to %d", user.Username, user.ResetDay, day)
			if err := e.repo.UpdateUserResetDay(ctx, user.Username, day); err != nil {
				log.Printf("[TrafficLimitEnforcer] Failed to fix reset_day for %s: %v", user.Username, err)
			} else {
				user.ResetDay = day
			}
		}

		// 自然周期流量自动重置 — 到周期边界的 reset_day 之后触发，延迟运行会自动补重置。
		// 触发后立刻把当前周期 uplink/downlink 归 0 + cycle_start=now,并写 last_reset_at 防止同月反复。
		// 还原"超额"标志:重置后用户应该重新有流量配额,wasOverLimit → 立即恢复入站。
		if shouldResetNaturalPeriod(now, user.IsReset, user.ResetDay, user.NodeTrafficResetPeriod, user.LastResetAt) {
			log.Printf("[TrafficLimitEnforcer] User %s %s reset (day=%d, last=%v)", user.Username, user.NodeTrafficResetPeriod, user.ResetDay, user.LastResetAt)
			if err := e.repo.ResetUserTrafficCycleAt(ctx, user.Username, now); err != nil {
				log.Printf("[TrafficLimitEnforcer] Failed to reset user %s: %v", user.Username, err)
			} else {
				billableTraffic[user.Username] = 0
				// 复用现有"恢复入站"路径:如果用户之前因超额被踢,reset 后自动放回
				wasOver, _ := e.repo.IsUserOverLimit(ctx, user.Username)
				restorePending, _ := e.repo.IsUserOverLimitRevokePending(ctx, user.Username)
				if wasOver || restorePending {
					log.Printf("[TrafficLimitEnforcer] User %s back under limit after periodic reset, restoring inbounds", user.Username)
					e.restoreOverLimitUserIfAllowed(ctx, user.Username, billableTraffic, pkgCache)
				}
				// limiter 配置在 agent 端按 user_traffic 累计算,重置归零后下次 push 自然刷新
			}
		}

		// Fixed-node traffic quotas are enforced as per-inbound denied buckets.
		// Publish only on the initial observation or an over/under transition;
		// failed Agent acknowledgements remain uncached and are retried next pass.
		e.refreshNodeQuotas(ctx, user, pkg)

		// Aggregate traffic enforcement is retired. Keep this compatibility path
		// to restore users left blocked by a legacy aggregate limit.
		limitBytes := resolveTrafficLimitBytes(&user, pkg)
		if limitBytes <= 0 {
			// Switching an already-blocked user to explicit unlimited must restore
			// access; simply continuing would leave is_over_limit stuck forever.
			wasOverLimit, _ := e.repo.IsUserOverLimit(ctx, user.Username)
			restorePending, _ := e.repo.IsUserOverLimitRevokePending(ctx, user.Username)
			if wasOverLimit || restorePending {
				e.restoreOverLimitUserIfAllowed(ctx, user.Username, billableTraffic, pkgCache)
			}
			continue
		}

		wasOverLimit, _ := e.repo.IsUserOverLimit(ctx, user.Username)
		transitionPending, pendingErr := e.repo.IsUserOverLimitRevokePending(ctx, user.Username)
		if pendingErr != nil {
			log.Printf("[TrafficLimitEnforcer] User %s over-limit transition state unavailable: %v", user.Username, pendingErr)
			continue
		}
		// Already weighted when each traffic delta was collected. Applying the
		// current package here would retroactively rewrite historical usage.
		usedWeighted := billableTraffic[user.Username]
		isOverLimit := trafficLimitExceeded(usedWeighted, limitBytes)

		// 流量 80% 预警按用户、当前限额原子去重。月度/手动重置会在同一事务清除此标记；
		// 限额变化也会产生新 claim，因此不会沿用旧套餐的预警状态。
		if !isOverLimit {
			pct := float64(usedWeighted) / float64(limitBytes) * 100
			if pct >= 80 {
				claimed, claimErr := e.repo.ClaimUserTrafficThresholdNotification(ctx, user.Username, limitBytes)
				if claimErr != nil {
					log.Printf("[TrafficLimitEnforcer] Failed to claim 80%% notification for %s: %v", user.Username, claimErr)
				} else if claimed {
					usedGB := float64(usedWeighted) / (1024 * 1024 * 1024)
					limitGB := float64(limitBytes) / (1024 * 1024 * 1024)
					SendTrafficThreshold80Notification(ctx, user.Username, usedGB, limitGB)
				}
			}
		}

		if isOverLimit && (!wasOverLimit || transitionPending) {
			if !wasOverLimit {
				log.Printf("[TrafficLimitEnforcer] User %s exceeded limit (%d/%d bytes), removing from inbounds",
					user.Username, usedWeighted, limitBytes)
			} else {
				log.Printf("[TrafficLimitEnforcer] User %s retrying incomplete over-limit revoke", user.Username)
			}
			if usedForNotification, limitForNotification, ok := e.enforceUserOverLimit(ctx, user.Username, billableTraffic, pkgCache); ok && !wasOverLimit {
				usedGB := float64(usedForNotification) / (1024 * 1024 * 1024)
				limitGB := float64(limitForNotification) / (1024 * 1024 * 1024)
				SendOverLimitNotification(ctx, user.Username, usedGB, limitGB)
			}
		} else if !isOverLimit && (wasOverLimit || transitionPending) {
			log.Printf("[TrafficLimitEnforcer] User %s back under limit (%d/%d bytes), restoring inbounds",
				user.Username, usedWeighted, limitBytes)
			e.restoreOverLimitUserIfAllowed(ctx, user.Username, billableTraffic, pkgCache)
		}
	}

	// Custom direct-node quotas use the same per-user traffic cycle as package
	// quotas. Custom authorization has no automatic renewal window, so its cycle
	// changes only through the existing explicit user-traffic reset operation.
	customUsers, customErr := e.repo.ListUsers(ctx, int(^uint(0)>>1))
	if customErr != nil {
		log.Printf("[TrafficLimitEnforcer] Failed to list custom users for node quotas: %v", customErr)
	} else {
		for _, user := range customUsers {
			if user.AuthorizationMode == storage.AuthorizationModeCustom {
				e.refreshNodeQuotas(ctx, user, nil)
			}
		}
	}

	// 服务器按 traffic_reset_day 自动重置流量:逻辑同手动"重置流量"(offset = -当前用量)。
	// 触发时刻固定当天 08:05 之后,避开时区在 00:00 附近的跨天误判;只影响服务器,不动用户套餐重置。
	isAfter0805 := now.Hour() > 8 || (now.Hour() == 8 && now.Minute() >= 5)
	if isAfter0805 {
		if servers, sErr := e.repo.ListRemoteServers(ctx); sErr == nil {
			for _, s := range servers {
				if s.IsFederated {
					continue // 联邦分享的服务器流量归拥有方管,本机不重置
				}
				if !shouldResetThisMonth(now, true, s.TrafficResetDay, s.LastTrafficResetAt) {
					continue
				}
				if rErr := e.repo.ResetRemoteServerTrafficCycleAt(ctx, s.ID, now); rErr != nil {
					log.Printf("[TrafficLimitEnforcer] reset server %d(%s) traffic failed: %v", s.ID, s.Name, rErr)
					continue
				}
				log.Printf("[TrafficLimitEnforcer] server %d(%s) monthly traffic reset (day=%d)", s.ID, s.Name, s.TrafficResetDay)
			}
		} else {
			log.Printf("[TrafficLimitEnforcer] list servers for reset failed: %v", sErr)
		}
	}

	// 节点流量统一次月1号重置（重新统计）
	e.checkNodeTrafficMonthlyReset(ctx, now)
}

// RestoreUserAfterReset reconciles a user's over-limit state, per-node quotas, and live agent
// limiter rules immediately after a manual traffic cycle reset.
func (e *TrafficLimitEnforcer) RestoreUserAfterReset(ctx context.Context, username string) {
	if e == nil || e.repo == nil {
		return
	}
	user, err := e.repo.GetUser(ctx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] RestoreUserAfterReset load user %s failed: %v", username, err)
		return
	}
	var pkg *storage.Package
	pkgCache := make(map[int64]*storage.Package)
	if user.PackageID > 0 {
		if p, perr := e.repo.GetPackage(ctx, user.PackageID); perr == nil && p != nil {
			pkg = p
			pkgCache[user.PackageID] = p
		}
	}
	billableTraffic, err := e.repo.ListUserBillableTraffic(ctx)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] RestoreUserAfterReset list billable traffic failed: %v", err)
		return
	}
	if pkg != nil {
		wasOver, _ := e.repo.IsUserOverLimit(ctx, user.Username)
		restorePending, _ := e.repo.IsUserOverLimitRevokePending(ctx, user.Username)
		limitBytes := resolveTrafficLimitBytes(&user, pkg)
		if (wasOver || restorePending) && (limitBytes <= 0 || !trafficLimitExceeded(billableTraffic[user.Username], limitBytes)) {
			e.restoreOverLimitUserIfAllowed(ctx, user.Username, billableTraffic, pkgCache)
		}
	}
	if user.AuthorizationMode == storage.AuthorizationModePackage || user.AuthorizationMode == storage.AuthorizationModeCustom {
		e.refreshNodeQuotas(ctx, user, pkg)
	}
	if e.pusher != nil {
		e.pusher.PushToAllServersForUser(ctx, user.Username)
	}
}

func (e *TrafficLimitEnforcer) checkNodeTrafficMonthlyReset(ctx context.Context, now time.Time) {
	val, err := e.repo.GetSystemSetting(ctx, "last_node_traffic_reset_at")
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] get last_node_traffic_reset_at failed: %v", err)
		return
	}

	var lastResetAt *time.Time
	if val != "" {
		if t, parseErr := time.Parse(time.RFC3339, val); parseErr == nil {
			lastResetAt = &t
		}
	}

	if lastResetAt == nil {
		// 首次初始化：如果当前不是1号（例如月中部署），记录当前时间作为基准，避免月中启动时误清空当月流量。
		// 这样将在次月1号准时触发第一次重置。
		if now.Day() > 1 {
			initTime := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
			_ = e.repo.SetSystemSetting(ctx, "last_node_traffic_reset_at", initTime.Format(time.RFC3339))
			return
		}
	}

	if shouldResetNodeTrafficThisMonth(now, lastResetAt) {
		log.Printf("[TrafficLimitEnforcer] triggering monthly node traffic reset for %s (now: %s)", now.Format("2006-01"), now.Format(time.RFC3339))
		if rErr := e.repo.ResetAllNodeTrafficCycleAt(ctx, now); rErr != nil {
			log.Printf("[TrafficLimitEnforcer] reset all node traffic failed: %v", rErr)
			return
		}
		log.Printf("[TrafficLimitEnforcer] all node traffic successfully reset for month %s", now.Format("2006-01"))
	}
}

func shouldResetNodeTrafficThisMonth(now time.Time, lastResetAt *time.Time) bool {
	if lastResetAt == nil {
		return now.Day() == 1
	}
	last := lastResetAt.In(now.Location())
	return (last.Year() != now.Year() || last.Month() != now.Month()) && now.Day() >= 1
}

func (e *TrafficLimitEnforcer) enforceUserOverLimit(ctx context.Context, username string, billableTraffic map[string]int64, pkgCache map[int64]*storage.Package) (int64, int64, bool) {
	leasedCtx, releaseAuthorization, err := e.repo.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: acquire authorization lease: %v", username, err)
		return 0, 0, false
	}
	defer releaseAuthorization()

	latest, err := e.repo.GetUser(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: reload user: %v", username, err)
		return 0, 0, false
	}
	if latest.AuthorizationMode != storage.AuthorizationModePackage || latest.PackageID <= 0 {
		return 0, 0, false
	}
	wasOverLimit, _ := e.repo.IsUserOverLimit(leasedCtx, username)
	revokePending, err := e.repo.IsUserOverLimitRevokePending(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: load retry state: %v", username, err)
		return 0, 0, false
	}
	if wasOverLimit && !revokePending {
		return 0, 0, false
	}
	pkg := pkgCache[latest.PackageID]
	if pkg == nil {
		pkg, err = e.repo.GetPackage(leasedCtx, latest.PackageID)
		if err != nil {
			log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: package %d: %v", username, latest.PackageID, err)
			return 0, 0, false
		}
		pkgCache[latest.PackageID] = pkg
	}
	limitBytes := resolveTrafficLimitBytes(&latest, pkg)
	usedWeighted := billableTraffic[username]
	if limitBytes <= 0 || !trafficLimitExceeded(usedWeighted, limitBytes) {
		return 0, 0, false
	}
	configs, err := e.repo.GetUserInboundConfigs(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: list inbound configs: %v", username, err)
		return 0, 0, false
	}
	routedServerIDs, err := e.repo.ListServerIDsForUserSubaccounts(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: list routed servers: %v", username, err)
		return 0, 0, false
	}
	allServerIDs := append(inboundConfigServerIDs(configs), routedServerIDs...)
	serverLeasedCtx, releaseServers, err := acquireRemoteServerMutationLeases(leasedCtx, e.repo, allServerIDs)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: acquire server leases: %v", username, err)
		return 0, 0, false
	}
	defer releaseServers()
	leasedCtx = serverLeasedCtx
	limiterServerIDs, err := embeddedLimiterServerIDsForIDs(leasedCtx, e.repo, allServerIDs)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke deferred: resolve limiter servers: %v", username, err)
		return 0, 0, false
	}
	if !wasOverLimit {
		if err := e.repo.BeginUserOverLimitRevoke(leasedCtx, username); err != nil {
			log.Printf("[TrafficLimitEnforcer] User %s over-limit state update failed: %v", username, err)
			return 0, 0, false
		}
	}
	if err := e.pushLimiterPoliciesCheckedLeased(leasedCtx, limiterServerIDs); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit tombstone limiter publish failed; retained retry state: %v", username, err)
		return 0, 0, false
	}
	removed := e.removeUserFromAllInbounds(leasedCtx, username, false)
	if err := suspendUserPrivateRouted(leasedCtx, e.remoteManage, e.repo, e.pusher, username); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit private routed suspend failed: %v", username, err)
		removed = false
	}
	if !removed {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit revoke incomplete; retaining tombstone limiter and retry state", username)
		return 0, 0, false
	}
	if err := e.repo.CompleteUserOverLimitRevoke(leasedCtx, username); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit retry completion failed: %v", username, err)
		return 0, 0, false
	}
	return usedWeighted, limitBytes, true
}

func (e *TrafficLimitEnforcer) restoreOverLimitUserIfAllowed(ctx context.Context, username string, billableTraffic map[string]int64, pkgCache map[int64]*storage.Package) bool {
	leasedCtx, releaseAuthorization, err := e.repo.AcquireUserAuthorizationLease(ctx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: acquire authorization lease: %v", username, err)
		return false
	}
	defer releaseAuthorization()

	latest, err := e.repo.GetUser(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: reload user: %v", username, err)
		return false
	}
	if latest.AuthorizationMode != storage.AuthorizationModePackage || latest.PackageID <= 0 {
		return false
	}
	wasOverLimit, _ := e.repo.IsUserOverLimit(leasedCtx, username)
	restorePending, err := e.repo.IsUserOverLimitRevokePending(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: load transition state: %v", username, err)
		return false
	}
	if !wasOverLimit && !restorePending {
		return false
	}
	pkg := pkgCache[latest.PackageID]
	if pkg == nil {
		pkg, err = e.repo.GetPackage(leasedCtx, latest.PackageID)
		if err != nil {
			log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: package %d: %v", username, latest.PackageID, err)
			return false
		}
		pkgCache[latest.PackageID] = pkg
	}
	limitBytes := resolveTrafficLimitBytes(&latest, pkg)
	usedWeighted := billableTraffic[username]
	if limitBytes > 0 && trafficLimitExceeded(usedWeighted, limitBytes) {
		return false
	}
	configs, err := e.repo.GetUserInboundConfigs(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: list inbound configs: %v", username, err)
		return false
	}
	routedServerIDs, err := e.repo.ListServerIDsForUserSubaccounts(leasedCtx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: list routed servers: %v", username, err)
		return false
	}
	allServerIDs := append(inboundConfigServerIDs(configs), routedServerIDs...)
	serverLeasedCtx, releaseServers, err := acquireRemoteServerMutationLeases(leasedCtx, e.repo, allServerIDs)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: acquire server leases: %v", username, err)
		return false
	}
	defer releaseServers()
	leasedCtx = serverLeasedCtx
	limiterServerIDs, err := embeddedLimiterServerIDsForIDs(leasedCtx, e.repo, allServerIDs)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore deferred: resolve limiter servers: %v", username, err)
		return false
	}
	if err := suspendUserPrivateRouted(leasedCtx, e.remoteManage, e.repo, e.pusher, username); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit private routed revoke incomplete: %v", username, err)
		e.restoreOverLimitTombstone(leasedCtx, username, limiterServerIDs)
		return false
	}
	if !e.restoreUserToInbounds(leasedCtx, latest, time.Now().UTC()) {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore incomplete; retaining over-limit state for retry", username)
		e.restoreOverLimitTombstone(leasedCtx, username, limiterServerIDs)
		return false
	}
	if err := e.repo.BeginUserOverLimitRestore(leasedCtx, username); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore state update failed: %v", username, err)
		e.restoreOverLimitTombstone(leasedCtx, username, limiterServerIDs)
		return false
	}
	if err := resumeUserPrivateRouted(leasedCtx, e.remoteManage, e.repo, e.pusher, username); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s private routed restore incomplete: %v", username, err)
		e.restoreOverLimitTombstone(leasedCtx, username, limiterServerIDs)
		if revokeErr := suspendUserPrivateRouted(leasedCtx, e.remoteManage, e.repo, e.pusher, username); revokeErr != nil {
			log.Printf("[TrafficLimitEnforcer] User %s private routed restore compensation pending: %v", username, revokeErr)
		}
		return false
	}
	if err := e.pushLimiterPoliciesCheckedLeased(leasedCtx, limiterServerIDs); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s normal limiter restore failed: %v", username, err)
		e.restoreOverLimitTombstone(leasedCtx, username, limiterServerIDs)
		if revokeErr := suspendUserPrivateRouted(leasedCtx, e.remoteManage, e.repo, e.pusher, username); revokeErr != nil {
			log.Printf("[TrafficLimitEnforcer] User %s post-restore private routed compensation pending: %v", username, revokeErr)
		}
		return false
	}
	if err := e.repo.CompleteUserOverLimitRestore(leasedCtx, username); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s over-limit restore completion failed: %v", username, err)
		e.restoreOverLimitTombstone(leasedCtx, username, limiterServerIDs)
		if revokeErr := suspendUserPrivateRouted(leasedCtx, e.remoteManage, e.repo, e.pusher, username); revokeErr != nil {
			log.Printf("[TrafficLimitEnforcer] User %s completion-failure private routed compensation pending: %v", username, revokeErr)
		}
		return false
	}
	return true
}

func (e *TrafficLimitEnforcer) pushLimiterPoliciesCheckedLeased(ctx context.Context, serverIDs []int64) error {
	if len(serverIDs) == 0 {
		return nil
	}
	if e.pusher == nil {
		return errors.New("limiter pusher is required to restore embedded inbound access")
	}
	for _, serverID := range serverIDs {
		if err := e.pusher.pushToServerCheckedLeased(ctx, serverID); err != nil {
			return fmt.Errorf("server %d: %w", serverID, err)
		}
	}
	return nil
}

func (e *TrafficLimitEnforcer) restoreOverLimitTombstone(ctx context.Context, username string, serverIDs []int64) {
	if err := e.repo.RestoreUserOverLimitRevokePending(ctx, username); err != nil {
		log.Printf("[TrafficLimitEnforcer] User %s failed to restore over-limit retry state: %v", username, err)
		return
	}
	if err := e.pushLimiterPoliciesCheckedLeased(ctx, serverIDs); err != nil {
		// The durable over-limit flag keeps future snapshots fail-closed and lets
		// the next enforcer pass retry both the peer and tombstone publication.
		log.Printf("[TrafficLimitEnforcer] User %s tombstone limiter republish failed; retained over-limit retry state: %v", username, err)
	}
}

// removeUserFromAllInbounds 从该用户所有 inbound 摘除 client。
// 返回 true = 可安全清理 DB:所有 client 要么摘除成功,要么对应 inbound 本就不存在(不可能留孤儿)。
// 返回 false = 至少一个 inbound 摘除失败且 client 可能仍残留(典型:agent 离线)——调用方应保留
// user_inbound_configs 与套餐绑定,下个周期重试,避免「agent 有孤儿 client 但 DB 无行」的漂移
// (该漂移会让续费/再分配时生成同 email 新 uuid 的重复凭据,且过期用户因孤儿 client 仍能连)。
// 注:over-limit 摘除调用处忽略返回值即可(它不清 user_inbound_configs)。
func (e *TrafficLimitEnforcer) removeUserFromAllInbounds(ctx context.Context, username string, deleteRemovedConfigs bool) bool {
	configs, err := e.repo.GetUserInboundConfigs(ctx, username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] Failed to get inbound configs for %s: %v", username, err)
		return false
	}
	safe := true
	for _, cfg := range configs {
		retained, removeErr := removePackageUserFromInbound(ctx, e.remoteManage, cfg)
		if removeErr != nil && !isInboundNotFoundErr(removeErr) {
			log.Printf("[TrafficLimitEnforcer] Failed to remove %s from %s on server %d: %v",
				username, cfg.InboundTag, cfg.ServerID, removeErr)
			safe = false
			continue
		}
		if deleteRemovedConfigs && !retained {
			if err := e.repo.DeleteUserInboundConfig(ctx, username, cfg.ServerID, cfg.InboundTag); err != nil {
				log.Printf("[TrafficLimitEnforcer] Failed to delete inbound config for %s on %s/server %d: %v",
					username, cfg.InboundTag, cfg.ServerID, err)
				safe = false
			}
		}
	}
	return safe
}

func (e *TrafficLimitEnforcer) restoreUserToInbounds(ctx context.Context, user storage.User, now time.Time) bool {
	configs, err := e.repo.GetUserInboundConfigs(ctx, user.Username)
	if err != nil {
		log.Printf("[TrafficLimitEnforcer] Failed to get inbound configs for %s: %v", user.Username, err)
		return false
	}
	restored := true
	for _, cfg := range configs {
		hasManagedAccess, managedExpiry, err := e.repo.HasEffectiveUserInboundAccess(ctx, cfg.Username, cfg.ServerID, cfg.InboundTag, 0, now)
		if err != nil {
			log.Printf("[TrafficLimitEnforcer] Failed to resolve managed restore access for %s/%s on server %d: %v",
				cfg.Username, cfg.InboundTag, cfg.ServerID, err)
			restored = false
			continue
		}
		hasDirectAccess, directExpiry, err := e.repo.HasEffectiveDirectUserInboundAccess(ctx, cfg.Username, cfg.ServerID, cfg.InboundTag, 0, now)
		if err != nil {
			log.Printf("[TrafficLimitEnforcer] Failed to resolve direct restore access for %s/%s on server %d: %v",
				cfg.Username, cfg.InboundTag, cfg.ServerID, err)
			restored = false
			continue
		}
		hasPackageAccess, packageExpiry, err := hasLegacyPackageInboundAccessIgnoringOverLimit(ctx, e.repo, cfg.Username, cfg.ServerID, cfg.InboundTag, now)
		if err != nil {
			log.Printf("[TrafficLimitEnforcer] Failed to resolve package restore access for %s/%s on server %d: %v",
				cfg.Username, cfg.InboundTag, cfg.ServerID, err)
			restored = false
			continue
		}
		hasAccess, notAfter := laterOptionalExpiry(hasManagedAccess, managedExpiry, hasDirectAccess, directExpiry)
		hasAccess, notAfter = laterOptionalExpiry(hasAccess, notAfter, hasPackageAccess, packageExpiry)
		if !hasAccess {
			continue
		}
		if err := addUserToInboundWithExpiryAndLimiter(ctx, e.remoteManage, e.repo, e.pusher, user, cfg.ServerID, cfg.InboundTag, notAfter, true); err != nil {
			log.Printf("[TrafficLimitEnforcer] Failed to restore %s to %s on server %d: %v",
				user.Username, cfg.InboundTag, cfg.ServerID, err)
			restored = false
		}
	}
	return restored
}
