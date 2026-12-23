package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/capabilities"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

type LimiterConfigPusher struct {
	repo              *storage.TrafficRepository
	wsHandler         *RemoteWSHandler
	httpClient        *http.Client
	capabilityManager *capabilities.Manager
	serverPushLocks   sync.Map
}

func NewLimiterConfigPusher(repo *storage.TrafficRepository, wsHandler *RemoteWSHandler) *LimiterConfigPusher {
	return &LimiterConfigPusher{
		repo:      repo,
		wsHandler: wsHandler,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (p *LimiterConfigPusher) SetCapabilityManager(manager *capabilities.Manager) {
	p.capabilityManager = manager
}

// resolveLimit 按 4 段优先级算用户在指定节点上的限速 + 客户端数:
//
//	user.NodeSpeedLimitOverrides[node_id]  ← 用户级 per-node(map 含 key 即生效)
//	  ?? pkg.NodeSpeedLimits[node_id]      ← 套餐级 per-node(含 routed→父 一次跳)
//	  ?? 0 (unlimited)
//
// 每一层用 "map 是否含 key" / "指针是否非 nil" 判断;**不能用 value > 0 判断**,
// 因为 0 是显式不限速的有意义值。客户端数同结构。
// nodeID = 0 时跳过 per-node 层,只用全局/通用层(常见于反查未命中)。
// connGroupKey 连接数计数分组键 = "<username>|<物理节点ID>"。同一用户在同一物理节点(含其路由出站
// 子账户)的所有 email 共用此 key → agent 侧共享一份并发连接配额(问题1:20 而非 20×N)。
func connGroupKey(username string, physicalNodeID int64) string {
	return fmt.Sprintf("%s|%d", username, physicalNodeID)
}

func wireGuardProbeLimiterEmail(resourceID int64, inboundTag string) string {
	return fmt.Sprintf("_arcway_wireguard_probe_%d__%s", resourceID, strings.TrimSpace(inboundTag))
}

const (
	// Limiter zero values mean unlimited. A user deletion tombstone therefore
	// needs explicit non-zero minima while an unreachable Agent still retains
	// the peer; the same rule applies to an over-limit package peer awaiting
	// removal. Otherwise revocation residue silently becomes unlimited.
	revocationResidualDenySpeedBytes      uint64 = 1
	revocationResidualDenyConnectionLimit        = 1
)

type managedLimiterKey struct {
	username   string
	inboundTag string
}

type managedLimiterLimit struct {
	nodeID          int64
	speedMbps       float64
	connectionLimit int
}

func resolveManagedLimiterLimit(user *storage.User, grant storage.UserServerGrant, selection storage.UserNodeSelection) (float64, int) {
	speed := grant.SpeedLimitMbps
	if selection.SpeedLimitOverrideMbps != nil {
		speed = *selection.SpeedLimitOverrideMbps
	}
	connections := grant.ConnectionLimit
	if selection.ConnectionLimitOverride != nil {
		connections = *selection.ConnectionLimitOverride
	} else if connections <= 0 && user != nil && user.DeviceLimitOverride != nil {
		connections = *user.DeviceLimitOverride
	}
	return speed, connections
}

// mergeManagedLimiterLimit is defensive for duplicate offers that point at the
// same physical inbound. The Agent can only identify the shared client by
// email, so the most restrictive positive limit wins.
func mergeManagedLimiterLimit(current, next managedLimiterLimit) managedLimiterLimit {
	if current.nodeID == 0 || next.nodeID > 0 && next.nodeID < current.nodeID {
		current.nodeID = next.nodeID
	}
	if current.speedMbps <= 0 || next.speedMbps > 0 && next.speedMbps < current.speedMbps {
		current.speedMbps = next.speedMbps
	}
	if current.connectionLimit <= 0 || next.connectionLimit > 0 && next.connectionLimit < current.connectionLimit {
		current.connectionLimit = next.connectionLimit
	}
	return current
}

func strictestPositiveFloat(current, next float64) float64 {
	if current <= 0 {
		return next
	}
	if next <= 0 || current < next {
		return current
	}
	return next
}

func strictestPositiveInt(current, next int) int {
	if current <= 0 {
		return next
	}
	if next <= 0 || current < next {
		return current
	}
	return next
}

func nodeTrafficLimitGB(user *storage.User, pkg *storage.Package, nodeID int64) (float64, bool) {
	if nodeID <= 0 {
		return 0, false
	}
	if user != nil {
		if limitGB, ok := user.NodeTrafficLimitOverrides[nodeID]; ok {
			return limitGB, true
		}
	}
	if pkg == nil {
		return 0, false
	}
	return pkg.TrafficLimitGBForNode(nodeID)
}

func effectiveNodeTrafficLimits(user *storage.User, pkg *storage.Package) map[int64]float64 {
	limits := make(map[int64]float64)
	if pkg != nil {
		for nodeID, limitGB := range pkg.NodeTrafficLimits {
			if nodeID > 0 && limitGB > 0 && !math.IsNaN(limitGB) && !math.IsInf(limitGB, 0) {
				limits[nodeID] = limitGB
			}
		}
	}
	if user != nil {
		for nodeID, limitGB := range user.NodeTrafficLimitOverrides {
			if nodeID <= 0 || limitGB <= 0 || math.IsNaN(limitGB) || math.IsInf(limitGB, 0) {
				delete(limits, nodeID)
				continue
			}
			limits[nodeID] = limitGB
		}
	}
	return limits
}

func userNodeTrafficExceeded(user *storage.User, pkg *storage.Package, usage map[int64]int64, nodeID int64) bool {
	if nodeID <= 0 {
		return false
	}
	limitGB, ok := nodeTrafficLimitGB(user, pkg, nodeID)
	if !ok || limitGB <= 0 || math.IsNaN(limitGB) || math.IsInf(limitGB, 0) {
		return false
	}
	limitBytes := quotaGBToBytes(limitGB)
	return trafficLimitExceeded(usage[nodeID], limitBytes)
}

func forwardingSpeedBytes(speedMbps float64) (uint64, error) {
	if !validSpeedLimitMbps(speedMbps) {
		return 0, storage.ErrForwardingInvalid
	}
	return limiterSpeedBytes(speedMbps), nil
}

func validSpeedLimitMbps(mbps float64) bool {
	return mbps >= 0 && mbps*125000 < float64(math.MaxInt64)
}

func limiterSpeedBytes(mbps float64) uint64 {
	if !(mbps > 0) {
		return 0
	}
	rate := math.Round(mbps * 125000)
	if rate >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return uint64(max(1, rate))
}

func requireForwardingSpeedCapability(ctx context.Context, repo *storage.TrafficRepository, pusher *LimiterConfigPusher, tunnelID int64, speedMbps float64) error {
	nodeLimit, err := forwardingSpeedBytes(speedMbps)
	if err != nil {
		return err
	}
	if nodeLimit == 0 {
		return nil
	}
	if repo == nil || pusher == nil {
		return fmt.Errorf("%w: forwarding speed limits require an available limiter pusher", ErrForwardTunnelCapability)
	}
	tunnel, err := repo.GetTunnelTemplateByID(ctx, tunnelID)
	if err != nil {
		return err
	}
	if len(tunnel.Hops) == 0 {
		return storage.ErrForwardingInvalid
	}
	for _, member := range tunnel.Hops[0].EffectiveMembers() {
		entryServer, err := repo.GetRemoteServer(ctx, member.ServerID)
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(entryServer.XrayMode), "embedded") {
			return fmt.Errorf("%w: forwarding speed limits require embedded Xray on the entry server", ErrForwardTunnelCapability)
		}
		probe := []WSLimiterConfigPayload{{
			InboundSharedLimit: true,
			NodeLimit:          nodeLimit,
			Users:              []WSUserLimitInfo{},
			WireGuardPeers:     []WSWireGuardPeerIdentity{},
		}}
		if err := pusher.requireLimiterCapabilities(ctx, entryServer, probe); err != nil {
			return fmt.Errorf("%w: entry server %d cannot enforce forwarding speed: %v", ErrForwardTunnelCapability, entryServer.ID, err)
		}
	}
	return nil
}

func (p *LimiterConfigPusher) buildForwardingLimiterSnapshots(ctx context.Context, serverID int64) ([]WSLimiterConfigPayload, error) {
	forwards, err := p.repo.ListForwardReconcileCandidates(ctx)
	if err != nil {
		return nil, fmt.Errorf("list forwarding limiter resources: %w", err)
	}
	snapshots := make([]WSLimiterConfigPayload, 0)
	for i := range forwards {
		forward := &forwards[i]
		entryTags := []string{}
		for _, hop := range forward.Hops {
			if hop.Position == 0 && hop.ServerID == serverID {
				if strings.TrimSpace(hop.ResourceTag) == "" {
					return nil, fmt.Errorf("forward %s has no entry inbound tag", forward.PublicID)
				}
				entryTags = append(entryTags, strings.TrimSpace(hop.ResourceTag))
			}
		}
		if len(entryTags) == 0 {
			continue
		}
		var nodeLimit uint64
		if forward.DesiredState == storage.ForwardDesiredActive {
			grant, grantErr := p.repo.GetUserTunnelGrantByID(ctx, forward.GrantID)
			if grantErr != nil {
				return nil, fmt.Errorf("load forwarding grant %d: %w", forward.GrantID, grantErr)
			}
			nodeLimit, err = forwardingSpeedBytes(grant.PerForwardSpeedMbps)
			if err != nil {
				return nil, fmt.Errorf("forward %s speed limit: %w", forward.PublicID, err)
			}
		}
		for _, tag := range entryTags {
			snapshots = append(snapshots, WSLimiterConfigPayload{
				InboundTag: tag, NodeLimit: nodeLimit, InboundSharedLimit: true,
				Users: []WSUserLimitInfo{}, WireGuardPeers: []WSWireGuardPeerIdentity{},
			})
		}
	}
	return snapshots, nil
}

// buildManagedLimiterLimits returns desired-active selection limits whose
// grant is currently effective. Observed state is deliberately not required:
// the rule must be installable before the remote client is added.
func (p *LimiterConfigPusher) buildManagedLimiterLimits(ctx context.Context, serverID int64, now time.Time) (map[managedLimiterKey]managedLimiterLimit, error) {
	grants, err := p.repo.ListAllUserServerGrants(ctx)
	if err != nil {
		return nil, err
	}
	limits := make(map[managedLimiterKey]managedLimiterLimit)
	pkgCache := make(map[int64]*storage.Package)
	quotaCache := make(map[string]PackageQuotaState)
	for _, grant := range grants {
		if grant.ServerID != serverID {
			continue
		}
		user, err := p.repo.GetUser(ctx, grant.Username)
		if err != nil {
			return nil, err
		}
		_, _, billed, err := p.repo.GetUserServerGrantUsage(ctx, grant.ID)
		if err != nil {
			return nil, err
		}
		if effectiveManagedGrantState(ctx, p.repo, user, grant, billed, now, pkgCache, quotaCache) != storage.ManagedGrantActive {
			continue
		}
		selections, err := p.repo.ListUserNodeSelections(ctx, grant.Username, true)
		if err != nil {
			return nil, err
		}
		for _, selection := range selections {
			if selection.GrantID != grant.ID || selection.AccessSourceID == nil {
				continue
			}
			source, err := p.repo.GetUserInboundAccessSource(ctx, *selection.AccessSourceID)
			if err != nil {
				return nil, err
			}
			if source.SourceType != storage.ManagedSourceSelection || source.SourceID != selection.ID ||
				source.ServerID != serverID || source.DesiredState != storage.ManagedDesiredActive ||
				source.SuspendReason != storage.ManagedSuspendNone || now.Before(source.StartsAt) ||
				source.ExpiresAt != nil && !now.Before(*source.ExpiresAt) {
				continue
			}
			speed, connections := resolveManagedLimiterLimit(&user, grant, selection)
			key := managedLimiterKey{username: grant.Username, inboundTag: source.InboundTag}
			next := managedLimiterLimit{nodeID: source.NodeID, speedMbps: speed, connectionLimit: connections}
			if current, ok := limits[key]; ok {
				limits[key] = mergeManagedLimiterLimit(current, next)
			} else {
				limits[key] = next
			}
		}
	}
	return limits, nil
}

func resolveLimit(user *storage.User, pkg *storage.Package, nodeID, parentID int64) (speedMbps float64, deviceLimit int) {
	return resolveLimitWithSubscriptions(user, pkg, nil, nodeID, parentID)
}

func resolveLimitWithSubscriptions(user *storage.User, pkg *storage.Package, subNodeMap map[int64][]int64, nodeID, parentID int64) (speedMbps float64, deviceLimit int) {
	// 限速
	switch {
	case user != nil && nodeID > 0:
		if v, ok := user.NodeSpeedLimitOverrides[nodeID]; ok {
			speedMbps = v
			break
		}
		if parentID > 0 {
			if v, ok := user.NodeSpeedLimitOverrides[parentID]; ok {
				speedMbps = v
				break
			}
		}
		if pkg != nil {
			if v, ok := pkg.SpeedLimitMbpsForNode(nodeID, &parentID); ok {
				speedMbps = v
				break
			}
			if v, ok := pkg.SubscribeSpeedLimitForNode(nodeID, &parentID, subNodeMap); ok {
				speedMbps = v
				break
			}
		}
	}

	// 客户端数
	switch {
	case user != nil && nodeID > 0:
		if v, ok := user.NodeDeviceLimitOverrides[nodeID]; ok {
			deviceLimit = v
			break
		}
		if parentID > 0 {
			if v, ok := user.NodeDeviceLimitOverrides[parentID]; ok {
				deviceLimit = v
				break
			}
		}
		if user.DeviceLimitOverride != nil {
			deviceLimit = *user.DeviceLimitOverride
			break
		}
		if pkg != nil {
			if v, ok := pkg.DeviceLimitForNode(nodeID, &parentID); ok {
				deviceLimit = v
				break
			}
			if v, ok := pkg.SubscribeDeviceLimitForNode(nodeID, &parentID, subNodeMap); ok {
				deviceLimit = v
				break
			}
			deviceLimit = pkg.DeviceLimit
		}
	case user != nil:
		if user.DeviceLimitOverride != nil {
			deviceLimit = *user.DeviceLimitOverride
		} else if pkg != nil {
			deviceLimit = pkg.DeviceLimit
		}
	}

	return
}

func (p *LimiterConfigPusher) BuildLimiterConfigForServer(ctx context.Context, serverID int64) ([]WSLimiterConfigPayload, error) {
	now := time.Now().UTC()
	configs, err := p.repo.GetUserInboundConfigsByServer(ctx, serverID)
	if err != nil {
		return nil, err
	}

	// 查 server name,用于反查子账号(子账号通过 routed_node 的 original_server 关联)
	var serverName string
	if servers, err := p.repo.ListRemoteServers(ctx); err == nil {
		for _, s := range servers {
			if s.ID == serverID {
				serverName = s.Name
				break
			}
		}
	}

	// routed 节点的 active 子账号:也要为它们下发限速规则,key 是子账号 email
	var subaccs []storage.ActiveSubaccountForLimiter
	if serverName != "" {
		subaccs, _ = p.repo.ListActiveSubaccountsByServerName(ctx, serverName)
	}

	// 预加载 inbound_tag → nodes(主账号走 physical,routed 子账号走 routed)
	// 同 tag 上可能同时有多个 physical node 或多个 routed node,必须按列表和 exact nodeID 保留,
	// 防止同端口不同节点/不同套餐限速被后者覆盖。
	physicalRefsByTag := make(map[string][]storage.InboundNodeRef)
	routedRefsByID := make(map[int64]storage.InboundNodeRef)
	allInboundTags := make(map[string]struct{})
	nodeRefsLoaded := false
	if serverName != "" {
		if refs, err := p.repo.ListInboundNodeRefsForServer(ctx, serverName); err == nil {
			nodeRefsLoaded = true
			for _, r := range refs {
				tag := strings.TrimSpace(r.InboundTag)
				if tag == "" {
					continue
				}
				allInboundTags[tag] = struct{}{}
				if r.NodeType == "routed" {
					routedRefsByID[r.NodeID] = r
				} else {
					physicalRefsByTag[tag] = append(physicalRefsByTag[tag], r)
				}
			}
			for tag, list := range physicalRefsByTag {
				sort.Slice(list, func(i, j int) bool { return list[i].NodeID < list[j].NodeID })
				physicalRefsByTag[tag] = list
			}
		}
	}
	userFixedNodeCache := make(map[string]map[int64]bool)

	usernames := make(map[string]bool)
	for _, c := range configs {
		usernames[c.Username] = true
	}
	for _, sa := range subaccs {
		usernames[sa.Username] = true
	}

	// Collect physical node owners and routed admin nodes so node owners (including admin)
	// receive unlimited ConnGroup entries and have their live connections tracked on Agent.
	type physicalOwnerNode struct {
		nodeID   int64
		username string
		protocol string
	}
	physicalOwnersByTag := make(map[string][]physicalOwnerNode)
	physicalTagByNodeID := make(map[int64]string)
	nodeByID := make(map[int64]storage.Node)
	type routedAdminTarget struct {
		nodeID    int64
		parentTag string
		email     string
		owner     string
	}
	var routedAdminTargets []routedAdminTarget
	if serverName != "" {
		deletingCreationOwners := make(map[string]bool)
		if creations, cErr := p.repo.ListUserManagedNodeCreations(ctx, "", 0); cErr == nil {
			for _, cr := range creations {
				if cr.ServerID == serverID && cr.State == storage.UserManagedNodeDeleting {
					deletingCreationOwners[cr.InboundTag+"\x00"+cr.Username] = true
				}
			}
		}
		if nodes, nErr := p.repo.ListAllNodes(ctx); nErr == nil {
			for _, n := range nodes {
				nodeByID[n.ID] = n
				isPhysical := n.NodeType != "routed" && (n.ParentNodeID == nil || *n.ParentNodeID == 0)
				if isPhysical && n.OriginalServer == serverName && n.InboundTag != "" {
					physicalTagByNodeID[n.ID] = n.InboundTag
					if !n.Enabled {
						continue
					}
					owner := strings.TrimSpace(n.Username)
					if owner == "" {
						owner = "admin"
					}
					if deletingCreationOwners[n.InboundTag+"\x00"+owner] {
						continue
					}
					if canonicalManagedProtocol(n.Protocol) == "wireguard" {
						provisionable, provErr := p.repo.ManagedWireGuardNodeAuthorityProvisionable(ctx, n.ID)
						if provErr != nil || !provisionable {
							continue
						}
					}
					physicalOwnersByTag[n.InboundTag] = append(physicalOwnersByTag[n.InboundTag], physicalOwnerNode{
						nodeID: n.ID, username: owner, protocol: n.Protocol,
					})
					usernames[owner] = true
				}
			}
			for tag, list := range physicalOwnersByTag {
				sort.Slice(list, func(i, j int) bool { return list[i].nodeID < list[j].nodeID })
				physicalOwnersByTag[tag] = list
			}
			if adminRefs, aErr := p.repo.ListRoutedAdminEmailNodes(ctx); aErr == nil {
				for _, ref := range adminRefs {
					n, ok := nodeByID[ref.NodeID]
					if !ok || !n.Enabled || strings.TrimSpace(ref.Email) == "" {
						continue
					}
					parentTag := ""
					if n.ParentNodeID != nil && *n.ParentNodeID > 0 {
						parentTag = physicalTagByNodeID[*n.ParentNodeID]
					}
					if parentTag == "" && n.OriginalServer == serverName {
						parentTag = strings.TrimSpace(n.InboundTag)
					}
					if parentTag == "" {
						continue
					}
					owner := strings.TrimSpace(ref.Username)
					if owner == "" {
						owner = strings.TrimSpace(n.Username)
					}
					if owner == "" {
						owner = "admin"
					}
					routedAdminTargets = append(routedAdminTargets, routedAdminTarget{
						nodeID: n.ID, parentTag: parentTag, email: ref.Email, owner: owner,
					})
					usernames[owner] = true
				}
			}
		}
	}

	// 缓存 user 对象(指针)和套餐(指针);**不预算限速值** — 现在同一用户在不同 inbound 上限速可能不同,
	// 推迟到内层按 (user, pkg, node_id) lookup。
	userMap := make(map[string]*storage.User)
	nodeTrafficUsage := make(map[string]map[int64]int64)
	pendingDeletionUsers := make(map[string]bool)
	pendingDisableUsers := make(map[string]bool)
	overLimitUsers := make(map[string]bool)
	pkgCache := make(map[int64]*storage.Package)
	pkgSubNodeCache := make(map[int64]map[int64][]int64)
	pkgQuotaByUser := make(map[string]PackageQuotaState)

	for username := range usernames {
		user, err := p.repo.GetUser(ctx, username)
		if err != nil {
			continue
		}
		deletionPending, pendingErr := p.repo.IsUserDeletionPending(ctx, username)
		if pendingErr != nil {
			return nil, pendingErr
		}
		disablePending, pendingErr := p.repo.IsUserDisablePending(ctx, username)
		if pendingErr != nil {
			return nil, pendingErr
		}
		overLimit, pendingErr := p.repo.IsUserOverLimit(ctx, username)
		if pendingErr != nil {
			return nil, pendingErr
		}
		u := user // 避免循环变量 alias
		userMap[username] = &u
		pendingDeletionUsers[username] = deletionPending
		pendingDisableUsers[username] = disablePending
		overLimitUsers[username] = overLimit
		var pkg *storage.Package
		if user.AuthorizationMode == storage.AuthorizationModePackage && user.PackageID > 0 {
			if _, ok := pkgCache[user.PackageID]; !ok {
				if loaded, err := p.repo.GetPackage(ctx, user.PackageID); err == nil {
					pkgCache[user.PackageID] = loaded
				}
			}
			pkg = pkgCache[user.PackageID]
		}
		pkgQuota, quotaErr := evaluatePackageQuotaState(ctx, p.repo, &user, pkg)
		if quotaErr != nil {
			return nil, fmt.Errorf("evaluate package quota for %s: %w", username, quotaErr)
		}
		pkgQuotaByUser[username] = pkgQuota
		limits := effectiveNodeTrafficLimits(&user, pkg)
		if len(limits) > 0 {
			nodeIDs := make([]int64, 0, len(limits))
			for nodeID := range limits {
				nodeIDs = append(nodeIDs, nodeID)
			}
			usage, usageErr := p.repo.GetUserNodeTraffic(ctx, username, nodeIDs, pkg)
			if usageErr != nil {
				return nil, fmt.Errorf("load node traffic for %s: %w", username, usageErr)
			}
			nodeTrafficUsage[username] = usage
		}
	}
	managedLimits, err := p.buildManagedLimiterLimits(ctx, serverID, now)
	if err != nil {
		return nil, fmt.Errorf("build managed limiter limits: %w", err)
	}
	pendingRevocationResiduals := make(map[managedLimiterKey]bool)
	type managedSourceState struct {
		present                bool
		peerRemovalUnconfirmed bool
	}
	managedSourceStates := make(map[managedLimiterKey]managedSourceState)
	for username := range userMap {
		sources, sourceErr := p.repo.ListUserInboundAccessSources(ctx, username, serverID)
		if sourceErr != nil {
			return nil, fmt.Errorf("list pending managed revocations for %s: %w", username, sourceErr)
		}
		for _, source := range sources {
			key := managedLimiterKey{username: username, inboundTag: source.InboundTag}
			state := managedSourceStates[key]
			state.present = true
			if source.DesiredState == storage.ManagedDesiredActive ||
				source.ObservedState != storage.ManagedObservedInactive {
				// Unknown includes the crash window after Agent peer creation but
				// before the source generation is acknowledged in storage.
				state.peerRemovalUnconfirmed = true
			}
			managedSourceStates[key] = state
			if source.DesiredState != storage.ManagedDesiredActive &&
				source.ObservedState != storage.ManagedObservedInactive {
				pendingRevocationResiduals[key] = true
			}
		}
	}

	tagUsers := make(map[string][]WSUserLimitInfo)
	tagWireGuardPeers := make(map[string]map[string]string)
	tagPkgIDs := make(map[string]map[int64]bool)
	emittedTagEmails := make(map[string]map[string]bool)
	recordEmittedTagEmail := func(tag, email string) bool {
		if emittedTagEmails[tag] == nil {
			emittedTagEmails[tag] = make(map[string]bool)
		}
		if emittedTagEmails[tag][email] {
			return false
		}
		emittedTagEmails[tag][email] = true
		return true
	}
	// Track every known credential email on each inbound (including revoked/inactive configs)
	// so base desired/snapshot fallback never re-authorizes or misattributes another user's email.
	allServerConfigEmails := make(map[string]map[string]bool)
	for _, c := range configs {
		if allServerConfigEmails[c.InboundTag] == nil {
			allServerConfigEmails[c.InboundTag] = make(map[string]bool)
		}
		allServerConfigEmails[c.InboundTag][c.Username+"__"+c.InboundTag] = true
		if credEmail := extractLimiterCredentialEmail(c.CredentialJSON); credEmail != "" {
			allServerConfigEmails[c.InboundTag][credEmail] = true
		}
	}
	// Empty snapshots are intentional. They clear stale per-user limits that may
	// remain on an Agent after the last user is removed from an inbound.
	for tag := range allInboundTags {
		tagUsers[tag] = []WSUserLimitInfo{}
		tagWireGuardPeers[tag] = make(map[string]string)
	}

	// Panel-managed WireGuard probes use a dedicated database identity rather
	// than an anonymous bootstrap peer. Publish that identity through the same
	// full-replace mapping as ordinary users so an Agent may reject every
	// otherwise unknown tunnel source without disabling Mihomo validation.
	resources, err := p.repo.ListManagedInboundResources(ctx)
	if err != nil {
		return nil, fmt.Errorf("list panel-managed WireGuard resources: %w", err)
	}
	for index := range resources {
		resource := &resources[index]
		if resource.ServerID != serverID || canonicalManagedProtocol(resource.Protocol) != "wireguard" {
			continue
		}
		tag := strings.TrimSpace(resource.InboundTag)
		if tag == "" {
			return nil, fmt.Errorf("panel-managed WireGuard resource %d has no inbound tag", resource.ID)
		}
		desired, err := p.repo.GetDesiredInbound(ctx, resource.ServerID, tag)
		if err != nil {
			return nil, fmt.Errorf("load panel-managed WireGuard desired inbound %s: %w", tag, err)
		}
		_, hasNodeBinding := allInboundTags[tag]
		if nodeRefsLoaded && !hasNodeBinding &&
			(desired == nil || desired.DesiredState != storage.DesiredInboundStateActive) {
			// Inventory reconciliation can leave a historical resource row after
			// both of its actual authorities have disappeared. It must not block
			// unrelated limiter snapshots or manufacture a new probe identity.
			continue
		}
		probePeer, err := ensureAuthoritativeManagedWireGuardProbePeer(ctx, p.repo, resource, nil)
		if err != nil {
			return nil, fmt.Errorf("prepare panel-managed WireGuard probe peer %s: %w", tag, err)
		}
		email := wireGuardProbeLimiterEmail(resource.ID, tag)
		if tagWireGuardPeers[tag] == nil {
			tagWireGuardPeers[tag] = make(map[string]string)
		}
		tagUsers[tag] = append(tagUsers[tag], WSUserLimitInfo{
			Email: email, ConnGroup: fmt.Sprintf("wireguard-probe|%d", resource.ID),
		})
		for _, address := range probePeer.Addresses {
			address = strings.TrimSpace(address)
			if existing, ok := tagWireGuardPeers[tag][address]; ok && existing != email {
				return nil, fmt.Errorf("WireGuard probe address %s is assigned to both %s and %s on inbound %s", address, existing, email, tag)
			}
			tagWireGuardPeers[tag][address] = email
		}
	}

	// 主账号:走 c.InboundTag,反查 physical 节点的 (nodeID, parentID)
	for _, c := range configs {
		user, ok := userMap[c.Username]
		if !ok {
			continue
		}
		hasManagedAccess, _, err := p.repo.HasEffectiveUserInboundAccess(ctx, c.Username, serverID, c.InboundTag, 0, now)
		if err != nil {
			return nil, fmt.Errorf("resolve managed limiter access for %s/%s: %w", c.Username, c.InboundTag, err)
		}
		hasDirectAccess, _, err := p.repo.HasEffectiveDirectUserInboundAccess(ctx, c.Username, serverID, c.InboundTag, 0, now)
		if err != nil {
			return nil, fmt.Errorf("resolve direct limiter access for %s/%s: %w", c.Username, c.InboundTag, err)
		}
		hasPackageAccess, _, err := hasLegacyPackageInboundAccessProtocol(ctx, p.repo, c.Username, serverID, c.InboundTag, c.Protocol, now)
		if err != nil {
			return nil, fmt.Errorf("resolve package limiter access for %s/%s: %w", c.Username, c.InboundTag, err)
		}
		hasOverLimitPackageResidual := false
		if !hasManagedAccess && !hasDirectAccess && !hasPackageAccess && user.IsActive {
			overLimit, overLimitErr := p.repo.IsUserOverLimit(ctx, c.Username)
			if overLimitErr != nil {
				return nil, fmt.Errorf("resolve over-limit state for %s/%s: %w", c.Username, c.InboundTag, overLimitErr)
			}
			if overLimit {
				hasOverLimitPackageResidual, _, err = hasLegacyPackageInboundAccessIgnoringOverLimit(ctx, p.repo, c.Username, serverID, c.InboundTag, now)
				if err != nil {
					return nil, fmt.Errorf("resolve over-limit package limiter access for %s/%s: %w", c.Username, c.InboundTag, err)
				}
			}
		}
		hasDeletionResidual := pendingDeletionUsers[c.Username]
		hasDisableResidual := pendingDisableUsers[c.Username]
		managedKey := managedLimiterKey{username: c.Username, inboundTag: c.InboundTag}
		hasManagedRevocationResidual := pendingRevocationResiduals[managedKey]
		// A canonical WireGuard credential can outlive a legacy package template
		// update or provenance failure until remote peer removal is acknowledged.
		// Keeping its address mapped to a strict residual is not authorization; it
		// makes every such cleanup window fail closed and retryable.
		managedState := managedSourceStates[managedKey]
		// A legacy package can reuse the canonical credential after a managed
		// source has converged inactive. Its package assignment remains the
		// durable provenance until stale credential cleanup removes the peer.
		hasLegacyPackageCredentialProvenance := user.AuthorizationMode == storage.AuthorizationModePackage &&
			user.PackageID > 0
		hasWireGuardCredentialResidual := user.IsActive &&
			strings.EqualFold(strings.TrimSpace(c.Protocol), "wireguard") &&
			!hasManagedAccess && !hasDirectAccess && !hasPackageAccess &&
			(!managedState.present || managedState.peerRemovalUnconfirmed || hasLegacyPackageCredentialProvenance)
		var ownerNodeID int64
		ownsNode := false
		for _, ownerNode := range physicalOwnersByTag[c.InboundTag] {
			if ownerNode.username == c.Username {
				ownerNodeID = ownerNode.nodeID
				ownsNode = true
				break
			}
		}
		hasOwnerAccess := ownsNode && user.IsActive && !pendingDeletionUsers[c.Username] && !pendingDisableUsers[c.Username] && !overLimitUsers[c.Username]
		if !hasOwnerAccess && !hasManagedAccess && !hasDirectAccess && !hasPackageAccess &&
			!hasOverLimitPackageResidual && !hasDeletionResidual && !hasDisableResidual && !hasManagedRevocationResidual &&
			!hasWireGuardCredentialResidual {
			continue
		}
		var pkg *storage.Package
		if user.AuthorizationMode == storage.AuthorizationModePackage && user.PackageID > 0 {
			pkg = pkgCache[user.PackageID]
		}
		var subMap map[int64][]int64
		if pkg != nil && len(pkg.SubscribeFileIDs) > 0 &&
			(len(pkg.SubscribeSpeedLimits) > 0 || len(pkg.SubscribeDeviceLimits) > 0 || len(physicalRefsByTag[c.InboundTag]) > 1) {
			if _, ok := pkgSubNodeCache[pkg.ID]; !ok {
				m, _ := p.repo.GetPackageSubscribeNodeMap(ctx, pkg.SubscribeFileIDs)
				pkgSubNodeCache[pkg.ID] = m
			}
			subMap = pkgSubNodeCache[pkg.ID]
		}
		tagRefs := physicalRefsByTag[c.InboundTag]
		managedLimit, hasManagedLimit := managedLimits[managedLimiterKey{username: c.Username, inboundTag: c.InboundTag}]
		evalRefs := tagRefs
		if len(tagRefs) > 1 {
			allowedNodeIDs := make(map[int64]bool)
			if hasManagedAccess && hasManagedLimit && managedLimit.nodeID > 0 {
				allowedNodeIDs[managedLimit.nodeID] = true
			}
			if hasPackageAccess && pkg != nil {
				for _, nid := range pkg.Nodes {
					if nid > 0 {
						allowedNodeIDs[nid] = true
					}
				}
				for _, nodeIDs := range subMap {
					for _, nid := range nodeIDs {
						if nid > 0 {
							allowedNodeIDs[nid] = true
						}
					}
				}
			}
			if hasDirectAccess {
				fixedSet, cached := userFixedNodeCache[c.Username]
				if !cached {
					fixedSet = make(map[int64]bool)
					if grants, gErr := p.repo.ListUserNodeGrants(ctx, c.Username); gErr == nil {
						for _, g := range grants {
							if g.Grant.NodeID > 0 {
								fixedSet[g.Grant.NodeID] = true
							}
						}
					}
					userFixedNodeCache[c.Username] = fixedSet
				}
				for nid := range fixedSet {
					allowedNodeIDs[nid] = true
				}
			}
			var matched []storage.InboundNodeRef
			for _, ref := range tagRefs {
				if allowedNodeIDs[ref.NodeID] {
					matched = append(matched, ref)
				}
			}
			if len(matched) > 0 {
				evalRefs = matched
			}
		}
		if len(evalRefs) == 0 {
			evalRefs = []storage.InboundNodeRef{{}}
		}
		physicalNodeID := evalRefs[0].NodeID
		if physicalNodeID == 0 && ownsNode {
			physicalNodeID = ownerNodeID
		}
		nodeTrafficDenied := false
		speedMbps, deviceLimit := float64(0), 0
		if hasManagedAccess && hasManagedLimit {
			speedMbps, deviceLimit = managedLimit.speedMbps, managedLimit.connectionLimit
			physicalNodeID = managedLimit.nodeID
			if hasPackageAccess {
				for _, ref := range evalRefs {
					if (pkgQuotaByUser[c.Username].NodeModuleOver || pkgQuotaByUser[c.Username].SubscribeNodeDenied[ref.NodeID]) ||
						userNodeTrafficExceeded(user, pkg, nodeTrafficUsage[c.Username], ref.NodeID) {
						nodeTrafficDenied = true
					}
					packageSpeed, packageDevices := resolveLimitWithSubscriptions(user, pkg, subMap, ref.NodeID, ref.ParentID)
					speedMbps = strictestPositiveFloat(speedMbps, packageSpeed)
					deviceLimit = strictestPositiveInt(deviceLimit, packageDevices)
				}
			}
		} else if hasPackageAccess || hasDirectAccess {
			for _, ref := range evalRefs {
				if (hasPackageAccess && (pkgQuotaByUser[c.Username].NodeModuleOver || pkgQuotaByUser[c.Username].SubscribeNodeDenied[ref.NodeID])) ||
					userNodeTrafficExceeded(user, pkg, nodeTrafficUsage[c.Username], ref.NodeID) {
					nodeTrafficDenied = true
				}
				nodeSpeed, nodeDevices := resolveLimitWithSubscriptions(user, pkg, subMap, ref.NodeID, ref.ParentID)
				speedMbps = strictestPositiveFloat(speedMbps, nodeSpeed)
				deviceLimit = strictestPositiveInt(deviceLimit, nodeDevices)
			}
		} else if !hasOwnerAccess && !hasDeletionResidual && !hasDisableResidual && !hasOverLimitPackageResidual && !hasManagedRevocationResidual &&
			!hasWireGuardCredentialResidual {
			// A desired source can briefly outlive its grant state until the
			// reconciler versions it inactive. It must not fall through to an
			// unlimited legacy rule during that window.
			continue
		}
		speedBytes := limiterSpeedBytes(speedMbps)
		if hasDeletionResidual || hasDisableResidual || hasOverLimitPackageResidual || hasManagedRevocationResidual || nodeTrafficDenied ||
			hasWireGuardCredentialResidual {
			speedBytes = revocationResidualDenySpeedBytes
			deviceLimit = revocationResidualDenyConnectionLimit
		}
		limitEmail := user.Username + "__" + c.InboundTag
		if credEmail := extractLimiterCredentialEmail(c.CredentialJSON); credEmail != "" && (ownsNode || user.Role == storage.RoleAdmin) {
			limitEmail = credEmail
		}
		if !recordEmittedTagEmail(c.InboundTag, limitEmail) {
			continue
		}
		tagUsers[c.InboundTag] = append(tagUsers[c.InboundTag], WSUserLimitInfo{
			// email 必须与 generateCredential 写进 xray inbound 的 client email 一致 —— 强制 <username>__<inboundTag>
			// (自动子账户格式)。此前这里用纯 username,导致限速器按 username 记账、xray 流量走子账户 email,
			// agent GetUserBucket 用连接 email 查不到限速记录 → 套餐/固定限速对自动子账户全部失效。
			Email:      limitEmail,
			SpeedLimit: speedBytes,
			// 物理节点自身即 group 的物理节点(ref.NodeID);其路由出站子账户在下面用 ParentID 归到同一 group。
			DeviceLimit: deviceLimit,
			Denied:      hasDeletionResidual || hasDisableResidual || hasOverLimitPackageResidual || hasManagedRevocationResidual || nodeTrafficDenied || hasWireGuardCredentialResidual,
			ConnGroup:   connGroupKey(user.Username, physicalNodeID),
		})
		if strings.EqualFold(strings.TrimSpace(c.Protocol), "wireguard") {
			addresses, err := wireGuardLimiterAddresses(c.CredentialJSON)
			if err != nil {
				return nil, fmt.Errorf("resolve WireGuard limiter identity for %s/%s: %w", c.Username, c.InboundTag, err)
			}
			if tagWireGuardPeers[c.InboundTag] == nil {
				tagWireGuardPeers[c.InboundTag] = make(map[string]string)
			}
			for _, address := range addresses {
				if existing, ok := tagWireGuardPeers[c.InboundTag][address]; ok && existing != limitEmail {
					return nil, fmt.Errorf("WireGuard tunnel address %s is assigned to both %s and %s on inbound %s", address, existing, limitEmail, c.InboundTag)
				}
				tagWireGuardPeers[c.InboundTag][address] = limitEmail
			}
		}
		if hasPackageAccess && !(hasManagedAccess && hasManagedLimit) && user.PackageID > 0 {
			if tagPkgIDs[c.InboundTag] == nil {
				tagPkgIDs[c.InboundTag] = make(map[int64]bool)
			}
			tagPkgIDs[c.InboundTag][user.PackageID] = true
		}
	}

	// 子账号:走 sa.InboundTag,反查 routed 节点的 (nodeID, parentID)。
	// routed 节点的 per-node 限速继承 parent 物理节点(在 resolveLimit 内自动处理)。
	for _, sa := range subaccs {
		user, ok := userMap[sa.Username]
		if !ok {
			continue
		}
		var pkg *storage.Package
		if user.AuthorizationMode == storage.AuthorizationModePackage && user.PackageID > 0 {
			pkg = pkgCache[user.PackageID]
		}
		ref, hasRoutedRef := routedRefsByID[sa.RoutedNodeID]
		if !hasRoutedRef {
			ref = storage.InboundNodeRef{
				InboundTag: sa.InboundTag,
				NodeID:     sa.RoutedNodeID,
				ParentID:   sa.ParentNodeID,
				NodeType:   "routed",
			}
		}
		var subMap map[int64][]int64
		if pkg != nil && (len(pkg.SubscribeSpeedLimits) > 0 || len(pkg.SubscribeDeviceLimits) > 0) && len(pkg.SubscribeFileIDs) > 0 {
			if _, ok := pkgSubNodeCache[pkg.ID]; !ok {
				m, _ := p.repo.GetPackageSubscribeNodeMap(ctx, pkg.SubscribeFileIDs)
				pkgSubNodeCache[pkg.ID] = m
			}
			subMap = pkgSubNodeCache[pkg.ID]
		}
		speedMbps, deviceLimit := resolveLimitWithSubscriptions(user, pkg, subMap, ref.NodeID, ref.ParentID)
		packageExpired := user.AuthorizationMode == storage.AuthorizationModePackage && !packageAssignmentActive(*user, now)
		nodeTrafficDenied := (!packageExpired && pkg != nil && (pkgQuotaByUser[sa.Username].NodeModuleOver || pkgQuotaByUser[sa.Username].SubscribeNodeDenied[ref.NodeID])) ||
			userNodeTrafficExceeded(user, pkg, nodeTrafficUsage[sa.Username], ref.NodeID)
		speedBytes := limiterSpeedBytes(speedMbps)
		// A routed client that is being revoked (or belongs to a disabled/deleting
		// account) must remain explicitly denied until the remote rule and client
		// removal are acknowledged. The row is intentionally still returned by
		// the repository while revoke_pending=1 so a checked snapshot can replace
		// the prior normal bucket instead of silently dropping it.
		subaccountDenied := !user.IsActive || overLimitUsers[sa.Username] || sa.RevokePending || nodeTrafficDenied || packageExpired ||
			pendingDisableUsers[sa.Username] || pendingDeletionUsers[sa.Username]
		if subaccountDenied {
			speedBytes = revocationResidualDenySpeedBytes
			deviceLimit = revocationResidualDenyConnectionLimit
		}
		// 路由出站的 group 归到**父物理节点**(ref.ParentID),从而与父节点及其它路由出站共享连接配额。
		physID := ref.ParentID
		if physID == 0 {
			physID = ref.NodeID // 兜底:父未知时按自身,避免 group="user|0" 把不同节点误并
		}
		if !recordEmittedTagEmail(sa.InboundTag, sa.Email) {
			continue
		}
		tagUsers[sa.InboundTag] = append(tagUsers[sa.InboundTag], WSUserLimitInfo{
			Email:       sa.Email,
			SpeedLimit:  speedBytes,
			DeviceLimit: deviceLimit,
			Denied:      subaccountDenied,
			ConnGroup:   connGroupKey(user.Username, physID),
		})
		if user.PackageID > 0 {
			if tagPkgIDs[sa.InboundTag] == nil {
				tagPkgIDs[sa.InboundTag] = make(map[int64]bool)
			}
			tagPkgIDs[sa.InboundTag][user.PackageID] = true
		}
	}

	// Base creation-time / imported owner credentials in desired or snapshot inbound JSON,
	// plus routed admin placeholders, so owner traffic (such as admin) also gets ConnGroup entries.
	if len(physicalOwnersByTag) > 0 || len(routedAdminTargets) > 0 {
		allUsers, _ := p.repo.ListUsers(ctx, 100000)
		allUsersByEmail := make(map[string]string, len(allUsers))
		for _, u := range allUsers {
			if u.Email != "" {
				allUsersByEmail[u.Email] = u.Username
			}
		}
		allSubaccountEmails := make(map[string]bool)
		if allSubs, sErr := p.repo.ListAllSubaccounts(ctx); sErr == nil {
			for _, sub := range allSubs {
				if sub.Email != "" {
					allSubaccountEmails[sub.Email] = true
				}
			}
		}
		desiredByTag := make(map[string]storage.DesiredInbound)
		if desiredList, dErr := p.repo.ListActiveDesiredInbounds(ctx, serverID); dErr == nil {
			for _, d := range desiredList {
				desiredByTag[d.InboundTag] = d
			}
		}
		var snapshotInbounds map[string][]limiterSnapshotInboundClient
		loadSnapshotInbounds := func() map[string][]limiterSnapshotInboundClient {
			if snapshotInbounds != nil {
				return snapshotInbounds
			}
			snapshotInbounds = make(map[string][]limiterSnapshotInboundClient)
			if snap, sErr := p.repo.GetCurrentXraySnapshot(ctx, serverID); sErr == nil && snap != nil {
				snapshotInbounds = extractSnapshotLimiterClients(snap.ConfigJSON)
			}
			return snapshotInbounds
		}

		ownerTags := make([]string, 0, len(physicalOwnersByTag))
		for tag := range physicalOwnersByTag {
			ownerTags = append(ownerTags, tag)
		}
		sort.Strings(ownerTags)
		for _, tag := range ownerTags {
			var ownerNode physicalOwnerNode
			var ownerFound bool
			for _, candidate := range physicalOwnersByTag[tag] {
				ownerUser := userMap[candidate.username]
				if ownerUser != nil && ownerUser.IsActive &&
					!pendingDeletionUsers[candidate.username] &&
					!pendingDisableUsers[candidate.username] &&
					!overLimitUsers[candidate.username] {
					ownerNode = candidate
					ownerFound = true
					break
				}
			}
			if !ownerFound || canonicalManagedProtocol(ownerNode.protocol) == "wireguard" {
				continue
			}

			var clientEmails []string
			protocol := canonicalManagedProtocol(ownerNode.protocol)
			if desired, ok := desiredByTag[tag]; ok {
				proto, emails := extractInboundLimiterClients(string(desired.InboundJSON))
				if proto != "" {
					protocol = canonicalManagedProtocol(proto)
				}
				clientEmails = emails
			} else if existingDesired, gErr := p.repo.GetDesiredInbound(ctx, serverID, tag); gErr == nil && existingDesired == nil {
				for _, item := range loadSnapshotInbounds()[tag] {
					if item.protocol != "" {
						protocol = canonicalManagedProtocol(item.protocol)
					}
					clientEmails = append(clientEmails, item.email)
				}
			}
			if protocol == "wireguard" {
				continue
			}

			for _, clientEmail := range clientEmails {
				if clientEmail == "" ||
					strings.HasPrefix(clientEmail, "_admin__") ||
					strings.HasPrefix(clientEmail, "_arcway_wireguard_probe_") ||
					allSubaccountEmails[clientEmail] ||
					allServerConfigEmails[tag][clientEmail] ||
					limiterEmailBelongsToOtherUser(clientEmail, ownerNode.username, allUsers, allUsersByEmail) {
					continue
				}
				if !recordEmittedTagEmail(tag, clientEmail) {
					continue
				}
				tagUsers[tag] = append(tagUsers[tag], WSUserLimitInfo{
					Email:     clientEmail,
					ConnGroup: connGroupKey(ownerNode.username, ownerNode.nodeID),
				})
			}
		}

		for _, target := range routedAdminTargets {
			ownerUser := userMap[target.owner]
			if ownerUser == nil || !ownerUser.IsActive ||
				pendingDeletionUsers[target.owner] || pendingDisableUsers[target.owner] || overLimitUsers[target.owner] {
				continue
			}
			if !recordEmittedTagEmail(target.parentTag, target.email) {
				continue
			}
			tagUsers[target.parentTag] = append(tagUsers[target.parentTag], WSUserLimitInfo{
				Email:     target.email,
				ConnGroup: connGroupKey(target.owner, target.nodeID),
			})
		}
	}

	tags := make([]string, 0, len(tagUsers))
	for tag := range tagUsers {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	payloads := make([]WSLimiterConfigPayload, 0, len(tags))
	for _, tag := range tags {
		users := tagUsers[tag]
		if users == nil {
			users = []WSUserLimitInfo{}
		}
		pkgIDs := make([]int64, 0, len(tagPkgIDs[tag]))
		for pkgID := range tagPkgIDs[tag] {
			pkgIDs = append(pkgIDs, pkgID)
		}
		sort.Slice(pkgIDs, func(i, j int) bool { return pkgIDs[i] < pkgIDs[j] })
		var rules []storage.AutoSpeedLimitRule
		seenRules := make(map[storage.AutoSpeedLimitRule]bool)
		for _, pkgID := range pkgIDs {
			if pkg, ok := pkgCache[pkgID]; ok && len(pkg.AutoSpeedRules) > 0 {
				for _, r := range pkg.AutoSpeedRules {
					if !seenRules[r] {
						seenRules[r] = true
						rules = append(rules, r)
					}
				}
			}
		}
		peerAddresses := make([]string, 0, len(tagWireGuardPeers[tag]))
		for address := range tagWireGuardPeers[tag] {
			peerAddresses = append(peerAddresses, address)
		}
		sort.Strings(peerAddresses)
		peers := make([]WSWireGuardPeerIdentity, 0, len(peerAddresses))
		for _, address := range peerAddresses {
			peers = append(peers, WSWireGuardPeerIdentity{Address: address, Email: tagWireGuardPeers[tag][address]})
		}
		payloads = append(payloads, WSLimiterConfigPayload{
			InboundTag:     tag,
			Users:          users,
			WireGuardPeers: peers,
			AutoSpeedRules: rules,
		})
	}
	forwardingSnapshots, err := p.buildForwardingLimiterSnapshots(ctx, serverID)
	if err != nil {
		return nil, err
	}
	existingTags := make(map[string]bool, len(payloads))
	for _, payload := range payloads {
		existingTags[payload.InboundTag] = true
	}
	for _, payload := range forwardingSnapshots {
		if existingTags[payload.InboundTag] {
			return nil, fmt.Errorf("forwarding inbound tag %s conflicts with an existing limiter snapshot", payload.InboundTag)
		}
		existingTags[payload.InboundTag] = true
		payloads = append(payloads, payload)
	}
	sort.Slice(payloads, func(i, j int) bool { return payloads[i].InboundTag < payloads[j].InboundTag })

	return payloads, nil
}

func hasLegacyPackageInboundAccessIgnoringOverLimit(ctx context.Context, repo *storage.TrafficRepository, username string, serverID int64, inboundTag string, now time.Time) (bool, *time.Time, error) {
	return hasLegacyPackageInboundAccessIgnoringOverLimitProtocol(ctx, repo, username, serverID, inboundTag, "", now)
}

func hasLegacyPackageInboundAccessIgnoringOverLimitProtocol(ctx context.Context, repo *storage.TrafficRepository, username string, serverID int64, inboundTag, protocol string, now time.Time) (bool, *time.Time, error) {
	if repo == nil || strings.TrimSpace(username) == "" || serverID <= 0 || strings.TrimSpace(inboundTag) == "" {
		return false, nil, storage.ErrManagedInvalidArgument
	}
	user, err := repo.GetUser(ctx, username)
	if err != nil {
		return false, nil, err
	}
	if !packageAssignmentActive(user, now) {
		return false, nil, nil
	}
	pkg, err := repo.GetPackage(ctx, user.PackageID)
	if err != nil {
		return false, nil, err
	}
	server, err := repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return false, nil, err
	}
	for _, nodeID := range pkg.Nodes {
		node, nodeErr := repo.GetNodeByID(ctx, nodeID)
		if nodeErr != nil {
			continue
		}
		if node.Enabled && node.NodeType != "routed" && supportsPerUserInboundCredential(node.Protocol) &&
			node.OriginalServer == server.Name && node.InboundTag == inboundTag &&
			(strings.TrimSpace(protocol) == "" || canonicalManagedProtocol(node.Protocol) == canonicalManagedProtocol(protocol)) {
			if canonicalManagedProtocol(node.Protocol) == "wireguard" {
				provisionable, provenanceErr := repo.ManagedWireGuardNodeAuthorityProvisionable(ctx, node.ID)
				if provenanceErr != nil {
					return false, nil, provenanceErr
				}
				if !provisionable {
					continue
				}
			}
			if user.PackageEndDate == nil {
				return true, nil, nil
			}
			expires := user.PackageEndDate.UTC()
			return true, &expires, nil
		}
	}
	return false, nil, nil
}

func wireGuardLimiterAddresses(credentialJSON string) ([]string, error) {
	var credential struct {
		Address []string `json:"address"`
	}
	if err := json.Unmarshal([]byte(credentialJSON), &credential); err != nil {
		return nil, fmt.Errorf("parse credential: %w", err)
	}
	if len(credential.Address) == 0 {
		return nil, errors.New("credential has no tunnel address")
	}
	addresses := make([]string, 0, len(credential.Address))
	seen := make(map[string]struct{}, len(credential.Address))
	for _, raw := range credential.Address {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
			return nil, fmt.Errorf("credential contains invalid host address %q", raw)
		}
		address := prefix.Addr().String() + fmt.Sprintf("/%d", prefix.Bits())
		if _, ok := seen[address]; ok {
			continue
		}
		seen[address] = struct{}{}
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	return addresses, nil
}

// ensureEmptyLimiterSnapshots adds an explicit empty user list for every
// inbound reported by the Agent. Existing payloads win, so active limits are
// never overwritten while stale Agent-only entries are still cleared.
func ensureEmptyLimiterSnapshots(configs []WSLimiterConfigPayload, inboundTags []string) []WSLimiterConfigPayload {
	byTag := make(map[string]WSLimiterConfigPayload, len(configs)+len(inboundTags))
	for _, cfg := range configs {
		tag := strings.TrimSpace(cfg.InboundTag)
		if tag == "" {
			continue
		}
		cfg.InboundTag = tag
		if cfg.Users == nil {
			cfg.Users = []WSUserLimitInfo{}
		}
		if cfg.WireGuardPeers == nil {
			cfg.WireGuardPeers = []WSWireGuardPeerIdentity{}
		}
		byTag[tag] = cfg
	}
	for _, rawTag := range inboundTags {
		tag := strings.TrimSpace(rawTag)
		if tag == "" {
			continue
		}
		if _, ok := byTag[tag]; !ok {
			byTag[tag] = WSLimiterConfigPayload{InboundTag: tag, Users: []WSUserLimitInfo{}, WireGuardPeers: []WSWireGuardPeerIdentity{}}
		}
	}
	tags := make([]string, 0, len(byTag))
	for tag := range byTag {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	out := make([]WSLimiterConfigPayload, 0, len(tags))
	for _, tag := range tags {
		out = append(out, byTag[tag])
	}
	return out
}

func decodeInboundTags(body []byte) []string {
	var response struct {
		Success  bool                     `json:"success"`
		Inbounds []map[string]interface{} `json:"inbounds"`
	}
	if err := json.Unmarshal(body, &response); err != nil || !response.Success {
		return nil
	}
	tags := make([]string, 0, len(response.Inbounds))
	for _, inbound := range response.Inbounds {
		if tag, _ := inbound["tag"].(string); strings.TrimSpace(tag) != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}

// listServerInboundTags asks the Agent for its current inbound set. WS RPC is
// preferred for push-only servers; HTTP remains the compatibility fallback.
func (p *LimiterConfigPusher) listServerInboundTags(ctx context.Context, server *storage.RemoteServer) []string {
	if p.wsHandler != nil {
		if _, body, err := p.wsHandler.CallAgent(ctx, server.ID, http.MethodGet, "/api/child/inbounds", "", nil, 12*time.Second); err == nil {
			return decodeInboundTags(body)
		}
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+server.Token)
	hdr.Set("User-Agent", version.AgentUserAgent)
	resp, err := tryHTTPWithFallback(ctx, p.httpClient, server, http.MethodGet, "/api/child/inbounds", nil, hdr)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil
	}
	return decodeInboundTags(body)
}

func (p *LimiterConfigPusher) PushToServer(ctx context.Context, serverID int64) {
	if p == nil || p.repo == nil {
		log.Printf("[LimiterPush] Failed to push config for server %d: limiter pusher is not available", serverID)
		return
	}
	err := p.repo.WithRemoteServerMutationLease(ctx, serverID, func(leasedCtx context.Context) error {
		p.pushToServerLeased(leasedCtx, serverID)
		return nil
	})
	if err != nil {
		log.Printf("[LimiterPush] Failed to push config for server %d: %v", serverID, err)
	}
}

func (p *LimiterConfigPusher) pushToServerLeased(ctx context.Context, serverID int64) {
	_ = p.withServerPushLock(serverID, func() error {
		p.pushToServerLeasedUnlocked(ctx, serverID)
		return nil
	})
}

func (p *LimiterConfigPusher) pushToServerLeasedUnlocked(ctx context.Context, serverID int64) {
	server, configs, err := p.buildServerLimiterSnapshots(ctx, serverID)
	if err != nil {
		log.Printf("[LimiterPush] Failed to push config for server %d: %v", serverID, err)
		return
	}
	// Legacy package refreshes remain best-effort and retain the published
	// one-way WS protocol. Managed provisioning uses PushToServerChecked below.
	if p.wsHandler != nil {
		if _, ok := p.wsHandler.GetConnectionByServerID(serverID); ok {
			if err := p.requireLimiterCapabilities(ctx, server, configs); err != nil {
				log.Printf("[LimiterPush] Refusing unsupported limiter snapshot for server %d: %v", serverID, err)
				return
			}
			if err := p.wsHandler.SendLimiterConfig(serverID, configs); err == nil {
				return
			} else {
				log.Printf("[LimiterPush] WebSocket send failed for server %d (%v), falling back to HTTP", serverID, err)
			}
		}
	}
	if err := p.pushViaHTTP(ctx, server, configs); err != nil {
		log.Printf("[LimiterPush] Failed to push config for server %d: %v", serverID, err)
	}
}

// withServerPushLock serializes the snapshot read with its complete delivery.
// Remote mutation leases are intentionally shared, so they cannot prevent an
// older limiter snapshot from being acknowledged after a newer one.
func (p *LimiterConfigPusher) withServerPushLock(serverID int64, fn func() error) error {
	lockValue, _ := p.serverPushLocks.LoadOrStore(serverID, &sync.Mutex{})
	lock := lockValue.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()
	return fn()
}

func (p *LimiterConfigPusher) buildServerLimiterSnapshots(ctx context.Context, serverID int64) (*storage.RemoteServer, []WSLimiterConfigPayload, error) {
	if p == nil || p.repo == nil {
		return nil, nil, fmt.Errorf("limiter pusher is not available")
	}
	server, err := p.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return nil, nil, err
	}
	if server.XrayMode != "embedded" {
		return nil, nil, fmt.Errorf("server %d is not using embedded Xray", serverID)
	}

	if p.capabilityManager != nil {
		if !p.capabilityManager.HasFeature(capabilities.FeatureLimiter) || !p.capabilityManager.HasFeature(capabilities.FeatureEmbeddedXray) {
			return nil, nil, fmt.Errorf("limiter capability is unavailable")
		}
	}

	configs, err := p.BuildLimiterConfigForServer(ctx, serverID)
	if err != nil {
		return nil, nil, err
	}
	configs = ensureEmptyLimiterSnapshots(configs, p.listServerInboundTags(ctx, server))
	if len(configs) == 0 {
		return nil, nil, fmt.Errorf("server %d has no limiter snapshot", serverID)
	}
	return server, configs, nil
}

// PushToServerChecked returns only after every full-replace limiter snapshot
// has received an application ACK. A successful WebSocket write is not an ACK.
// Managed provisioning uses this as the final gate before add-client.
func (p *LimiterConfigPusher) PushToServerChecked(ctx context.Context, serverID int64) error {
	if p == nil || p.repo == nil {
		return fmt.Errorf("limiter pusher is not available")
	}
	return p.repo.WithRemoteServerMutationLease(ctx, serverID, func(leasedCtx context.Context) error {
		return p.pushToServerCheckedLeased(leasedCtx, serverID)
	})
}

func (p *LimiterConfigPusher) pushToServerCheckedLeased(ctx context.Context, serverID int64) error {
	return p.withServerPushLock(serverID, func() error {
		return p.pushToServerCheckedLeasedUnlocked(ctx, serverID)
	})
}

func (p *LimiterConfigPusher) pushToServerCheckedLeasedUnlocked(ctx context.Context, serverID int64) error {
	server, configs, err := p.buildServerLimiterSnapshots(ctx, serverID)
	if err != nil {
		return err
	}
	// Prefer WS RPC because the reply is produced after the Agent's HTTP handler
	// returns. If the transport disappears, replay the full snapshots over HTTP.
	if p.wsHandler != nil {
		if connection, ok := p.wsHandler.GetConnectionByServerID(serverID); ok && connection.Capabilities.RPC {
			if err := p.requireLimiterCapabilities(ctx, server, configs); err != nil {
				return err
			}
			for _, cfg := range configs {
				body, marshalErr := json.Marshal(cfg)
				if marshalErr != nil {
					return marshalErr
				}
				status, ackBody, callErr := p.wsHandler.CallAgent(ctx, serverID, http.MethodPost,
					"/api/child/limiter", "", body, 15*time.Second)
				if callErr != nil {
					if errors.Is(callErr, ErrWSRPCUnavailable) {
						log.Printf("[LimiterPush] ACK RPC unavailable for server %d (%v), replaying via HTTP", serverID, callErr)
						return p.pushViaHTTPChecked(ctx, server, configs)
					}
					return fmt.Errorf("limiter replace RPC failed: %w", callErr)
				}
				if status != http.StatusOK {
					return fmt.Errorf("limiter replace RPC returned status %d", status)
				}
				if err := validateLimiterReplaceACK(ackBody); err != nil {
					return err
				}
			}
			return nil
		}
	}

	return p.pushViaHTTPChecked(ctx, server, configs)
}

func validateLimiterReplaceACK(body []byte) error {
	var ack struct {
		Success        bool   `json:"success"`
		Warning        string `json:"warning"`
		RuntimeWarning string `json:"runtime_warning"`
	}
	if err := json.Unmarshal(body, &ack); err != nil {
		return fmt.Errorf("invalid limiter replace ACK: %w", err)
	}
	if !ack.Success {
		return fmt.Errorf("limiter replace was not acknowledged")
	}
	if warning := strings.TrimSpace(ack.Warning); warning != "" {
		return fmt.Errorf("limiter replace persistence warning: %s", warning)
	}
	if warning := strings.TrimSpace(ack.RuntimeWarning); warning != "" {
		return fmt.Errorf("limiter replace runtime warning: %s", warning)
	}
	return nil
}

func limiterSnapshotsContainDenied(configs []WSLimiterConfigPayload) bool {
	for _, config := range configs {
		for _, user := range config.Users {
			if user.Denied {
				return true
			}
		}
	}
	return false
}

func limiterSnapshotsContainForwardingSpeed(configs []WSLimiterConfigPayload) bool {
	for _, config := range configs {
		if config.InboundSharedLimit && config.NodeLimit > 0 {
			return true
		}
	}
	return false
}

// requireLimiterCapabilities prevents a legacy Agent from acknowledging a
// payload while silently ignoring a mandatory policy field. An active WS
// handshake is authoritative; otherwise system/info is probed before HTTP.
func (p *LimiterConfigPusher) requireLimiterCapabilities(ctx context.Context, server *storage.RemoteServer, configs []WSLimiterConfigPayload) error {
	requireDenied := limiterSnapshotsContainDenied(configs)
	requireForwardingSpeed := limiterSnapshotsContainForwardingSpeed(configs)
	if !requireDenied && !requireForwardingSpeed {
		return nil
	}
	if p == nil {
		return errors.New("verify limiter_denied_v1 capability: limiter pusher is unavailable")
	}
	if server == nil {
		return errors.New("verify limiter_denied_v1 capability: remote server is unavailable")
	}
	if p.wsHandler != nil {
		if connection, connected := p.wsHandler.GetConnectionByServerID(server.ID); connected {
			if requireDenied && !connection.Capabilities.LimiterDeniedV1 {
				return errors.New("Agent lacks limiter_denied_v1 capability; upgrade and reconnect relaydock-agent")
			}
			if requireForwardingSpeed && !connection.Capabilities.ForwardingSpeedLimitV1 {
				return errors.New("Agent lacks forwarding_speed_limit_v1 capability; upgrade and reconnect relaydock-agent")
			}
			return nil
		}
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+server.Token)
	hdr.Set("User-Agent", version.AgentUserAgent)
	resp, err := tryHTTPWithFallback(ctx, p.httpClient, server, http.MethodGet, "/api/child/system/info", nil, hdr)
	if err != nil {
		return fmt.Errorf("verify Agent limiter capabilities: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	closeErr := resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read Agent limiter capabilities: %w", readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close Agent limiter capability response: %w", closeErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("verify Agent limiter capabilities returned HTTP %d", resp.StatusCode)
	}
	var info struct {
		Success      bool              `json:"success"`
		Capabilities AgentCapabilities `json:"capabilities"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return fmt.Errorf("decode Agent limiter capabilities: %w", err)
	}
	if !info.Success {
		return errors.New("Agent limiter capability probe was not acknowledged")
	}
	if requireDenied && !info.Capabilities.LimiterDeniedV1 {
		return errors.New("Agent lacks limiter_denied_v1 capability; upgrade relaydock-agent")
	}
	if requireForwardingSpeed && !info.Capabilities.ForwardingSpeedLimitV1 {
		return errors.New("Agent lacks forwarding_speed_limit_v1 capability; upgrade relaydock-agent")
	}
	return nil
}

func (p *LimiterConfigPusher) pushViaHTTP(ctx context.Context, server *storage.RemoteServer, configs []WSLimiterConfigPayload) error {
	if err := p.requireLimiterCapabilities(ctx, server, configs); err != nil {
		return err
	}
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Authorization", "Bearer "+server.Token)
	hdr.Set("User-Agent", version.AgentUserAgent)

	var firstErr error
	for _, cfg := range configs {
		body, err := json.Marshal(cfg)
		if err != nil {
			log.Printf("[LimiterPush] Failed to marshal config for server %s: %v", server.Name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		// tryHTTPWithFallback 内部 v4-first → v6-fallback,消灭旧 strings.LastIndex IPv6 截断 bug
		resp, err := tryHTTPWithFallback(ctx, p.httpClient, server, http.MethodPost, "/api/child/limiter", body, hdr)
		if err != nil {
			log.Printf("[LimiterPush] HTTP push failed for server %s: %v", server.Name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			log.Printf("[LimiterPush] HTTP push returned %d for server %s", resp.StatusCode, server.Name)
			if firstErr == nil {
				firstErr = fmt.Errorf("limiter push returned HTTP %d", resp.StatusCode)
			}
		}
	}
	return firstErr
}

func (p *LimiterConfigPusher) pushViaHTTPChecked(ctx context.Context, server *storage.RemoteServer, configs []WSLimiterConfigPayload) error {
	if err := p.requireLimiterCapabilities(ctx, server, configs); err != nil {
		return err
	}
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Authorization", "Bearer "+server.Token)
	hdr.Set("User-Agent", version.AgentUserAgent)

	for _, cfg := range configs {
		body, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		resp, err := tryHTTPWithFallback(ctx, p.httpClient, server, http.MethodPost, "/api/child/limiter", body, hdr)
		if err != nil {
			return fmt.Errorf("limiter replace HTTP request failed: %w", err)
		}
		ackBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		closeErr := resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read limiter replace ACK: %w", readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close limiter replace ACK: %w", closeErr)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("limiter replace returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(ackBody)))
		}
		if err := validateLimiterReplaceACK(ackBody); err != nil {
			return err
		}
	}
	return nil
}

func (p *LimiterConfigPusher) collectServerIDsForUser(ctx context.Context, username string, strict bool) ([]int64, error) {
	configs, err := p.repo.GetUserInboundConfigs(ctx, username)
	if err != nil {
		return nil, err
	}
	serverIDs := make(map[int64]bool)
	for _, c := range configs {
		if c.ServerID > 0 {
			serverIDs[c.ServerID] = true
		}
	}
	// 只有 routed 子账号、没有物理 inbound 的用户,上面查不到 server —— 补上子账号所在 server。
	if subIDs, err := p.repo.ListServerIDsForUserSubaccounts(ctx, username); err == nil {
		for _, sid := range subIDs {
			if sid > 0 {
				serverIDs[sid] = true
			}
		}
	} else if strict {
		return nil, err
	}
	if grants, err := p.repo.ListUserServerGrants(ctx, username); err == nil {
		for _, grant := range grants {
			if grant.ServerID > 0 {
				serverIDs[grant.ServerID] = true
			}
		}
	} else if strict {
		return nil, err
	}
	if forwards, err := p.repo.ListUserForwards(ctx, username); err == nil {
		for _, forward := range forwards {
			// Limiter snapshots live on every entry-group member server.
			for _, hop := range forward.Hops {
				if hop.Position == 0 && hop.ServerID > 0 {
					serverIDs[hop.ServerID] = true
				}
			}
		}
	} else if strict {
		return nil, err
	}
	ordered := make([]int64, 0, len(serverIDs))
	for sid := range serverIDs {
		ordered = append(ordered, sid)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	return ordered, nil
}

func (p *LimiterConfigPusher) PushToAllServersForPackage(ctx context.Context, packageID int64) {
	if p.capabilityManager != nil && !p.capabilityManager.HasFeature(capabilities.FeatureLimiter) {
		return
	}
	users, err := p.repo.ListUsersWithPackage(ctx)
	if err != nil {
		return
	}

	serverIDSet := make(map[int64]bool)
	for _, u := range users {
		if u.PackageID != packageID {
			continue
		}
		userServers, err := p.collectServerIDsForUser(ctx, u.Username, false)
		if err != nil {
			continue
		}
		for _, sid := range userServers {
			serverIDSet[sid] = true
		}
	}

	ordered := make([]int64, 0, len(serverIDSet))
	for sid := range serverIDSet {
		ordered = append(ordered, sid)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, sid := range ordered {
		p.PushToServer(ctx, sid)
	}
}

func (p *LimiterConfigPusher) PushToAllServersForUser(ctx context.Context, username string) {
	if p.capabilityManager != nil && !p.capabilityManager.HasFeature(capabilities.FeatureLimiter) {
		return
	}
	ordered, err := p.collectServerIDsForUser(ctx, username, false)
	if err != nil {
		return
	}
	for _, sid := range ordered {
		p.PushToServer(ctx, sid)
	}
}

// PushToAllServersForUserChecked publishes a quota transition and only returns
// after each affected Agent has acknowledged the full-replace snapshot.
func (p *LimiterConfigPusher) PushToAllServersForUserChecked(ctx context.Context, username string) error {
	if p == nil || p.repo == nil {
		return errors.New("limiter pusher is unavailable")
	}
	if p.capabilityManager != nil && !p.capabilityManager.HasFeature(capabilities.FeatureLimiter) {
		return errors.New("limiter capability is unavailable")
	}
	ordered, err := p.collectServerIDsForUser(ctx, username, true)
	if err != nil {
		return err
	}
	var joined error
	for _, serverID := range ordered {
		if err := p.PushToServerChecked(ctx, serverID); err != nil {
			joined = errors.Join(joined, fmt.Errorf("server %d: %w", serverID, err))
		}
	}
	return joined
}

// PushToAllEmbeddedServers 给所有 embedded 模式远程服务器重推限速配置。
func (p *LimiterConfigPusher) PushToAllEmbeddedServers(ctx context.Context) {
	if p.capabilityManager != nil && !p.capabilityManager.HasFeature(capabilities.FeatureLimiter) {
		return
	}
	servers, err := p.repo.ListRemoteServers(ctx)
	if err != nil {
		return
	}
	for _, s := range servers {
		if s.XrayMode == "embedded" {
			p.PushToServer(ctx, s.ID)
		}
	}
}


type limiterSnapshotInboundClient struct {
	protocol string
	email    string
}

func extractLimiterCredentialEmail(credentialJSON string) string {
	if strings.TrimSpace(credentialJSON) == "" {
		return ""
	}
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(credentialJSON), &obj); err != nil {
		return ""
	}
	email, _ := obj["email"].(string)
	return strings.TrimSpace(email)
}

func extractInboundLimiterClients(inboundJSON string) (string, []string) {
	if strings.TrimSpace(inboundJSON) == "" {
		return "", nil
	}
	var doc struct {
		Protocol string                 `json:"protocol"`
		Settings map[string]interface{} `json:"settings"`
	}
	if err := json.Unmarshal([]byte(inboundJSON), &doc); err != nil || doc.Settings == nil {
		return doc.Protocol, nil
	}
	var emails []string
	seen := make(map[string]bool)
	for _, listKey := range []string{"clients", "users", "accounts", "peers"} {
		rawList, ok := doc.Settings[listKey]
		if !ok {
			continue
		}
		items, ok := rawList.([]interface{})
		if !ok {
			continue
		}
		for _, item := range items {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			em, _ := m["email"].(string)
			em = strings.TrimSpace(em)
			if em != "" && !seen[em] {
				seen[em] = true
				emails = append(emails, em)
			}
		}
	}
	return doc.Protocol, emails
}

func extractSnapshotLimiterClients(configJSON string) map[string][]limiterSnapshotInboundClient {
	if strings.TrimSpace(configJSON) == "" {
		return nil
	}
	var root struct {
		Inbounds []json.RawMessage `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return nil
	}
	out := make(map[string][]limiterSnapshotInboundClient, len(root.Inbounds))
	for _, raw := range root.Inbounds {
		var header struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(raw, &header); err != nil || strings.TrimSpace(header.Tag) == "" {
			continue
		}
		proto, emails := extractInboundLimiterClients(string(raw))
		tag := strings.TrimSpace(header.Tag)
		for _, email := range emails {
			out[tag] = append(out[tag], limiterSnapshotInboundClient{protocol: proto, email: email})
		}
	}
	return out
}

func limiterEmailBelongsToOtherUser(email, ownerUsername string, users []storage.User, usersByEmail map[string]string) bool {
	if matchedUser, ok := usersByEmail[email]; ok && matchedUser != ownerUsername {
		return true
	}
	bestMatch := ""
	bestPrefixLen := 0
	for _, u := range users {
		if email == u.Username {
			return u.Username != ownerUsername
		}
		if len(u.Username) > bestPrefixLen && strings.HasPrefix(email, u.Username+"__") {
			bestPrefixLen = len(u.Username)
			bestMatch = u.Username
		}
	}
	if bestMatch != "" && bestMatch != ownerUsername {
		return true
	}
	return false
}
