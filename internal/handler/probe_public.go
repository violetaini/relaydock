package handler

import (
	"fmt"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

// ProbePublicHandler provides a read-only public status feed which can be
// presented as a neutral monitoring page.  Public data is constructed from an
// explicit DTO below; remote-server structs must never be encoded directly.
type ProbePublicHandler struct {
	repo       *storage.TrafficRepository
	wsHandler  *RemoteWSHandler
	probeStore *ProbeMetricsStore
	cacheMu    sync.Mutex
	cache      map[string]any
	cacheUntil time.Time
}

// A public probe normally uses its shared WebSocket broadcast. This small
// server-side cache only protects the unauthenticated HTTP fallback from
// repeatedly scanning SQLite during a direct request burst; it is far shorter
// than the browser's five-second fallback interval.
const probePublicCacheTTL = 250 * time.Millisecond

// NewProbePublicHandler keeps the former two-argument call form working while
// allowing the server to inject the live metrics store.  The store is optional
// so existing deployments continue serving the first-generation payload until
// their Agent starts reporting system metrics.
func NewProbePublicHandler(repo *storage.TrafficRepository, ws *RemoteWSHandler, stores ...*ProbeMetricsStore) *ProbePublicHandler {
	h := &ProbePublicHandler{repo: repo, wsHandler: ws}
	if len(stores) > 0 {
		h.probeStore = stores[0]
	}
	if repo != nil {
		go func() {
			time.Sleep(1 * time.Second)
			if servers, err := repo.ListRemoteServers(context.Background()); err == nil {
				for _, s := range servers {
					if s.IPAddress != "" {
						_ = getGeoIPCountryCode(s.IPAddress)
					}
					if s.IPAddressV6 != "" {
						_ = getGeoIPCountryCode(s.IPAddressV6)
					}
				}
			}
		}()
	}
	return h
}

// probeServer is the complete public allowlist.  Keep IDs, addresses, tokens,
// domains, inbound configuration, timestamps and reset policy out of this
// type.  Optional fields disappear when their display setting is disabled or
// when neither a live value nor an allowed last sample is available.
type probeServer struct {
	Name          string `json:"name,omitempty"`
	MonitoringKey string `json:"monitoring_key,omitempty"`
	CountryCode   string `json:"country_code,omitempty"`
	UploadSpeed   *int64 `json:"upload_speed,omitempty"`
	DownloadSpeed *int64 `json:"download_speed,omitempty"`
	TrafficUsed   *int64 `json:"traffic_used,omitempty"`
	TrafficLimit  *int64 `json:"traffic_limit,omitempty"`
	Online        bool   `json:"online"`

	CPUPct    *float64 `json:"cpu_pct,omitempty"`
	LoadAvg   string   `json:"loadavg,omitempty"`
	MemUsed   *int64   `json:"mem_used,omitempty"`
	MemTotal  *int64   `json:"mem_total,omitempty"`
	MemPct    *float64 `json:"mem_pct,omitempty"`
	DiskUsed  *int64   `json:"disk_used,omitempty"`
	DiskTotal *int64   `json:"disk_total,omitempty"`
	DiskPct   *float64 `json:"disk_pct,omitempty"`
	OSName    string   `json:"os_name,omitempty"`
	OSVersion string   `json:"os_version,omitempty"`
	HostArch  string   `json:"host_arch,omitempty"`
	CPUModel  string   `json:"cpu_model,omitempty"`
	CPUCores     int      `json:"cpu_cores,omitempty"`
	UptimeSec    *int64   `json:"uptime_sec,omitempty"`
	Price        *float64 `json:"price,omitempty"`
	Currency     string   `json:"currency,omitempty"`
	BillingCycle int      `json:"billing_cycle,omitempty"`
	ExpiredAt    string   `json:"expired_at,omitempty"`
	AutoRenewal  bool     `json:"auto_renewal,omitempty"`
	Streaming    []publicStreaming `json:"streaming,omitempty"`
}

type publicStreamingStack struct {
	Status string `json:"status"`
	Region string `json:"region,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type publicStreaming struct {
	Service string                `json:"service"`
	Status  string                `json:"status"`
	Region  string                `json:"region,omitempty"`
	Detail  string                `json:"detail,omitempty"`
	IPv4    *publicStreamingStack `json:"ipv4,omitempty"`
	IPv6    *publicStreamingStack `json:"ipv6,omitempty"`
}

// InvalidateCache clears the cached public probe payload so billing or metadata edits show up immediately.
func (h *ProbePublicHandler) InvalidateCache() {
	if h == nil {
		return
	}
	h.cacheMu.Lock()
	h.cache = nil
	h.cacheUntil = time.Time{}
	h.cacheMu.Unlock()
}

// ServeHTTP handles GET /api/public/probe-servers.  It intentionally returns
// {enabled:false} instead of an authorization error when the disguise is off,
// preserving the original endpoint contract and not revealing configuration.
func (h *ProbePublicHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	payload, err := h.buildPayload(r.Context())
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false})
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

// buildPayload is deliberately shared by the HTTP fallback and public WS
// broadcast path, so browser transport changes cannot change what is exposed.
func (h *ProbePublicHandler) buildPayload(ctx context.Context) (map[string]any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if h == nil || h.repo == nil {
		return map[string]any{"enabled": false}, nil
	}

	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	now := time.Now()
	if h.cache != nil && now.Before(h.cacheUntil) {
		return h.cache, nil
	}
	payload, err := h.buildPayloadUncached(ctx)
	if err != nil {
		return nil, err
	}
	h.cache = payload
	h.cacheUntil = now.Add(probePublicCacheTTL)
	return payload, nil
}

func (h *ProbePublicHandler) buildPayloadUncached(ctx context.Context) (map[string]any, error) {
	if !probeDisguiseEnabled(ctx, h.repo) {
		return map[string]any{"enabled": false}, nil
	}

	title, _ := h.repo.GetSystemSetting(ctx, probeDisguiseTitleKey)
	logo, _ := h.repo.GetSystemSetting(ctx, probeDisguiseLogoKey)
	blockLogin, _ := h.repo.GetSystemSetting(ctx, probeDisguiseBlockLoginKey)
	showName := h.setting(ctx, probeDisguiseShowNameKey)
	showCPU := h.settingEnabledByDefault(ctx, probeDisguiseMetricCPUKey)
	showMemory := h.settingEnabledByDefault(ctx, probeDisguiseMetricMemKey)
	showDisk := h.settingEnabledByDefault(ctx, probeDisguiseMetricDiskKey)
	// Speed/traffic were always displayed by the old probe endpoint.  Treat an
	// unset value as enabled, so upgrading does not make existing pages sparse.
	trafficRaw, _ := h.repo.GetSystemSetting(ctx, probeDisguiseMetricTrafficKey)
	speedRaw, _ := h.repo.GetSystemSetting(ctx, probeDisguiseMetricSpeedKey)
	showTraffic := trafficRaw != "0"
	showSpeed := speedRaw != "0"

	servers, err := h.repo.ListRemoteServers(ctx)
	if err != nil {
		return nil, err
	}
	if h.probeStore != nil {
		registered := make(map[int64]struct{}, len(servers))
		for _, server := range servers {
			registered[server.ID] = struct{}{}
		}
		h.probeStore.PruneMissing(registered, time.Now())
	}
	selected, selectionConfigured := probeDisguiseServerSelection(ctx, h.repo)
	if !selectionConfigured {
		for _, server := range servers {
			selected[server.ID] = struct{}{}
		}
	}
	publicKey := ""
	if monitoringPublicEnabled(ctx, h.repo) {
		publicKey, _ = h.repo.MonitoringPublicKey(ctx)
	}
	billingMap, _ := h.repo.GetRemoteServerBillingMap(ctx)
	streamingCfg := h.repo.StreamingConfig(ctx)
	streamingStackMode := storage.NormalizeStreamingStackMode(streamingCfg.StackMode)
	streamingPluginEnabled, streamingPluginPublic, streamingErr := h.repo.StreamingSettings(ctx)
	streamingPublic := streamingErr == nil && streamingPluginEnabled && streamingPluginPublic && streamingCfg.Enabled && streamingCfg.Public
	streamingByServer := map[int64][]publicStreaming{}
	if streamingPublic {
		if latest, err := h.repo.LatestStreamingResults(ctx); err == nil {
			byKey := map[string]*publicStreaming{}
			order := map[int64][]string{}
			for _, res := range latest {
				if !streamingCfg.ShowsPublicService(res.Service) {
					continue
				}
				if streamingStackMode == "ipv4" && res.Stack != "ipv4" {
					continue
				}
				if streamingStackMode == "ipv6" && res.Stack != "ipv6" {
					continue
				}
				k := fmt.Sprintf("%d:%s", res.ServerID, res.Service)
				entry, seen := byKey[k]
				if !seen {
					entry = &publicStreaming{Service: res.Service, Status: res.Status, Region: res.Region, Detail: res.Detail}
					byKey[k] = entry
					order[res.ServerID] = append(order[res.ServerID], res.Service)
				}
				stackVal := &publicStreamingStack{Status: res.Status, Region: res.Region, Detail: res.Detail}
				if res.Stack == "ipv4" {
					entry.IPv4 = stackVal
				} else if res.Stack == "ipv6" {
					entry.IPv6 = stackVal
				}
			}
			for serverID, services := range order {
				for _, svc := range services {
					entry := byKey[fmt.Sprintf("%d:%s", serverID, svc)]
					var primary *publicStreamingStack
					switch streamingStackMode {
					case "ipv4":
						primary = entry.IPv4
					case "ipv6":
						primary = entry.IPv6
					default:
						if entry.IPv4 != nil && entry.IPv4.Status != "error" && entry.IPv4.Status != "unsupported" {
							primary = entry.IPv4
						} else if entry.IPv6 != nil && entry.IPv6.Status != "error" && entry.IPv6.Status != "unsupported" {
							primary = entry.IPv6
						} else if entry.IPv4 != nil {
							primary = entry.IPv4
						} else {
							primary = entry.IPv6
						}
					}
					if primary != nil {
						entry.Status = primary.Status
						entry.Region = primary.Region
						entry.Detail = primary.Detail
					}
					streamingByServer[serverID] = append(streamingByServer[serverID], *entry)
				}
			}
		}
	}
	out := make([]probeServer, 0, len(selected))
	for i := range servers {
		server := &servers[i]
		if _, ok := selected[server.ID]; !ok {
			continue
		}

		probe := probeServer{
			Online: (h.wsHandler != nil && h.wsHandler.IsConnected(server.Token)) || server.Status == storage.RemoteServerStatusConnected,
		}
		if b, ok := billingMap[server.ID]; ok {
			if b.Price != 0 {
				price := b.Price
				probe.Price = &price
				probe.Currency = b.Currency
				probe.BillingCycle = b.BillingCycle
			}
			if b.ExpiredAt != "" {
				probe.ExpiredAt = b.ExpiredAt
			}
			if b.AutoRenewal {
				probe.AutoRenewal = true
			}
		}
		// Country code is safe to expose while addresses are not. The resolver
		// only returns a cached two-letter value and queues any slow lookup.
		probe.CountryCode = resolveServerCountryCode(ctx, h.repo, *server)
		if showName {
			probe.Name = server.Name
		}
		if publicKey != "" && !server.IsFederated {
			probe.MonitoringKey = monitoringNodeKey(publicKey, server.ID)
		}
		if showSpeed {
			up, down := server.CurrentUploadSpeed, server.CurrentDownloadSpeed
			probe.UploadSpeed, probe.DownloadSpeed = &up, &down
		}
		if showTraffic {
			used, err := h.repo.GetServerTrafficUsed(ctx, server.ID)
			if err == nil {
				used += server.TrafficUsedOffset
				total := server.TrafficLimit
				probe.TrafficUsed, probe.TrafficLimit = &used, &total
			}
		}
		fillProbeMetrics(ctx, h.repo, h.probeStore, &probe, server.ID,
			showCPU, showMemory, showDisk, probe.MonitoringKey != "")
		var dbHost *storage.RemoteServerHostInfo
		if hostInfoMap, err := h.repo.GetRemoteServerHostInfoMap(ctx); err == nil {
			if info, ok := hostInfoMap[server.ID]; ok {
				dbHost = &info
			}
		}
		applyProbeHostInfoFallback(&probe, h.probeStore, dbHost, server.ID, showCPU)
		if streamingPublic {
			probe.Streaming = streamingByServer[server.ID]
		}
		out = append(out, probe)
	}

	welcomeRaw, _ := h.repo.GetSystemSetting(ctx, probeDisguiseWelcomeKey)
	hitokotoRaw, _ := h.repo.GetSystemSetting(ctx, probeDisguiseHitokotoKey)
	hitokotoAPI, _ := h.repo.GetSystemSetting(ctx, probeDisguiseHitokotoAPIKey)
	if hitokotoAPI == "" {
		hitokotoAPI = defaultHitokotoAPI
	}
	return map[string]any{
		"enabled":         true,
		"show_welcome":    welcomeRaw != "0",
		"hitokoto_enabled": hitokotoRaw != "0",
		"hitokoto_api":    hitokotoAPI,
		"title":           title,
		"logo":            logo,
		"block_login":     blockLogin == "1",
		"show_name":       showName,
		"show_cpu":        showCPU,
		"show_memory":     showMemory,
		"show_disk":       showDisk,
		"show_traffic":    showTraffic,
		"show_speed":      showSpeed,
		"show_ping":            false,
		"show_monitoring":      publicKey != "",
		"show_streaming":       streamingPublic,
		"streaming_stack_mode": streamingStackMode,
		"servers":              out,
	}, nil
}

func (h *ProbePublicHandler) setting(ctx context.Context, key string) bool {
	v, _ := h.repo.GetSystemSetting(ctx, key)
	return v == "1"
}

func (h *ProbePublicHandler) settingEnabledByDefault(ctx context.Context, key string) bool {
	v, _ := h.repo.GetSystemSetting(ctx, key)
	return v != "0"
}

func fillProbeSystemMetrics(dst *probeServer, snapshot ProbeSysSnapshot, showCPU, showMemory, showDisk bool) {
	if snapshot.OSName != "" {
		dst.OSName = snapshot.OSName
	}
	if snapshot.OSVersion != "" {
		dst.OSVersion = snapshot.OSVersion
	}
	if snapshot.HostArch != "" {
		dst.HostArch = snapshot.HostArch
	}
	if dst.Online && snapshot.UptimeSec > 0 {
		uptime := snapshot.UptimeSec
		dst.UptimeSec = &uptime
	}
	if showCPU {
		if snapshot.CPUModel != "" {
			dst.CPUModel = snapshot.CPUModel
		}
		if snapshot.CPUCores > 0 {
			dst.CPUCores = snapshot.CPUCores
		}
	}
	if showCPU && snapshot.HasCPU {
		value := snapshot.CPUPct
		dst.CPUPct = &value
		dst.LoadAvg = snapshot.LoadAvg
	}
	if showMemory && snapshot.HasMem {
		used, total := snapshot.MemUsed, snapshot.MemTotal
		dst.MemUsed, dst.MemTotal = &used, &total
	}
	if showDisk && snapshot.HasDisk {
		used, total := snapshot.DiskUsed, snapshot.DiskTotal
		dst.DiskUsed, dst.DiskTotal = &used, &total
	}
}

func applyProbeHostInfoFallback(dst *probeServer, store *ProbeMetricsStore, dbHost *storage.RemoteServerHostInfo, serverID int64, showCPU bool) {
	fillFrom := func(info storage.RemoteServerHostInfo) {
		if dst.OSName == "" && info.OSName != "" {
			dst.OSName = sanitizeProbeOSName(info.OSName)
		}
		if dst.OSVersion == "" && info.OSVersion != "" {
			dst.OSVersion = sanitizeProbeText(info.OSVersion, 96)
		}
		if dst.HostArch == "" && info.HostArch != "" {
			dst.HostArch = sanitizeProbeOSName(info.HostArch)
		}
		if showCPU {
			if dst.CPUModel == "" && info.CPUModel != "" {
				dst.CPUModel = sanitizeProbeCPUModel(info.CPUModel)
			}
			if dst.CPUCores == 0 && info.CPUCores > 0 && info.CPUCores <= 4096 {
				dst.CPUCores = info.CPUCores
			}
		}
	}
	if info, ok := store.HostInfo(serverID); ok {
		fillFrom(info)
	}
	if dbHost != nil {
		fillFrom(*dbHost)
	}
}

func fillProbeMetrics(ctx context.Context, repo *storage.TrafficRepository, store *ProbeMetricsStore, dst *probeServer,
	serverID int64, showCPU, showMemory, showDisk, allowHistory bool) {
	if !showCPU && !showMemory && !showDisk {
		return
	}
	if dst.Online {
		if snapshot, ok := store.Snapshot(serverID); ok {
			fillProbeSystemMetrics(dst, snapshot, showCPU, showMemory, showDisk)
		}
		return
	}
	if snapshot, ok := store.LatestSnapshot(serverID); ok {
		fillProbeSystemMetrics(dst, snapshot, showCPU, showMemory, showDisk)
		return
	}
	if !allowHistory {
		return
	}
	point, err := repo.LatestMonitoringPerformance(ctx, serverID)
	if err != nil {
		return
	}
	if showCPU {
		dst.CPUPct = point.CPU
		if point.Load1 != nil {
			dst.LoadAvg = strconv.FormatFloat(*point.Load1, 'f', 2, 64)
		}
	}
	if showMemory {
		dst.MemPct = point.Memory
	}
	if showDisk {
		dst.DiskPct = point.Disk
	}
}
