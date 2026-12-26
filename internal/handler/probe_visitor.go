package handler

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProbeVisitorHandler serves GET /api/public/probe-visitor: the welcome card
// on the public probe page shows the visitor their own IP, region and ISP.
// Only the caller's own address is ever returned.
type probeVisitorInfo struct {
	IP       string `json:"ip"`
	Location string `json:"location,omitempty"`
	Region   string `json:"region,omitempty"`
	City     string `json:"city,omitempty"`
	Country  string `json:"country,omitempty"`
	ISP      string `json:"isp,omitempty"`
}

const maxProbeVisitorCacheEntries = 4096

var (
	probeVisitorMu    sync.RWMutex
	probeVisitorCache = make(map[string]probeVisitorInfo)
)

func getProbeVisitorCached(ip string) (probeVisitorInfo, bool) {
	probeVisitorMu.RLock()
	info, ok := probeVisitorCache[ip]
	probeVisitorMu.RUnlock()
	return info, ok
}

func setProbeVisitorCached(ip string, info probeVisitorInfo) {
	probeVisitorMu.Lock()
	if len(probeVisitorCache) >= maxProbeVisitorCacheEntries {
		clear(probeVisitorCache)
	}
	probeVisitorCache[ip] = info
	probeVisitorMu.Unlock()
}

func (h *ProbePublicHandler) ServeVisitor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	if h == nil || h.repo == nil || !probeDisguiseEnabled(r.Context(), h.repo) {
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false})
		return
	}
	ip := GetClientIP(r)
	info := probeVisitorInfo{IP: ip}
	if parsed := net.ParseIP(ip); parsed != nil && isGeoIPLookupPublicIP(parsed) {
		if cached, ok := getProbeVisitorCached(ip); ok {
			info = cached
		} else {
			info = lookupProbeVisitor(ip)
			setProbeVisitorCached(ip, info)
		}
	}
	_ = json.NewEncoder(w).Encode(info)
}

func lookupProbeVisitor(ip string) probeVisitorInfo {
	info := probeVisitorInfo{IP: ip}
	client := &http.Client{Timeout: 4 * time.Second}
	// api.ip.sb returns region/city/isp in one call.
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://api.ip.sb/geoip/%s", url.PathEscape(ip)), nil)
	if err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var result struct {
					Region  string `json:"region"`
					City    string `json:"city"`
					Country string `json:"country"`
					ISP     string `json:"isp"`
				}
				if json.NewDecoder(resp.Body).Decode(&result) == nil {
					info.Location = joinVisitorLocation(result.Region, result.City)
					info.Region, info.City, info.Country = strings.TrimSpace(result.Region), strings.TrimSpace(result.City), strings.TrimSpace(result.Country)
					info.ISP = strings.TrimSpace(result.ISP)
					if info.Location != "" || info.ISP != "" {
						return info
					}
				}
			}
		}
	}
	// Fallback: ip-api.com.
	if resp, err := client.Get(fmt.Sprintf("http://ip-api.com/json/%s?fields=status,regionName,city,country,isp", url.PathEscape(ip))); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var result struct {
				Status     string `json:"status"`
				RegionName string `json:"regionName"`
				City       string `json:"city"`
				Country    string `json:"country"`
				ISP        string `json:"isp"`
			}
			if json.NewDecoder(resp.Body).Decode(&result) == nil && result.Status == "success" {
				info.Location = joinVisitorLocation(result.RegionName, result.City)
				info.Region, info.City, info.Country = strings.TrimSpace(result.RegionName), strings.TrimSpace(result.City), strings.TrimSpace(result.Country)
				info.ISP = strings.TrimSpace(result.ISP)
			}
		}
	}
	return info
}

func joinVisitorLocation(region, city string) string {
	region = strings.TrimSpace(region)
	city = strings.TrimSpace(city)
	switch {
	case region != "" && city != "" && region != city:
		return region + ", " + city
	case city != "":
		return city
	default:
		return region
	}
}
