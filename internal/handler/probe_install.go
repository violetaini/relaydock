package handler

import (
	_ "embed"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

//go:embed probe_install.sh
var probeInstallBody string

//go:embed probe_install_openwrt.sh
var probeInstallOpenWrtBody string

//go:embed probe_install_windows.ps1
var probeInstallWindowsBody string

const portableAgentReleaseURL = "https://github.com/violetaini/relaydock-agent/releases/latest/download"

func normalizeGitHubProxyURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n'\"`") {
		return "", fmt.Errorf("GitHub 代理地址包含非法字符")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("GitHub 代理地址必须是有效的 HTTPS URL")
	}
	if !strings.HasSuffix(trimmed, "/") {
		trimmed += "/"
	}
	return trimmed, nil
}

func isPortableInstallPlatform(platform string) bool {
	return platform == "windows" || platform == "openwrt"
}

func (h *XrayServerHandler) portableMasterURL(r *http.Request) string {
	masterURL, _, err := h.effectiveRemoteInstallMasterURL(r.Context(), r)
	if err != nil || !strings.HasPrefix(masterURL, "https://") || h.masterPublicKeyBase64() == "" {
		return ""
	}
	return masterURL
}

func (h *XrayServerHandler) writeProbeInstallScript(w http.ResponseWriter, r *http.Request, server *storage.RemoteServer, platform string) {
	masterURL := h.portableMasterURL(r)
	if masterURL == "" {
		http.Error(w, "This installer requires an HTTPS master URL and its public key", http.StatusServiceUnavailable)
		return
	}
	githubProxy, err := normalizeGitHubProxyURL(r.URL.Query().Get("github_proxy"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	filename := "install-probe.sh"
	if platform == "windows" {
		filename = "install-probe.ps1"
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	_, _ = fmt.Fprint(w, h.probeInstallScript(server, masterURL, platform, githubProxy))
}

func (h *XrayServerHandler) probeInstallScript(server *storage.RemoteServer, masterURL, platform, githubProxy string) string {
	masterKey := h.masterPublicKeyBase64()
	releaseURL := fmt.Sprintf("https://github.com/%s/releases/download/v%s", githubRepo, version.Version)
	// The marker scopes reinstall to a panel and server identity. Token rotation
	// does not change that identity.
	identity := masterKey + ":" + strconv.FormatInt(server.ID, 10)
	mode := storage.XrayModeProbe
	if platform != "" && server.XrayMode == "embedded" {
		mode = "embedded"
	}
	cfg := "xray_mode: " + mode + "\nconnection_mode: websocket\n" +
		"master_url: " + strconv.QuoteToASCII(masterURL) + "\n" +
		"master_public_key: " + strconv.QuoteToASCII(masterKey) + "\n" +
		"token: " + strconv.QuoteToASCII(server.Token) + "\n"
	switch platform {
	case "windows":
		return fmt.Sprintf("$ReleaseURL = %s\n$DefaultGitHubProxy = %s\n$ProbeID = %s\n$InstallMode = %s\n$ProbeConfig = @'\n%s'@\n%s",
			powerShellQuote(portableAgentReleaseURL), powerShellQuote(githubProxy), powerShellQuote(identity), powerShellQuote(mode), cfg, probeInstallWindowsBody)
	case "openwrt":
		return fmt.Sprintf("#!/bin/sh\nRELEASE_URL=%s\nDEFAULT_GITHUB_PROXY=%s\nPROBE_ID=%s\nINSTALL_MODE=%s\nPROBE_CONFIG=%s\n%s",
			shellSingleQuote(portableAgentReleaseURL), shellSingleQuote(githubProxy), shellSingleQuote(identity), shellSingleQuote(mode), shellSingleQuote(cfg), strings.ReplaceAll(probeInstallOpenWrtBody, "\r\n", "\n"))
	}
	return fmt.Sprintf("#!/bin/bash\nRELEASE_URL=%s\nDEFAULT_GITHUB_PROXY=%s\nPROBE_ID=%s\nPROBE_CONFIG=%s\n%s",
		shellSingleQuote(releaseURL), shellSingleQuote(githubProxy), shellSingleQuote(identity), shellSingleQuote(cfg), probeInstallBody)
}

func powerShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func (h *XrayServerHandler) buildPortableInstallCommands(r *http.Request, server *storage.RemoteServer) (map[string]string, error) {
	if server.ConnectionMode != storage.ConnectionModeWebSocket ||
		(server.XrayMode != storage.XrayModeProbe && !server.UsesPortableAgent()) {
		return nil, nil
	}
	masterURL := h.portableMasterURL(r)
	if masterURL == "" {
		return nil, nil
	}
	commands := make(map[string]string, 2)
	for _, platform := range []string{"windows", "openwrt"} {
		ticket, err := h.issueRemoteInstallTicket(r, server.ID)
		if err != nil {
			return nil, err
		}
		scriptURL := masterURL + "/api/remote/install.sh?" + url.Values{"platform": {platform}}.Encode()
		if platform == "windows" {
			commands[platform] = fmt.Sprintf(`& { $ErrorActionPreference = 'Stop'; $identity = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); if (!$identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open Windows PowerShell as Administrator' }; $oldTLS = [Net.ServicePointManager]::SecurityProtocol; try { [Net.ServicePointManager]::SecurityProtocol = $oldTLS -bor [Net.SecurityProtocolType]::Tls12; $response = Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Headers @{ Authorization = %s } -Uri %s; $script = if ($response.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($response.Content) } else { [string]$response.Content }; & ([scriptblock]::Create($script)) } finally { [Net.ServicePointManager]::SecurityProtocol = $oldTLS } }`,
				powerShellQuote("Bearer "+ticket), powerShellQuote(scriptURL))
			continue
		}
		commands[platform] = fmt.Sprintf(`(set -eu; [ "$(id -u)" = 0 ] && [ -r /etc/openwrt_release ] || { echo 'OpenWrt root shell required' >&2; exit 1; }; umask 077; if ! command -v curl >/dev/null || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then if command -v apk >/dev/null; then apk update && apk add curl ca-bundle; else opkg update && opkg install curl ca-bundle; fi; fi; installer="$(mktemp /tmp/relaydock-probe.XXXXXX)"; trap 'rm -f "$installer"' EXIT; trap 'exit 130' HUP INT TERM; curl -qfsS --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 -H %s -o "$installer" %s; sh "$installer")`,
			shellSingleQuote("Authorization: Bearer "+ticket), shellSingleQuote(scriptURL))
	}
	return commands, nil
}

func (h *XrayServerHandler) issueRemoteInstallTicket(r *http.Request, serverID int64) (string, error) {
	token, err := generateSecureToken()
	if err != nil {
		return "", fmt.Errorf("generate install ticket: %w", err)
	}
	ticket := remoteInstallTicketPrefix + token
	if err := h.repo.CreateRemoteServerInstallTicket(r.Context(), serverID, ticket, time.Now().Add(remoteInstallTicketTTL)); err != nil {
		return "", fmt.Errorf("create install ticket: %w", err)
	}
	return ticket, nil
}
