package handler

import (
	_ "embed"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

//go:embed probe_install.sh
var probeInstallBody string

func (h *XrayServerHandler) writeProbeInstallScript(w http.ResponseWriter, r *http.Request, server *storage.RemoteServer) {
	masterURL, _, err := h.effectiveRemoteInstallMasterURL(r.Context(), r)
	masterKey := h.masterPublicKeyBase64()
	if err != nil || !strings.HasPrefix(masterURL, "https://") || masterKey == "" {
		http.Error(w, "Monitoring probes require an HTTPS master URL and its public key", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Disposition", "attachment; filename=install-probe.sh")
	_, _ = fmt.Fprint(w, h.probeInstallScript(server, masterURL))
}

func (h *XrayServerHandler) probeInstallScript(server *storage.RemoteServer, masterURL string) string {
	masterKey := h.masterPublicKeyBase64()
	releaseURL := fmt.Sprintf("https://github.com/%s/releases/download/v%s", githubRepo, version.Version)
	// The marker scopes reinstall to a panel and server identity. Token rotation
	// does not change that identity.
	identity := masterKey + ":" + strconv.FormatInt(server.ID, 10)
	cfg := "xray_mode: probe\nconnection_mode: websocket\n" +
		"master_url: " + strconv.Quote(masterURL) + "\n" +
		"master_public_key: " + strconv.Quote(masterKey) + "\n" +
		"token: " + strconv.Quote(server.Token) + "\n"
	return fmt.Sprintf("#!/bin/bash\nRELEASE_URL=%s\nPROBE_ID=%s\nPROBE_CONFIG=%s\n%s",
		shellSingleQuote(releaseURL), shellSingleQuote(identity), shellSingleQuote(cfg), probeInstallBody)
}
