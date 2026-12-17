package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	stdhttp "net/http"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

func (h *XrayServerHandler) markServerRecoveryIfSnapshotExists(ctx context.Context, serverID int64) {
	if h == nil || h.remoteManager == nil || h.repo == nil || serverID <= 0 {
		return
	}
	snap, err := h.repo.GetCurrentXraySnapshot(ctx, serverID)
	if err == nil && snap != nil && strings.TrimSpace(snap.ConfigJSON) != "" {
		h.remoteManager.SetExpectRecovery(serverID)
	}
}

func (h *XrayServerHandler) triggerPostRestoreRecovery(ctx context.Context, server *storage.RemoteServer) {
	if h == nil || h.remoteManager == nil || h.repo == nil || server == nil || server.ID <= 0 {
		return
	}
	snap, err := h.repo.GetCurrentXraySnapshot(ctx, server.ID)
	if err != nil || snap == nil || strings.TrimSpace(snap.ConfigJSON) == "" {
		return
	}
	h.remoteManager.SetExpectRecovery(server.ID)
	// WebSocket Agent will reconnect and automatically enter SyncXrayConfigOnReconnect
	// with prevStatus='offline'; non-WS active push/pull servers can try immediately.
	if server.Status == storage.RemoteServerStatusConnected && !server.UsesPortableAgent() {
		go h.remoteManager.SyncXrayConfigOnReconnect(context.Background(), server.ID, storage.RemoteServerStatusOffline)
	}
}

func (h *XrayServerHandler) recycleRemoteServerRecord(w stdhttp.ResponseWriter, parent context.Context, serverID int64, reason string, retentionDays int) {
	leasedCtx, release, err := h.acquireRemoteServerExclusiveLease(parent, serverID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, storage.ErrRemoteInstallationActive) {
			w.WriteHeader(stdhttp.StatusConflict)
			_ = json.NewEncoder(w).Encode(RemoteServerResponse{
				Success: false,
				Message: "服务器正在安装，暂不能删除",
			})
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			w.WriteHeader(stdhttp.StatusGatewayTimeout)
			_ = json.NewEncoder(w).Encode(RemoteServerResponse{Success: false, Message: "服务器仍有管理操作进行中，删除等待超时"})
			return
		}
		w.WriteHeader(stdhttp.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(RemoteServerResponse{
			Success: false,
			Message: "移入回收站失败",
		})
		return
	}
	defer release()
	commitCtx, cancelCommit := context.WithTimeout(leasedCtx, remoteServerDeleteCommitTimeout)
	defer cancelCommit()
	recycled, err := h.repo.RecycleRemoteServer(commitCtx, serverID, reason, retentionDays)
	if err != nil {
		msg := "移入回收站失败"
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, storage.ErrRemoteServerNotFound) {
			msg = "服务器不存在"
			w.WriteHeader(stdhttp.StatusNotFound)
		} else if errors.Is(err, storage.ErrRemoteInstallationActive) {
			msg = "服务器正在安装，暂不能删除"
			w.WriteHeader(stdhttp.StatusConflict)
		} else if errors.Is(err, storage.ErrForwardingConflict) {
			msg = "服务器仍被转发模板、转发规则或端口分配使用，请先移除相关配置"
			w.WriteHeader(stdhttp.StatusConflict)
		} else {
			msg = "服务器暂不能删除: " + err.Error()
			w.WriteHeader(stdhttp.StatusConflict)
		}
		_ = json.NewEncoder(w).Encode(RemoteServerResponse{
			Success: false,
			Message: msg,
		})
		return
	}
	h.invalidateDeletedRemoteServer(serverID)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(RemoteServerResponse{
		Success:    true,
		Recycled:   true,
		PurgeAfter: recycled.PurgeAfter,
		Message:    fmt.Sprintf("已移入服务器回收站（保留 %d 天，可在回收站随时恢复）", retentionDays),
	})
}

// ListRecycledRemoteServers handles GET /api/admin/remote-servers/recycle-bin.
func (h *XrayServerHandler) ListRecycledRemoteServers(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if r.Method != stdhttp.MethodGet {
		stdhttp.Error(w, "Method not allowed", stdhttp.StatusMethodNotAllowed)
		return
	}
	items, err := h.repo.ListRecycledRemoteServers(r.Context())
	if err != nil {
		writeRemoteServerDeleteFailure(w, stdhttp.StatusInternalServerError, "读取服务器回收站失败")
		return
	}
	for i := range items {
		maskServerSecrets(&items[i].RemoteServer)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":        true,
		"servers":        items,
		"retention_days": h.repo.GetServerRecycleRetentionDays(r.Context()),
	})
}

// RestoreRecycledRemoteServer handles POST /api/admin/remote-servers/recycle-bin/restore.
func (h *XrayServerHandler) RestoreRecycledRemoteServer(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if r.Method != stdhttp.MethodPost {
		stdhttp.Error(w, "Method not allowed", stdhttp.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID <= 0 {
		writeRemoteServerDeleteFailure(w, stdhttp.StatusBadRequest, "无效的服务器 ID")
		return
	}
	restored, err := h.repo.RestoreRecycledRemoteServer(r.Context(), req.ID)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrRemoteServerNotFound):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusNotFound, "回收站中找不到该服务器")
		case errors.Is(err, storage.ErrRemoteServerNotRecycled):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, "服务器不在回收站中")
		case errors.Is(err, storage.ErrRemoteServerExists):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, "存在同名服务器，无法直接恢复")
		default:
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, "恢复服务器失败: "+err.Error())
		}
		return
	}
	if remoteServerTokenNeedsInstallRenewal(restored, time.Now()) {
		if newToken, expiresAt, resetErr := h.repo.ResetServerToken(r.Context(), restored.ID); resetErr == nil && expiresAt != nil {
			restored.Token = newToken
			restored.TokenExpiresAt = expiresAt
			if restored.XrayMode != storage.XrayModeProbe {
				_ = syncRemoteExpiryGuardAgentTokenWithWS(r.Context(), h.repo, h.wsHandler, restored.ID, newToken)
			}
		}
	}
	h.triggerPostRestoreRecovery(r.Context(), restored)

	var installCmd string
	var installCmds map[string]string
	var panelSourceIPs []string
	if restored.ConnectionMode != storage.ConnectionModePull && restored.XrayMode != storage.XrayModeProbe && !restored.UsesPortableAgent() {
		panelSourceIPs, _ = configuredPanelSourceIPs()
	}
	if cmd, cmds, buildErr := h.buildRemoteInstallCommands(r, restored, panelSourceIPs, restored.StealSelf, "xray"); buildErr == nil {
		installCmd = cmd
		installCmds = cmds
	}
	respServer := *restored
	maskServerSecrets(&respServer)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(RemoteServerResponse{
		Success:         true,
		Server:          &respServer,
		InstallCommand:  installCmd,
		InstallCommands: installCmds,
		Message:         "服务器及原节点、配置与流量数据已恢复；重装或重连后将自动下发原有配置",
	})
}

// AdoptReplacementIntoRecycledServer handles POST /api/admin/remote-servers/recycle-bin/adopt.
func (h *XrayServerHandler) AdoptReplacementIntoRecycledServer(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if r.Method != stdhttp.MethodPost {
		stdhttp.Error(w, "Method not allowed", stdhttp.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ArchivedID     int64 `json:"archived_id"`
		TargetServerID int64 `json:"target_server_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ArchivedID <= 0 || req.TargetServerID <= 0 {
		writeRemoteServerDeleteFailure(w, stdhttp.StatusBadRequest, "请选择需要绑定的目标服务器")
		return
	}
	restored, err := h.repo.AdoptReplacementIntoRecycledServer(r.Context(), req.ArchivedID, req.TargetServerID)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrRemoteServerNotFound):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusNotFound, "回收站服务器或目标服务器不存在")
		case errors.Is(err, storage.ErrRemoteServerNotRecycled):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, "所选源服务器不在回收站中")
		case errors.Is(err, storage.ErrForwardingConflict), errors.Is(err, storage.ErrRemoteInstallationActive):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, err.Error())
		default:
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, "关联接管失败: "+err.Error())
		}
		return
	}

	// Update existing nodes' host to the adopted server address, disconnect the
	// temporary target WS session so the replacement Agent reconnects cleanly to
	// archivedID, and arm automatic snapshot + limit recovery on reconnect.
	if host := chooseClashServerHost(restored); host != "" {
		_, _ = h.repo.RefreshNodesServerAddress(r.Context(), restored.Name, host)
	}
	h.invalidateDeletedRemoteServer(req.TargetServerID)
	isPullConnected := restored.ConnectionMode == storage.ConnectionModePull && !restored.UsesPortableAgent()
	if !isPullConnected && restored.Status == storage.RemoteServerStatusConnected {
		_, _, _, _ = h.repo.MarkRemoteServerOfflineByID(r.Context(), restored.ID)
		clearServerConnCounts(restored.ID)
		restored.Status = storage.RemoteServerStatusOffline
	}
	h.markServerRecoveryIfSnapshotExists(r.Context(), restored.ID)
	// For connected HTTP pull replacements, trigger immediate snapshot recovery
	// while the DB record stays connected so forwardToRemoteServer can reach it.
	if isPullConnected && restored.Status == storage.RemoteServerStatusConnected && h.remoteManager != nil {
		go h.remoteManager.SyncXrayConfigOnReconnect(context.Background(), restored.ID, storage.RemoteServerStatusOffline)
	}

	respServer := *restored
	maskServerSecrets(&respServer)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(RemoteServerResponse{
		Success: true,
		Server:  &respServer,
		Message: "已将原服务器配置与节点迁移绑定到新实例，重连后自动恢复原有 Xray 与用户数据",
	})
}

// PurgeRecycledRemoteServer handles POST /api/admin/remote-servers/recycle-bin/purge.
func (h *XrayServerHandler) PurgeRecycledRemoteServer(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if r.Method != stdhttp.MethodPost {
		stdhttp.Error(w, "Method not allowed", stdhttp.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID <= 0 {
		writeRemoteServerDeleteFailure(w, stdhttp.StatusBadRequest, "无效的服务器 ID")
		return
	}
	if err := h.repo.PurgeRecycledRemoteServer(r.Context(), req.ID); err != nil {
		switch {
		case errors.Is(err, storage.ErrRemoteServerNotFound):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusNotFound, "回收站中找不到该服务器")
		case errors.Is(err, storage.ErrForwardingConflict):
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, "服务器仍被转发模板或规则引用")
		default:
			writeRemoteServerDeleteFailure(w, stdhttp.StatusConflict, "彻底删除失败: "+err.Error())
		}
		return
	}
	h.invalidateDeletedRemoteServer(req.ID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(RemoteServerResponse{
		Success: true,
		Message: "已从回收站彻底删除服务器及全部关联数据",
	})
}
