package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func (h *TGBotAPIHandler) SetBotStatus(status func(context.Context) (bool, bool, string)) {
	h.botStatus = status
}

func (h *TGBotAPIHandler) console(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	counts, err := h.repo.TGConsoleCounts(ctx)
	if err != nil {
		writeJSONError(w, 500, "无法读取 Telegram 概览")
		return
	}
	var enabled, running bool
	var url string
	if h.botStatus != nil {
		enabled, running, url = h.botStatus(ctx)
	}
	template, _ := h.repo.GetSystemSetting(ctx, "redeem_copy_template")
	if template == "" {
		template = defaultRedeemTemplate
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"counts": counts, "bot_url": url, "enabled": enabled, "running": running, "registration_template": template})
}

func (h *TGBotAPIHandler) tgActivity(w http.ResponseWriter, r *http.Request) {
	code := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("code")))
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	items, err := h.repo.ListTGActivity(r.Context(), code, username, r.URL.Query().Get("state") == "failed")
	if err != nil {
		writeJSONError(w, 500, "无法读取 Telegram 记录")
		return
	}
	var invite *inviteOut
	if code != "" {
		if found, ok := h.repo.GetInviteCode(r.Context(), code); ok {
			entry := toInviteOut(found)
			invite = &entry
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"items": items, "invite": invite})
}

func (h *TGBotAPIHandler) tgAccount(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	user, err := h.repo.GetUser(r.Context(), username)
	if err != nil || user.Role != storage.RoleUser {
		writeJSONError(w, 404, "普通用户不存在")
		return
	}
	account, err := h.repo.GetTGAccount(r.Context(), username)
	if err != nil {
		writeJSONError(w, 500, "无法读取 Telegram 绑定")
		return
	}
	items, err := h.repo.ListTGActivity(r.Context(), "", username, false)
	if err != nil {
		writeJSONError(w, 500, "无法读取 Telegram 记录")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"account": account, "items": items, "package_id": user.PackageID})
}

func (h *TGBotAPIHandler) tgAccountUnbind(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username   string `json:"username"`
		TelegramID string `json:"telegram_id"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.Username == "" || body.TelegramID == "" {
		writeBadRequest(w, "请指定要解绑的账号")
		return
	}
	if err := h.repo.AdminUnbindTelegram(r.Context(), body.Username, body.TelegramID, auth.UsernameFromContext(r.Context())); err != nil {
		writeBadRequest(w, "绑定状态已变化，请刷新后确认")
		return
	}
	writeJSON(w, 200, map[string]bool{"success": true})
}
