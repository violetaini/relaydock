package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/tgbot/mmwxclient"
)

func (h *TGBotAPIHandler) announcementsPending(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	items, err := h.repo.ListPendingBotAnnouncements(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type pendingAnnouncement struct {
		ID         int64   `json:"id"`
		Title      string  `json:"title"`
		Body       string  `json:"body"`
		Recipients []int64 `json:"recipients"`
	}
	output := make([]pendingAnnouncement, 0, len(items))
	for _, item := range items {
		frozen, err := h.repo.HasAnnouncementTargets(ctx, item.ID)
		if err == nil && !frozen {
			var users []storage.TGPackageUser
			users, err = announcementAudience(ctx, h.repo, item.NodeID)
			if err == nil {
				err = h.repo.EnsureAnnouncementTargets(ctx, item.ID, users)
			}
		}
		if err != nil {
			writeError(w, 500, err)
			return
		}
		recipients, err := h.repo.PendingAnnouncementTargets(ctx, item.ID)
		if err != nil {
			writeError(w, 500, err)
			return
		}
		output = append(output, pendingAnnouncement{
			ID: item.ID, Title: item.Title, Body: item.Body, Recipients: recipients,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "announcements": output})
}

func (h *TGBotAPIHandler) announcementDelivered(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID         int64                           `json:"id"`
		TelegramID int64                           `json:"telegram_id"`
		Message    *storage.AnnouncementBotMessage `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.ID <= 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var err error
	if request.Message != nil {
		if !mmwxclient.IsInProcess(r.Context()) {
			writeJSONError(w, http.StatusForbidden, "仅内置 Bot 可记录 Telegram 消息")
			return
		}
		message := *request.Message
		message.AnnouncementID = request.ID
		if message.BotID <= 0 || message.ChatID <= 0 || message.MessageID <= 0 || message.SentAt <= 0 {
			writeBadRequest(w, "Telegram 消息信息无效")
			return
		}
		err = h.repo.RecordAnnouncementBotMessage(r.Context(), message)
	} else if request.TelegramID != 0 {
		err = h.repo.MarkAnnouncementBotRecipientDelivered(r.Context(), request.ID, request.TelegramID)
	} else {
		// Keep accepting the original announcement-only request so an older
		// in-process bot can finish work during an atomic binary rollout.
		err = h.repo.MarkAnnouncementBotDelivered(r.Context(), request.ID)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (h *TGBotAPIHandler) announcementBotSendable(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	ok, err := h.repo.AnnouncementBotSendable(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"sendable": ok})
}

func (h *TGBotAPIHandler) requestAnnouncementBotRecall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID int64 `json:"id"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.ID < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	err := h.repo.RequestAnnouncementBotRecall(r.Context(), body.ID)
	if errors.Is(err, storage.ErrBotAnnouncementNotFound) {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"success": true})
}

func (h *TGBotAPIHandler) pendingAnnouncementBotRecalls(w http.ResponseWriter, r *http.Request) {
	if !mmwxclient.IsInProcess(r.Context()) {
		writeJSONError(w, http.StatusForbidden, "仅内置 Bot 可处理撤回队列")
		return
	}
	botID, err := strconv.ParseInt(r.URL.Query().Get("bot_id"), 10, 64)
	if err != nil || botID < 1 {
		writeBadRequest(w, "Telegram Bot ID 无效")
		return
	}
	items, err := h.repo.PendingAnnouncementBotRecalls(r.Context(), botID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *TGBotAPIHandler) finishAnnouncementBotRecall(w http.ResponseWriter, r *http.Request) {
	if !mmwxclient.IsInProcess(r.Context()) {
		writeJSONError(w, http.StatusForbidden, "仅内置 Bot 可更新撤回结果")
		return
	}
	var body struct {
		storage.AnnouncementBotMessage
		Deleted bool `json:"deleted"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.AnnouncementID < 1 || body.BotID < 1 || body.ChatID < 1 || body.MessageID < 1 {
		writeBadRequest(w, "Telegram 消息信息无效")
		return
	}
	if err := h.repo.FinishAnnouncementBotRecall(r.Context(), body.AnnouncementBotMessage, body.Deleted); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (h *TGBotAPIHandler) announcementsActive(w http.ResponseWriter, r *http.Request) {
	items, err := h.repo.ListActiveAnnouncements(r.Context(), true)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	items = filterAnnouncementsForUser(r.Context(), h.repo, r.URL.Query().Get("username"), items)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "announcements": items})
}

func (h *TGBotAPIHandler) postAnnouncement(w http.ResponseWriter, r *http.Request) {
	var request announcementCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	id, err := createAnnouncement(r.Context(), h.repo, request)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errAnnouncementBodyRequired) || errors.Is(err, errAnnouncementChannelRequired) || errors.Is(err, errAnnouncementTooLong) || errors.Is(err, errAnnouncementExpiryInvalid) {
			status = http.StatusBadRequest
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "id": id})
}

type announcementCreateRequest struct {
	Type           string `json:"type"`
	Title          string `json:"title"`
	Body           string `json:"body"`
	NodeID         int64  `json:"node_id"`
	ExpiresMinutes int    `json:"expires_minutes"`
	ViaBot         *bool  `json:"via_bot"`
	ViaMiniapp     *bool  `json:"via_miniapp"`
	ViaWeb         bool   `json:"via_web"`
}

var (
	errAnnouncementBodyRequired    = errors.New("请输入公告内容")
	errAnnouncementChannelRequired = errors.New("请选择至少一个发布渠道")
	errAnnouncementTooLong         = errors.New("Bot 公告的标题和正文合计最多 1900 字")
	errAnnouncementExpiryInvalid   = errors.New("公告有效期应在一年以内")
)

func createAnnouncement(ctx context.Context, repo *storage.TrafficRepository, request announcementCreateRequest) (int64, error) {
	body := strings.TrimSpace(request.Body)
	if body == "" {
		return 0, errAnnouncementBodyRequired
	}
	announcementType := strings.TrimSpace(request.Type)
	if announcementType == "" {
		announcementType = "general"
	}
	viaBot, viaMiniapp := !request.ViaWeb, !request.ViaWeb
	if request.ViaBot != nil {
		viaBot = *request.ViaBot
	}
	if request.ViaMiniapp != nil {
		viaMiniapp = *request.ViaMiniapp
	}
	var expiresAt *time.Time
	if request.ExpiresMinutes > 0 {
		value := time.Now().Add(time.Duration(request.ExpiresMinutes) * time.Minute)
		expiresAt = &value
	}
	if !viaBot && !viaMiniapp && !request.ViaWeb {
		return 0, errAnnouncementChannelRequired
	}
	if viaBot && len([]rune(body))+len([]rune(request.Title)) > 1900 {
		return 0, errAnnouncementTooLong
	}
	if request.ExpiresMinutes < 0 || request.ExpiresMinutes > 525600 {
		return 0, errAnnouncementExpiryInvalid
	}
	var users []storage.TGPackageUser
	if viaBot {
		var err error
		users, err = announcementAudience(ctx, repo, request.NodeID)
		if err != nil {
			return 0, err
		}
	}
	return repo.CreateAnnouncementWithTargets(ctx, storage.Announcement{
		Type: announcementType, Title: strings.TrimSpace(request.Title), Body: body,
		NodeID: request.NodeID, ViaBot: viaBot, ViaMiniapp: viaMiniapp, ViaWeb: request.ViaWeb, ExpiresAt: expiresAt,
	}, users)
}

func filterAnnouncementsForUser(ctx context.Context, repo *storage.TrafficRepository, username string, items []storage.Announcement) []storage.Announcement {
	username = strings.TrimSpace(username)
	if username == "" {
		return []storage.Announcement{}
	}
	user, err := repo.GetUser(ctx, username)
	if err != nil || user.Role != storage.RoleUser || !user.IsActive || user.PackageID <= 0 || user.PackageEndDate != nil && !user.PackageEndDate.After(time.Now()) {
		return []storage.Announcement{}
	}
	nodes := make(map[int64]struct{})
	if pkg, err := repo.GetPackage(ctx, user.PackageID); err == nil && pkg != nil {
		for _, nodeID := range pkg.Nodes {
			nodes[nodeID] = struct{}{}
		}
	}
	filtered := make([]storage.Announcement, 0, len(items))
	for _, item := range items {
		if item.NodeID != 0 {
			if _, ok := nodes[item.NodeID]; !ok {
				continue
			}
		}
		filtered = append(filtered, item)
	}
	return filtered
}

// AnnouncementAdminHandler supports the Mini App's announcement list and delete actions.
type AnnouncementAdminHandler struct{ repo *storage.TrafficRepository }

func NewAnnouncementAdminHandler(repo *storage.TrafficRepository) http.Handler {
	return &AnnouncementAdminHandler{repo: repo}
}

func (h *AnnouncementAdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := h.repo.ListActiveAnnouncements(r.Context(), r.URL.Query().Get("channel") == "miniapp")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "announcements": items})
	case http.MethodPost:
		var request announcementCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		id, err := createAnnouncement(r.Context(), h.repo, request)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "id": id})
	case http.MethodDelete:
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid id")
			return
		}
		if err := h.repo.DeleteAnnouncement(r.Context(), id); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func announcementAudience(ctx context.Context, repo *storage.TrafficRepository, nodeID int64) ([]storage.TGPackageUser, error) {
	users, err := repo.ListActivePackageTGUsers(ctx)
	if err != nil {
		return nil, err
	}
	matched := []storage.TGPackageUser{}
	nodes := make(map[int64]bool)
	for _, user := range users {
		if nodeID != 0 {
			include, checked := nodes[user.PackageID]
			if !checked {
				pkg, e := repo.GetPackage(ctx, user.PackageID)
				if e != nil && !errors.Is(e, storage.ErrPackageNotFound) {
					return nil, e
				}
				if pkg != nil {
					for _, id := range pkg.Nodes {
						if id == nodeID {
							include = true
							break
						}
					}
				}
				nodes[user.PackageID] = include
			}
			if !include {
				continue
			}
		}
		matched = append(matched, user)
	}
	return matched, nil
}

func (h *TGBotAPIHandler) tgAnnouncementPreview(w http.ResponseWriter, r *http.Request) {
	nodeID, _ := strconv.ParseInt(r.URL.Query().Get("node_id"), 10, 64)
	users, err := announcementAudience(r.Context(), h.repo, nodeID)
	if err != nil {
		writeError(w, 500, err)
		return
	}
	webAudience, err := h.repo.CountWebAnnouncementAudience(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, 200, map[string]int{"recipients": len(users), "web_recipients": webAudience})
}

func (h *TGBotAPIHandler) tgAnnouncementHistory(w http.ResponseWriter, r *http.Request) {
	items, err := h.repo.ListTGAnnouncementDelivery(r.Context())
	if err != nil {
		writeError(w, 500, err)
		return
	}
	overview, err := h.repo.GetAnnouncementOverview(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "overview": overview})
}

func (h *TGBotAPIHandler) deleteMiniAppAnnouncement(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	deleted, err := h.repo.DeleteMiniAppAnnouncement(r.Context(), id)
	if errors.Is(err, storage.ErrMiniAppAnnouncementNotFound) {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true, "deleted": deleted})
}

func (h *TGBotAPIHandler) withdrawWebAnnouncement(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID int64 `json:"id"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil || request.ID < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	if err := h.repo.WithdrawWebAnnouncement(r.Context(), request.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (h *TGBotAPIHandler) editWebAnnouncement(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	var edit storage.WebAnnouncementEdition
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&edit) != nil || edit.NodeID < 0 {
		writeBadRequest(w, "公告内容格式无效")
		return
	}
	edit.Title, edit.Body = strings.TrimSpace(edit.Title), strings.TrimSpace(edit.Body)
	if edit.Body == "" || len([]rune(edit.Title)) > 100 || len([]rune(edit.Body)) > 1800 {
		writeBadRequest(w, "请输入正文，标题最多 100 字，正文最多 1800 字")
		return
	}
	if edit.ExpiresAt != nil && edit.ExpiresAt.After(time.Now().AddDate(1, 0, 0)) {
		writeBadRequest(w, "公告有效期应在一年以内")
		return
	}
	err = h.repo.EditWebAnnouncement(r.Context(), id, edit)
	if errors.Is(err, storage.ErrWebAnnouncementNotFound) {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (h *TGBotAPIHandler) deleteWebAnnouncement(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	err = h.repo.DeleteWebOnlyAnnouncement(r.Context(), id)
	if errors.Is(err, storage.ErrWebAnnouncementDeleteUnavailable) {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (h *TGBotAPIHandler) tgAnnouncementRecipients(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	items, err := h.repo.ListTGAnnouncementRecipients(r.Context(), id)
	if err != nil {
		writeError(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (h *TGBotAPIHandler) tgAnnouncementRetry(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID int64 `json:"id"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.ID < 1 {
		writeBadRequest(w, "请选择公告")
		return
	}
	n, err := h.repo.RetryAnnouncementTargets(r.Context(), body.ID)
	if err != nil {
		writeError(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]int64{"queued": n})
}

func (h *TGBotAPIHandler) tgAnnouncementFailed(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID         int64 `json:"id"`
		TelegramID int64 `json:"telegram_id"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.ID < 1 || body.TelegramID == 0 {
		writeBadRequest(w, "投递信息无效")
		return
	}
	if err := h.repo.MarkAnnouncementTargetFailed(r.Context(), body.ID, body.TelegramID); err != nil {
		writeError(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"success": true})
}
