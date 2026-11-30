package handler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"

	"golang.org/x/crypto/bcrypt"
)

// TGBotAPIHandler 统一服务 /api/admin/tgbot/* 子路径。
//
// 邀请码 CRUD(admin web UI 用):
//
//	GET    /api/admin/tgbot/invites               列出
//	POST   /api/admin/tgbot/invites                创建
//	POST   /api/admin/tgbot/invites/revoke         撤销
//
// 独立 TG bot 调用(用 admin token):
//
//	POST   /api/admin/tgbot/bind                   一次性入口:kind=new 创建+绑+消费,kind=bind 绑已有+消费
//	POST   /api/admin/tgbot/unbind                 反查 username 后解绑
//	GET    /api/admin/tgbot/user-by-tg?tg_id=      TG ID → username 反查
//	GET    /api/admin/tgbot/user-summary?username= username/role/套餐/到期/本周期流量
//	GET    /api/admin/tgbot/user-subscriptions?username=  订阅列表 + short_code
//	GET    /api/admin/tgbot/user-nodes?username=   套餐节点 + 服务器在线状态
type TGBotAPIHandler struct {
	botStatus func(context.Context) (bool, bool, string)
	repo      *storage.TrafficRepository
	assign    *PackageAssignHandler // 套餐绑定+下发(与 web /api/admin/packages/assign 共用),由 main.go 注入
}

func NewTGBotAPIHandler(repo *storage.TrafficRepository) *TGBotAPIHandler {
	return &TGBotAPIHandler{repo: repo}
}

// SetPackageAssign 注入套餐下发器,让 TGBOT 注册/兑换的套餐真正生效(下发节点凭据/推送)。
func (h *TGBotAPIHandler) SetPackageAssign(a *PackageAssignHandler) {
	h.assign = a
}

// assignPackage 绑定套餐:有下发器走完整下发(同 web),否则回退到仅写记录(兜底,不应发生)。
func (h *TGBotAPIHandler) assignPackage(ctx context.Context, username string, packageID int64, start, end time.Time, isReset bool, resetDay int) ([]string, error) {
	if h.assign != nil {
		return h.assign.AssignAndProvision(ctx, username, packageID, start, end, isReset, resetDay)
	}
	err := withStableUserPackageAuthorizationLease(ctx, h.repo, username, []int64{packageID}, func(leasedCtx context.Context, _ storage.User) error {
		return h.repo.AssignPackageToUser(leasedCtx, username, packageID, start, end, isReset, resetDay)
	})
	return nil, err
}

func resolveTGResetPolicy(pkg *storage.Package, current *storage.User, now time.Time) (bool, int) {
	isReset := pkg != nil && pkg.IsReset
	resetDay := 1
	if pkg != nil {
		resetDay = pkg.ResetDay
	}
	// Redeeming the same package is a renewal, so preserve an administrator's
	// user-level override. Switching packages starts from the target default.
	if pkg != nil && current != nil && current.PackageID == pkg.ID {
		isReset = current.IsReset
		resetDay = current.ResetDay
	}
	if resetDay < 1 || resetDay > 31 {
		resetDay = 1
		if isReset {
			resetDay = now.Day()
			if resetDay > 28 {
				resetDay = 28
			}
		}
	}
	return isReset, resetDay
}

// 向后兼容旧名字
func NewTGBotInviteHandler(repo *storage.TrafficRepository) *TGBotAPIHandler {
	return NewTGBotAPIHandler(repo)
}

func (h *TGBotAPIHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/admin/tgbot")
	path = strings.Trim(path, "/")

	switch {
	// 邀请码 CRUD
	case path == "invites" && r.Method == http.MethodGet:
		h.listInvites(w, r)
	case path == "invites/lookup" && r.Method == http.MethodGet:
		h.lookupInvite(w, r)
	case path == "console" && r.Method == http.MethodGet:
		h.console(w, r)
	case path == "activity" && r.Method == http.MethodGet:
		h.tgActivity(w, r)
	case path == "account" && r.Method == http.MethodGet:
		h.tgAccount(w, r)
	case path == "account/unbind" && r.Method == http.MethodPost:
		h.tgAccountUnbind(w, r)
	case path == "invites" && r.Method == http.MethodPost:
		h.createInvite(w, r)
	case path == "invites/revoke" && r.Method == http.MethodPost:
		h.revokeInvite(w, r)
	case path == "invites/delete" && r.Method == http.MethodPost:
		h.deleteInvite(w, r)
	// 独立 bot 用
	case path == "bind" && r.Method == http.MethodPost:
		h.bind(w, r)
	case path == "bind-admin" && r.Method == http.MethodPost:
		h.bindAdmin(w, r)
	case path == "unbind" && r.Method == http.MethodPost:
		h.unbind(w, r)
	case path == "user-by-tg" && r.Method == http.MethodGet:
		h.userByTG(w, r)
	case path == "user-summary" && r.Method == http.MethodGet:
		h.userSummary(w, r)
	case path == "user-subscriptions" && r.Method == http.MethodGet:
		h.userSubscriptions(w, r)
	case path == "user-nodes" && r.Method == http.MethodGet:
		h.userNodes(w, r)
	case path == "notify" && r.Method == http.MethodPost:
		h.setNotify(w, r)
	case path == "notify-digest" && r.Method == http.MethodGet:
		h.notifyDigest(w, r)
	case path == "user-daily-traffic" && r.Method == http.MethodGet:
		h.userDailyTraffic(w, r)
	case path == "redeem" && r.Method == http.MethodPost:
		h.redeem(w, r)
	case path == "admin-subview" && r.Method == http.MethodGet:
		h.adminSubview(w, r)
	case path == "announcements/pending" && r.Method == http.MethodGet:
		h.announcementsPending(w, r)
	case path == "announcements/delivered" && r.Method == http.MethodPost:
		h.announcementDelivered(w, r)
	case path == "announcements/sendable" && r.Method == http.MethodGet:
		h.announcementBotSendable(w, r)
	case path == "announcements/recall" && r.Method == http.MethodPost:
		h.requestAnnouncementBotRecall(w, r)
	case path == "announcements/recall/pending" && r.Method == http.MethodGet:
		h.pendingAnnouncementBotRecalls(w, r)
	case path == "announcements/recall/result" && r.Method == http.MethodPost:
		h.finishAnnouncementBotRecall(w, r)
	case path == "announcements/active" && r.Method == http.MethodGet:
		h.announcementsActive(w, r)
	case path == "announcements" && r.Method == http.MethodGet:
		h.tgAnnouncementHistory(w, r)
	case path == "announcements/preview" && r.Method == http.MethodGet:
		h.tgAnnouncementPreview(w, r)
	case path == "announcements/recipients" && r.Method == http.MethodGet:
		h.tgAnnouncementRecipients(w, r)
	case path == "announcements/miniapp" && r.Method == http.MethodDelete:
		h.deleteMiniAppAnnouncement(w, r)
	case path == "announcements/web" && r.Method == http.MethodPut:
		h.editWebAnnouncement(w, r)
	case path == "announcements/web" && r.Method == http.MethodDelete:
		h.deleteWebAnnouncement(w, r)
	case path == "announcements/withdraw-web" && r.Method == http.MethodPost:
		h.withdrawWebAnnouncement(w, r)
	case path == "announcements/retry" && r.Method == http.MethodPost:
		h.tgAnnouncementRetry(w, r)
	case path == "announcements/failed" && r.Method == http.MethodPost:
		h.tgAnnouncementFailed(w, r)
	case path == "announcements" && r.Method == http.MethodPost:
		h.postAnnouncement(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// ============ 邀请码 CRUD ============

type inviteOut struct {
	Code               string `json:"code"`
	Kind               string `json:"kind"`
	Purpose            string `json:"purpose,omitempty"`
	AllowPackageChange bool   `json:"allow_package_change,omitempty"`
	BindUsername       string `json:"bind_username,omitempty"`
	CreatedBy          string `json:"created_by"`
	PackageID          *int64 `json:"package_id,omitempty"`
	MaxUses            int    `json:"max_uses"`
	UsedCount          int    `json:"used_count"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	Revoked            bool   `json:"revoked"`
	Remark             string `json:"remark,omitempty"`
	CreatedAt          string `json:"created_at"`
	Usable             bool   `json:"usable"`
	DurationMonths     int    `json:"duration_months,omitempty"`
}

func toInviteOut(ic storage.InviteCode) inviteOut {
	out := inviteOut{
		Code: ic.Code, Kind: ic.Kind, BindUsername: ic.BindUsername,
		Purpose: ic.Purpose, AllowPackageChange: ic.AllowPackageChange,
		CreatedBy: ic.CreatedBy, PackageID: ic.PackageID,
		MaxUses: ic.MaxUses, UsedCount: ic.UsedCount,
		Revoked: ic.Revoked, Remark: ic.Remark,
		CreatedAt:      ic.CreatedAt.Format(time.RFC3339),
		Usable:         ic.IsUsable(),
		DurationMonths: ic.DurationMonths,
	}
	if ic.ExpiresAt != nil {
		out.ExpiresAt = ic.ExpiresAt.Format(time.RFC3339)
	}
	return out
}

func (h *TGBotAPIHandler) listInvites(w http.ResponseWriter, r *http.Request) {
	createdBy := r.URL.Query().Get("created_by")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := h.repo.ListInviteCodes(r.Context(), createdBy, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "list failed: "+err.Error())
		return
	}
	out := make([]inviteOut, 0, len(items))
	for _, ic := range items {
		out = append(out, toInviteOut(ic))
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "items": out})
}

// lookupInvite returns one exact code without the recency limit used by the
// administration list. This keeps old Telegram deep links usable while the
// endpoint remains behind the existing administrator authentication boundary.
func (h *TGBotAPIHandler) lookupInvite(w http.ResponseWriter, r *http.Request) {
	code := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("code")))
	if code == "" || len(code) > 128 {
		writeJSONError(w, http.StatusBadRequest, "code 必填且不能超过 128 字节")
		return
	}
	ic, ok := h.repo.GetInviteCode(r.Context(), code)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "found": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"found":   true,
		"item":    toInviteOut(ic),
	})
}

func (h *TGBotAPIHandler) createInvite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind               string `json:"kind"`
		BindUsername       string `json:"bind_username"`
		PackageID          *int64 `json:"package_id"`
		MaxUses            int    `json:"max_uses"`
		ExpiresAt          string `json:"expires_at"`
		Remark             string `json:"remark"`
		DurationMonths     int    `json:"duration_months"` // kind=new 账号有效期(月);0=按套餐周期
		Purpose            string `json:"purpose"`
		AllowPackageChange bool   `json:"allow_package_change"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	switch body.Purpose {
	case "register", "renew":
		body.Kind = "new"
	case "bind":
		body.Kind = "bind"
	case "":
		if body.Kind == "new" {
			body.Purpose = "register"
		} else if body.Kind == "bind" {
			body.Purpose = "bind"
		}
	default:
		writeBadRequest(w, "邀请码用途无效")
		return
	}
	if body.Kind != "new" && body.Kind != "bind" {
		writeJSONError(w, http.StatusBadRequest, "kind 必须是 new 或 bind")
		return
	}
	if body.Kind == "bind" && strings.TrimSpace(body.BindUsername) == "" {
		writeJSONError(w, http.StatusBadRequest, "kind=bind 时 bind_username 必填")
		return
	}
	if body.MaxUses <= 0 {
		body.MaxUses = 1
	}
	body.BindUsername = strings.TrimSpace(body.BindUsername)
	if body.Purpose == "register" {
		body.BindUsername = ""
	}
	if body.Purpose == "renew" && body.PackageID == nil {
		writeBadRequest(w, "请选择续期套餐")
		return
	}
	if body.Purpose == "bind" {
		body.PackageID = nil
		body.DurationMonths = 0
	}
	if body.BindUsername != "" {
		user, err := h.repo.GetUser(r.Context(), body.BindUsername)
		if err != nil || user.Role != storage.RoleUser || !user.IsActive {
			writeBadRequest(w, "请选择已启用的普通用户")
			return
		}
		if body.Purpose == "bind" && h.repo.GetTelegramIDByUsername(r.Context(), user.Username) != 0 {
			writeBadRequest(w, "该用户已绑定 Telegram，请先确认解绑")
			return
		}
		body.MaxUses = 1
	}
	if body.PackageID != nil {
		if _, err := h.repo.GetPackage(r.Context(), *body.PackageID); err != nil {
			writeBadRequest(w, "套餐不存在")
			return
		}
	}
	if body.DurationMonths < 0 || body.DurationMonths > 120 || body.MaxUses > 10000 {
		writeBadRequest(w, "有效月数或使用次数超出范围")
		return
	}

	ic := storage.InviteCode{
		Kind:           body.Kind,
		BindUsername:   strings.TrimSpace(body.BindUsername),
		CreatedBy:      auth.UsernameFromContext(r.Context()),
		PackageID:      body.PackageID,
		MaxUses:        body.MaxUses,
		Remark:         body.Remark,
		DurationMonths: body.DurationMonths,
		Purpose:        body.Purpose, AllowPackageChange: body.Purpose == "renew" && body.AllowPackageChange,
	}
	if strings.TrimSpace(body.ExpiresAt) != "" {
		t, err := time.Parse(time.RFC3339, body.ExpiresAt)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "expires_at 必须是 RFC3339")
			return
		}
		ic.ExpiresAt = &t
		if !t.After(time.Now()) {
			writeBadRequest(w, "邀请码截止时间必须晚于现在")
			return
		}
	}

	code, err := h.repo.CreateInviteCode(r.Context(), ic)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "code": code})
}

func (h *TGBotAPIHandler) revokeInvite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if strings.TrimSpace(body.Code) == "" {
		writeJSONError(w, http.StatusBadRequest, "code 必填")
		return
	}
	if err := h.repo.RevokeInviteCode(r.Context(), body.Code); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

// deleteInvite POST /invites/delete {code}:硬删除邀请码(仅限已不可用的:已撤销/已用尽/已过期)。
func (h *TGBotAPIHandler) deleteInvite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	code := strings.TrimSpace(body.Code)
	if code == "" {
		writeJSONError(w, http.StatusBadRequest, "code 必填")
		return
	}
	if ic, ok := h.repo.GetInviteCode(r.Context(), code); ok && ic.IsUsable() {
		writeJSONError(w, http.StatusBadRequest, "邀请码仍可用,请先撤销再删除")
		return
	}
	if err := h.repo.DeleteInviteCode(r.Context(), code); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

// ============ /bind 一次性入口 ============

// 用户名字符集:字母/数字/短横线,3-20 位,**不含下划线**。
// 下划线会破坏流量归因(email 用 `<username>__<...>` 编码,下划线与分隔符 `__` 及 SQL LIKE 的 `_` 通配冲突)。
var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9-]{3,20}$`)

// validateUsername 是所有创建/改名入口共用的用户名校验(setup / admin 创建 / 自助改名 / TG 注册)。
func validateUsername(s string) error {
	if !usernameRe.MatchString(s) {
		return errors.New("用户名只能包含字母、数字、短横线,长度 3-20,且不能包含下划线")
	}
	if storage.IsReservedUsername(s) {
		return errors.New("该用户名为系统保留名称")
	}
	return nil
}

func (h *TGBotAPIHandler) bind(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code           string `json:"code"`
		TelegramID     int64  `json:"telegram_id"`
		TelegramHandle string `json:"telegram_handle"`
		Username       string `json:"username"` // kind=new 时由 bot 收集
		Email          string `json:"email"`    // kind=new 可选
		Password       string `json:"password"` // kind=new 可选:用户自定义密码,空则随机生成
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.Code == "" || body.TelegramID == 0 {
		writeJSONError(w, http.StatusBadRequest, "code 和 telegram_id 必填")
		return
	}
	ctx := r.Context()

	// 同 tg_id 已绑 → 拒(防多账号)
	if existing, ok := h.repo.GetUsernameByTelegramID(ctx, body.TelegramID); ok {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("该 TG 已绑定到 %s,请先解绑", existing))
		return
	}

	ic, ok := h.repo.GetInviteCode(ctx, body.Code)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "邀请码不存在")
		return
	}
	if !ic.IsUsable() {
		writeJSONError(w, http.StatusBadRequest, "邀请码不可用(已撤销/已用尽/已过期)")
		return
	}
	if ic.Purpose == "renew" {
		writeBadRequest(w, "续期码仅供已绑定账号使用")
		return
	}

	switch ic.Kind {
	case "bind":
		h.bindExisting(ctx, w, body.TelegramID, body.TelegramHandle, ic)
	case "new":
		h.bindNew(ctx, w, body.TelegramID, body.TelegramHandle, body.Username, body.Email, body.Password, ic)
	default:
		writeJSONError(w, http.StatusInternalServerError, "未知邀请码 kind: "+ic.Kind)
	}
}

func (h *TGBotAPIHandler) bindExisting(ctx context.Context, w http.ResponseWriter,
	tgID int64, tgHandle string, ic storage.InviteCode) {

	user, err := h.repo.GetUser(ctx, ic.BindUsername)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "目标账号不存在: "+ic.BindUsername)
		return
	}
	if !user.IsActive {
		_ = h.repo.RecordTGInviteFailure(ctx, ic.Code, user.Username, tgID, "bind", "目标账号已停用")
		writeJSONError(w, http.StatusForbidden, "目标账号已停用")
		return
	}
	if _, err := h.repo.BeginTGInvite(ctx, ic.Code, user.Username, tgID, "bind", "", "", true); err != nil {
		_ = h.repo.RecordTGInviteFailure(ctx, ic.Code, user.Username, tgID, "bind", err.Error())
		writeBadRequest(w, err.Error())
		return
	}
	_ = h.repo.UpdateTGHandle(ctx, user.Username, tgID, tgHandle)
	SendTelegramBoundNotification(ctx, user.Username, tgID, tgHandle)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"username": user.Username,
		"kind":     "bind",
	})
}

func (h *TGBotAPIHandler) bindNew(ctx context.Context, w http.ResponseWriter,
	tgID int64, tgHandle, requestedUsername, email, password string, ic storage.InviteCode) {

	requestedUsername = strings.TrimSpace(requestedUsername)
	if err := validateUsername(requestedUsername); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// 密码:用户自定义优先(>=6 位),否则随机生成。
	plainPw := strings.TrimSpace(password)
	userSetPw := plainPw != ""
	if userSetPw {
		if len(plainPw) < 6 || len(plainPw) > 64 {
			writeJSONError(w, http.StatusBadRequest, "密码长度需 6-64 位")
			return
		}
	} else {
		pwBuf := make([]byte, 8)
		if _, err := rand.Read(pwBuf); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "rand: "+err.Error())
			return
		}
		plainPw = hex.EncodeToString(pwBuf)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(plainPw), bcrypt.DefaultCost)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "bcrypt: "+err.Error())
		return
	}

	var pkg *storage.Package
	if ic.PackageID != nil {
		pkg, err = h.repo.GetPackage(ctx, *ic.PackageID)
		if err != nil || pkg == nil {
			writeBadRequest(w, "邀请码关联的套餐不存在")
			return
		}
	}
	id, err := h.repo.BeginTGInvite(ctx, ic.Code, requestedUsername, tgID, "register", strings.TrimSpace(email), string(hash), pkg == nil)
	if err != nil {
		_ = h.repo.RecordTGInviteFailure(ctx, ic.Code, requestedUsername, tgID, "register", "注册未完成，请检查账号或邀请码")
		writeBadRequest(w, err.Error())
		return
	}
	pkgInfo := map[string]any{}
	var warnings []string
	if pkg != nil {
		start := time.Now()
		end := tgInviteEnd(start, ic, *pkg)
		isReset, resetDay := resolveTGResetPolicy(pkg, nil, start)
		assignCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		warnings, err = h.assignPackage(storage.WithTGPackageInvite(assignCtx, id, requestedUsername, pkg.ID, end), requestedUsername, pkg.ID, start, end, isReset, resetDay)
		cancel()
		if err != nil {
			h.failTGAssignment(id, err)
			writeBadRequest(w, "套餐未开通，请用同一账号重试")
			return
		}
		pkgInfo = map[string]any{"package_name": pkg.Name, "traffic_limit_gb": pkg.TrafficLimitGB, "cycle_days": pkg.CycleDays, "end_date": end.Format("2006-01-02")}
	}
	_ = h.repo.UpdateTGHandle(ctx, requestedUsername, tgID, tgHandle)
	_, _ = h.repo.GetOrCreateUserToken(ctx, requestedUsername)
	SendUserRegisteredNotification(ctx, requestedUsername, email, "TG 注册")
	SendTelegramBoundNotification(ctx, requestedUsername, tgID, tgHandle)

	respPw := plainPw
	if userSetPw { // 用户自设密码,不回显
		respPw = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":          true,
		"username":         requestedUsername,
		"kind":             "new",
		"initial_password": respPw,
		"package":          pkgInfo,
		"warnings":         warnings,
	})
}

// bindAdmin POST /bind-admin {telegram_id, telegram_handle}:把 TG 自动绑到主控管理员账号。
// 用于 Mini App:管理员打开面板时若未绑定,自动绑到(默认单一的)管理员账号。
func (h *TGBotAPIHandler) bindAdmin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TelegramID     int64  `json:"telegram_id"`
		TelegramHandle string `json:"telegram_handle"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.TelegramID == 0 {
		writeJSONError(w, http.StatusBadRequest, "telegram_id 必填")
		return
	}
	ctx := r.Context()

	// 已绑 → 幂等返回
	if existing, ok := h.repo.GetUsernameByTelegramID(ctx, body.TelegramID); ok {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "username": existing})
		return
	}

	adminUser := h.repo.GetSystemNodeOwner(ctx) // role=admin 最早一个(无则回退 "admin")
	u, err := h.repo.GetUser(ctx, adminUser)
	if err != nil || u.Role != "admin" {
		writeJSONError(w, http.StatusNotFound, "未找到管理员账号")
		return
	}
	if boundTG := h.repo.GetTelegramIDByUsername(ctx, adminUser); boundTG != 0 && boundTG != body.TelegramID {
		log.Printf("[TGBOT] 管理员账号重新绑定到新的 Telegram ID: admin=%s, old_tg=%d, new_tg=%d", adminUser, boundTG, body.TelegramID)
	}
	if err := h.repo.BindTelegram(ctx, adminUser, body.TelegramID, body.TelegramHandle); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "绑定失败: "+err.Error())
		return
	}
	_ = h.repo.WriteTGAudit(ctx, storage.TGAudit{
		TGID: body.TelegramID, Username: adminUser, Action: "bind", Detail: "auto-admin",
	})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "username": adminUser})
}

// ============ /unbind ============

func (h *TGBotAPIHandler) unbind(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TelegramID int64 `json:"telegram_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.TelegramID == 0 {
		writeJSONError(w, http.StatusBadRequest, "telegram_id 必填")
		return
	}
	username, ok := h.repo.GetUsernameByTelegramID(r.Context(), body.TelegramID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "TG 未绑定任何账号")
		return
	}
	if err := h.repo.UnbindTelegram(r.Context(), username); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.repo.WriteTGAudit(r.Context(), storage.TGAudit{
		TGID: body.TelegramID, Username: username,
		Action: "unbind", Detail: "via tgbot client",
	})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "username": username})
}

// ============ /user-by-tg ============

func (h *TGBotAPIHandler) userByTG(w http.ResponseWriter, r *http.Request) {
	tgIDStr := r.URL.Query().Get("tg_id")
	tgID, err := strconv.ParseInt(tgIDStr, 10, 64)
	if err != nil || tgID == 0 {
		writeJSONError(w, http.StatusBadRequest, "tg_id 必填且为整数")
		return
	}
	username, ok := h.repo.GetUsernameByTelegramID(r.Context(), tgID)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "bound": false})
		return
	}
	user, err := h.repo.GetUser(r.Context(), username)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	notifyEnabled, _ := h.repo.GetTGNotify(r.Context(), tgID)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":        true,
		"bound":          true,
		"username":       username,
		"role":           user.Role,
		"is_active":      user.IsActive,
		"notify_enabled": notifyEnabled,
	})
}

// ============ /user-summary ============

func (h *TGBotAPIHandler) userSummary(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "username 必填")
		return
	}
	user, err := h.repo.GetUser(r.Context(), username)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "user not found")
		return
	}

	out := map[string]any{
		"success":           true,
		"username":          user.Username,
		"role":              user.Role,
		"is_active":         user.IsActive,
		"email":             user.Email,
		"telegram_id":       0,
		"telegram_username": "",
	}
	// 套餐
	if user.PackageID > 0 {
		pkg, perr := h.repo.GetPackage(r.Context(), user.PackageID)
		if perr == nil && pkg != nil {
			limit := pkg.TrafficLimitBytes
			if limit <= 0 {
				limit = int64(pkg.TrafficLimitGB * 1024 * 1024 * 1024)
			}
			out["package"] = map[string]any{
				"id":               pkg.ID,
				"name":             pkg.Name,
				"traffic_limit":    limit,
				"traffic_limit_gb": pkg.TrafficLimitGB,
				"cycle_days":       pkg.CycleDays,
				"traffic_mode":     pkg.TrafficMode,
				"speed_limit_mbps": pkg.SpeedLimitMbps,
				"device_limit":     pkg.DeviceLimit,
			}
		}
	}
	if user.PackageEndDate != nil {
		out["package_end_date"] = user.PackageEndDate.Format(time.RFC3339)
	}
	// 流量
	rows, _ := h.repo.GetUserTrafficByUsername(r.Context(), username)
	var sumUp, sumDown, totalUp, totalDown int64
	for _, t := range rows {
		sumUp += t.Uplink
		sumDown += t.Downlink
		totalUp += t.TotalUplink
		totalDown += t.TotalDownlink
	}
	out["traffic"] = map[string]any{
		"cycle_uplink":   sumUp,
		"cycle_downlink": sumDown,
		"total_uplink":   totalUp,
		"total_downlink": totalDown,
	}
	writeJSON(w, http.StatusOK, out)
}

// ============ /user-subscriptions ============

func (h *TGBotAPIHandler) userSubscriptions(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "username 必填")
		return
	}
	subs, err := h.repo.GetUserSubscriptions(r.Context(), username)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = h.repo.GetOrCreateUserToken(r.Context(), username) // 确保有短码(修复老账号)
	userShortCode, _ := h.repo.GetEffectiveUserShortCode(r.Context(), username)

	type subOut struct {
		ID              int64  `json:"id"`
		Name            string `json:"name"`
		Description     string `json:"description"`
		FileShortCode   string `json:"file_short_code,omitempty"`
		CustomShortCode string `json:"custom_short_code,omitempty"`
		// CombinedCode 拼好的:有 custom 优先 custom,否则 file + user_short
		CombinedCode string `json:"combined_code"`
	}
	out := make([]subOut, 0, len(subs))
	for _, sf := range subs {
		combined := strings.TrimSpace(sf.CustomShortCode)
		if combined == "" {
			combined = sf.FileShortCode + userShortCode
		}
		out = append(out, subOut{
			ID: sf.ID, Name: sf.Name, Description: sf.Description,
			FileShortCode: sf.FileShortCode, CustomShortCode: sf.CustomShortCode,
			CombinedCode: combined,
		})
	}

	resp := map[string]any{
		"success":         true,
		"user_short_code": userShortCode,
		"subscriptions":   out,
	}
	// 默认订阅:用户套餐的动态订阅(/x/{套餐短码}{用户短码}),无需分配 subscribe_file,
	// 与网页端「登录即见」的默认订阅一致。
	if user, uerr := h.repo.GetUser(r.Context(), username); uerr == nil && user.PackageID > 0 {
		if pkg, perr := h.repo.GetPackage(r.Context(), user.PackageID); perr == nil && pkg != nil &&
			strings.TrimSpace(pkg.ShortCode) != "" {
			resp["default_subscription"] = subOut{
				Name:         pkg.Name,
				Description:  "套餐默认订阅",
				CombinedCode: pkg.ShortCode + userShortCode,
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// ============ /user-nodes ============

func (h *TGBotAPIHandler) userNodes(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "username 必填")
		return
	}
	nodeIDs, err := ResolveEffectiveUserNodeIDs(r.Context(), h.repo, username, time.Now().UTC())
	if errors.Is(err, storage.ErrUserNotFound) {
		writeJSONError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "resolve user nodes failed")
		return
	}

	// 一次拉所有 server,做 name → status 查找表
	servers, err := h.repo.ListRemoteServers(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "resolve server status failed")
		return
	}
	serverStatus := make(map[string]string, len(servers))
	for _, s := range servers {
		serverStatus[s.Name] = s.Status
	}

	type nodeOut struct {
		ID           int64  `json:"id"`
		Name         string `json:"name"`
		Protocol     string `json:"protocol"`
		ServerName   string `json:"server_name"`
		ServerStatus string `json:"server_status"`
		ServerOnline bool   `json:"server_online"`
		InboundTag   string `json:"inbound_tag,omitempty"`
		NodeType     string `json:"node_type,omitempty"`
		Enabled      bool   `json:"enabled"`
	}
	out := make([]nodeOut, 0, len(nodeIDs))
	for _, nid := range nodeIDs {
		n, err := h.repo.GetNodeByID(r.Context(), nid)
		if err != nil {
			continue
		}
		status := serverStatus[n.OriginalServer]
		out = append(out, nodeOut{
			ID: n.ID, Name: n.NodeName, Protocol: n.Protocol,
			ServerName: n.OriginalServer, ServerStatus: status,
			ServerOnline: status == "connected",
			InboundTag:   n.InboundTag, NodeType: n.NodeType,
			Enabled: n.Enabled,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "nodes": out})
}

// ============ 用户自助通知 ============

// setNotify POST /notify {telegram_id, enabled} 开关用户的每日通知。
func (h *TGBotAPIHandler) setNotify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TelegramID int64 `json:"telegram_id"`
		Enabled    bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.TelegramID == 0 {
		writeJSONError(w, http.StatusBadRequest, "telegram_id 必填")
		return
	}
	if err := h.repo.SetTGNotify(r.Context(), body.TelegramID, body.Enabled); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "enabled": body.Enabled})
}

// notifyDigest GET /notify-digest 返回已开通知用户的流量 + 到期,供 bot 每日推送。
func (h *TGBotAPIHandler) notifyDigest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	targets, err := h.repo.ListNotifyUsers(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type digestUser struct {
		Username       string  `json:"username"`
		TelegramID     int64   `json:"telegram_id"`
		PackageName    string  `json:"package_name,omitempty"`
		TrafficLimitGB float64 `json:"traffic_limit_gb"`
		CycleUplink    int64   `json:"cycle_uplink"`
		CycleDownlink  int64   `json:"cycle_downlink"`
		TotalUplink    int64   `json:"total_uplink"`
		TotalDownlink  int64   `json:"total_downlink"`
		PackageEndDate string  `json:"package_end_date,omitempty"`
	}

	users := make([]digestUser, 0, len(targets))
	for _, t := range targets {
		du := digestUser{Username: t.Username, TelegramID: t.TelegramID}
		if t.PackageID > 0 {
			if pkg, perr := h.repo.GetPackage(ctx, t.PackageID); perr == nil && pkg != nil {
				du.PackageName = pkg.Name
				du.TrafficLimitGB = pkg.TrafficLimitGB
			}
		}
		if t.PackageEndDate != nil {
			du.PackageEndDate = t.PackageEndDate.Format(time.RFC3339)
		}
		rows, _ := h.repo.GetUserTrafficByUsername(ctx, t.Username)
		for _, tr := range rows {
			du.CycleUplink += tr.Uplink
			du.CycleDownlink += tr.Downlink
			du.TotalUplink += tr.TotalUplink
			du.TotalDownlink += tr.TotalDownlink
		}
		users = append(users, du)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "users": users})
}

// userDailyTraffic GET /user-daily-traffic?username= 返回用户套餐周期内每日用量(GB)。
// 复用 ListUserRecent(每日累计快照)+ 差分,口径同 /api/traffic/summary 的 history。
func (h *TGBotAPIHandler) userDailyTraffic(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "username 必填")
		return
	}
	ctx := r.Context()

	days := 31
	if user, err := h.repo.GetUser(ctx, username); err == nil && user.PackageID > 0 {
		if pkg, perr := h.repo.GetPackage(ctx, user.PackageID); perr == nil && pkg != nil && pkg.CycleDays > 0 {
			days = pkg.CycleDays + 1
			if days > 62 {
				days = 62
			}
		}
	}

	records, err := h.repo.ListUserRecent(ctx, username, days)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].Date.Before(records[j].Date) })

	type dayUsage struct {
		Date   string  `json:"date"`
		UsedGB float64 `json:"used_gb"`
	}
	out := make([]dayUsage, 0, len(records))
	var prevUsed int64
	var hasPrev bool
	for _, rec := range records {
		delta := rec.TotalUsed
		if hasPrev {
			delta = rec.TotalUsed - prevUsed
			if delta < 0 {
				delta = 0
			}
		}
		prevUsed = rec.TotalUsed
		hasPrev = true
		out = append(out, dayUsage{Date: rec.Date.Format("2006-01-02"), UsedGB: roundUpTwoDecimals(bytesToGigabytes(delta))})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "history": out})
}

// redeem POST /redeem {code, telegram_id}:已绑定用户用兑换码续期(只延长到期时间,不重置流量)。
func (h *TGBotAPIHandler) redeem(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code       string `json:"code"`
		TelegramID int64  `json:"telegram_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	body.Code = strings.ToUpper(strings.TrimSpace(body.Code))
	if body.Code == "" || body.TelegramID == 0 {
		writeJSONError(w, http.StatusBadRequest, "code 和 telegram_id 必填")
		return
	}
	ctx := r.Context()

	existing, ok := h.repo.GetUsernameByTelegramID(ctx, body.TelegramID)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "该 TG 未绑定账号,请先注册")
		return
	}
	ic, ok := h.repo.GetInviteCode(ctx, body.Code)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "兑换码不存在")
		return
	}
	if !ic.IsUsable() {
		writeJSONError(w, http.StatusBadRequest, "兑换码不可用(已撤销/已用尽/已过期)")
		return
	}
	if ic.Kind != "new" || ic.Purpose == "register" || ic.PackageID == nil {
		writeJSONError(w, http.StatusBadRequest, "该兑换码无套餐,无法续期")
		return
	}
	pkg, err := h.repo.GetPackage(ctx, *ic.PackageID)
	if err != nil || pkg == nil {
		writeJSONError(w, http.StatusInternalServerError, "套餐不存在")
		return
	}
	if ic.BindUsername != "" && ic.BindUsername != existing {
		_ = h.repo.RecordTGInviteFailure(ctx, ic.Code, existing, body.TelegramID, "renew", "续期码不适用于当前账号")
		writeBadRequest(w, "此续期码不适用于当前账号")
		return
	}
	var end time.Time
	var warnings []string
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	err = withStableUserPackageAuthorizationLease(bounded, h.repo, existing, []int64{pkg.ID}, func(leased context.Context, user storage.User) error {
		if !user.IsActive || user.Role != storage.RoleUser {
			return errors.New("账号不可续期")
		}
		if ic.Purpose == "renew" && user.PackageID > 0 && user.PackageID != pkg.ID && !ic.AllowPackageChange {
			_ = h.repo.RecordTGInviteFailure(leased, ic.Code, existing, body.TelegramID, "renew", "续期码不允许更换套餐")
			return errors.New("此续期码不允许更换套餐")
		}
		now := time.Now()
		start, base := now, now
		if user.PackageEndDate != nil && user.PackageEndDate.After(now) {
			base = *user.PackageEndDate
		}
		if user.PackageID == pkg.ID && user.PackageStartDate != nil && !user.PackageStartDate.After(now) {
			start = *user.PackageStartDate
		}
		end = tgInviteEnd(base, ic, *pkg)
		isReset, resetDay := resolveTGResetPolicy(pkg, &user, now)
		id, err := h.repo.BeginTGInvite(leased, ic.Code, existing, body.TelegramID, "renew", "", "", false)
		if err != nil {
			return err
		}
		work := storage.WithTGPackageInvite(leased, id, existing, pkg.ID, end)
		if user.PackageID == pkg.ID {
			work = storage.WithManagementPackageRenewal(work)
		}
		if h.assign != nil {
			h.assign.forgetReconciledPackage(existing)
			defer h.assign.forgetReconciledPackage(existing)
			warnings, err = h.assign.assignAndProvisionLocked(work, existing, pkg.ID, start, end, isReset, resetDay)
		} else {
			err = h.repo.AssignPackageToUser(work, existing, pkg.ID, start, end, isReset, resetDay)
		}
		if err != nil {
			check, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			current, readErr := h.repo.GetUser(check, existing)
			if readErr == nil && current.PackageID == pkg.ID && current.PackageEndDate != nil && current.PackageEndDate.Equal(end) {
				warnings = append(warnings, "套餐已更新，部分服务下发待重试")
				return nil
			}
			if readErr == nil {
				_ = h.repo.RefundTGInvite(check, id, "套餐续期未完成")
			}
			h.failTGAssignment(id, err)
			return errors.New("续期未完成，请重试或联系管理员")
		}
		return nil
	})
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "kind": "renew", "username": existing,
		"package_name": pkg.Name, "end_date": end.Format("2006-01-02"), "warnings": warnings,
	})
}

func tgInviteEnd(start time.Time, invite storage.InviteCode, pkg storage.Package) time.Time {
	if invite.DurationMonths > 0 {
		month := time.Date(start.Year(), start.Month()+time.Month(invite.DurationMonths), 1, start.Hour(), start.Minute(), start.Second(), start.Nanosecond(), start.Location())
		last := month.AddDate(0, 1, -1).Day()
		return month.AddDate(0, 0, min(start.Day(), last)-1)
	}
	return start.AddDate(0, 0, pkg.CycleDays)
}

func (h *TGBotAPIHandler) failTGAssignment(id int64, reason error) {
	log.Printf("[TGBOT] invite attempt %d: %v", id, reason)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = h.repo.FailTGInvite(ctx, id, "套餐分配失败，可重试")
}

// adminSubview GET /admin-subview?username= 返回「系统订阅列表第一个订阅」及其节点(名/协议/在线状态)。
// 用于管理员账号(无套餐、无个人订阅)在 Mini App 里有可用的订阅与节点视图。
func (h *TGBotAPIHandler) adminSubview(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "username 必填")
		return
	}
	ctx := r.Context()
	files, err := h.repo.ListSubscribeFiles(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(files) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "subscription": nil, "nodes": []any{}})
		return
	}
	f := files[0]
	_, _ = h.repo.GetOrCreateUserToken(ctx, username) // 确保有短码(修复老账号)
	userShort, _ := h.repo.GetEffectiveUserShortCode(ctx, username)
	combined := strings.TrimSpace(f.CustomShortCode)
	if combined == "" {
		combined = f.FileShortCode + userShort
	}

	servers, _ := h.repo.ListRemoteServers(ctx)
	serverStatus := make(map[string]string, len(servers))
	for _, s := range servers {
		serverStatus[s.Name] = s.Status
	}

	type nodeOut struct {
		NodeID   int64  `json:"node_id"`
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
		Status   string `json:"status"` // online | offline | unknown
	}
	nodes := make([]nodeOut, 0, len(f.SelectedNodeIDs))
	for _, id := range f.SelectedNodeIDs {
		n, err := h.repo.GetNodeByID(ctx, id)
		if err != nil {
			continue
		}
		st := "offline"
		if s := serverStatus[n.OriginalServer]; s == "connected" {
			st = "online"
		} else if strings.TrimSpace(n.OriginalServer) == "" || s == "" {
			st = "unknown"
		}
		nodes = append(nodes, nodeOut{NodeID: n.ID, Name: n.NodeName, Protocol: n.Protocol, Status: st})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success":      true,
		"subscription": map[string]any{"name": f.Name, "combined_code": combined},
		"nodes":        nodes,
	})
}

// 占位:避免编译器报错(若未来 storage 没暴露某方法,可在这里 stub)
var _ = errors.New
