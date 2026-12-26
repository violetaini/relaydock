package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/violetaini/relaydock/internal/notify"
	"github.com/violetaini/relaydock/internal/storage"
)

const (
	notifyTelegramUseUserBotKey = "notify_telegram_use_user_bot"
	notifyEmailConfigKey        = "notify_email_config"
)

type notifyConfigResponse struct {
	NotifyEnabled                 bool   `json:"notify_enabled"`
	TelegramUseUserBot            bool   `json:"telegram_use_user_bot"`
	TelegramBotToken              string `json:"telegram_bot_token"`
	TelegramChatID                string `json:"telegram_chat_id"`
	NotifyLogin                   bool   `json:"notify_login"`
	NotifySubscribeFetch          bool   `json:"notify_subscribe_fetch"`
	NotifyDailyTraffic            bool   `json:"notify_daily_traffic"`
	NotifyServerOffline           bool   `json:"notify_server_offline"`
	NotifyServerOnline            bool   `json:"notify_server_online"`
	NotifyTrafficThreshold        bool   `json:"notify_traffic_threshold"`
	NotifyDailyTrafficTime        string `json:"notify_daily_traffic_time"`
	NotifyTrafficThresholdPct     int    `json:"notify_traffic_threshold_percent"`
	NotifyTrafficThreshold80      bool   `json:"notify_traffic_threshold_80"`
	NotifyOverLimit               bool   `json:"notify_over_limit"`
	NotifyPackageExpiring         bool   `json:"notify_package_expiring"`
	NotifyPackageExpiringDays     int    `json:"notify_package_expiring_days"`
	NotifyPackageExpired          bool   `json:"notify_package_expired"`
	NotifyUserRegistered          bool   `json:"notify_user_registered"`
	NotifyTelegramBound           bool   `json:"notify_telegram_bound"`
	NotifyCertResult              bool   `json:"notify_cert_result"`
	NotifyAgentLongOffline        bool   `json:"notify_agent_long_offline"`
	NotifyAgentLongOfflineMinutes int    `json:"notify_agent_long_offline_minutes"`
	NotifyDeviceLimitExceeded     bool   `json:"notify_device_limit_exceeded"`
	NotifyServerToleranceSeconds  int    `json:"notify_server_tolerance_seconds"`
	notify.EmailConfig
}

type notifyConfigRequest struct {
	NotifyEnabled                 bool   `json:"notify_enabled"`
	TelegramUseUserBot            bool   `json:"telegram_use_user_bot"`
	TelegramBotToken              string `json:"telegram_bot_token"`
	TelegramChatID                string `json:"telegram_chat_id"`
	NotifyLogin                   bool   `json:"notify_login"`
	NotifySubscribeFetch          bool   `json:"notify_subscribe_fetch"`
	NotifyDailyTraffic            bool   `json:"notify_daily_traffic"`
	NotifyServerOffline           bool   `json:"notify_server_offline"`
	NotifyServerOnline            bool   `json:"notify_server_online"`
	NotifyTrafficThreshold        bool   `json:"notify_traffic_threshold"`
	NotifyDailyTrafficTime        string `json:"notify_daily_traffic_time"`
	NotifyTrafficThresholdPct     int    `json:"notify_traffic_threshold_percent"`
	NotifyTrafficThreshold80      bool   `json:"notify_traffic_threshold_80"`
	NotifyOverLimit               bool   `json:"notify_over_limit"`
	NotifyPackageExpiring         bool   `json:"notify_package_expiring"`
	NotifyPackageExpiringDays     int    `json:"notify_package_expiring_days"`
	NotifyPackageExpired          bool   `json:"notify_package_expired"`
	NotifyUserRegistered          bool   `json:"notify_user_registered"`
	NotifyTelegramBound           bool   `json:"notify_telegram_bound"`
	NotifyCertResult              bool   `json:"notify_cert_result"`
	NotifyAgentLongOffline        bool   `json:"notify_agent_long_offline"`
	NotifyAgentLongOfflineMinutes int    `json:"notify_agent_long_offline_minutes"`
	NotifyDeviceLimitExceeded     bool   `json:"notify_device_limit_exceeded"`
	NotifyServerToleranceSeconds  *int   `json:"notify_server_tolerance_seconds"`
	notify.EmailConfig
}

type NotifyConfigHandler struct {
	repo *storage.TrafficRepository
}

func NewNotifyConfigHandler(repo *storage.TrafficRepository) *NotifyConfigHandler {
	return &NotifyConfigHandler{repo: repo}
}

func maskNotifySecret(secret string) string {
	if secret == "" {
		return ""
	}
	if len(secret) > 4 {
		return strings.Repeat("*", len(secret)-4) + secret[len(secret)-4:]
	}
	return strings.Repeat("*", len(secret))
}

func sanitizeHeaderSingleLine(v string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(v))
}

func loadTelegramUseUserBot(ctx context.Context, repo *storage.TrafficRepository) bool {
	if repo == nil {
		return false
	}
	v, err := repo.GetSystemSetting(ctx, notifyTelegramUseUserBotKey)
	return err == nil && (v == "1" || strings.EqualFold(v, "true"))
}

func loadNotifyEmailConfig(ctx context.Context, repo *storage.TrafficRepository) notify.EmailConfig {
	cfg := notify.EmailConfig{
		Provider:      "smtp",
		SMTPSecurity:  "starttls",
		SMTPPort:      587,
		MailgunRegion: "us",
	}
	if repo == nil {
		return cfg
	}
	raw, err := repo.GetSystemSetting(ctx, notifyEmailConfigKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return cfg
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	cfg.Provider = notify.NormalizeEmailProvider(cfg.Provider)
	cfg.SMTPSecurity = notify.NormalizeSMTPSecurity(cfg.SMTPSecurity)
	if cfg.MailgunRegion == "" {
		cfg.MailgunRegion = "us"
	}
	return cfg
}

// BuildRuntimeNotifyConfig loads full notification config including shared user TG Bot token and email channel.
func BuildRuntimeNotifyConfig(ctx context.Context, repo *storage.TrafficRepository, sysCfg storage.SystemConfig) notify.Config {
	useUserBot := loadTelegramUseUserBot(ctx, repo)
	botToken := sysCfg.TelegramBotToken
	if useUserBot && repo != nil {
		if sharedToken, err := repo.GetSystemSetting(ctx, "tgbot_token"); err == nil {
			botToken = strings.TrimSpace(sharedToken)
		}
	}
	return notify.Config{
		Enabled:                   sysCfg.NotifyEnabled,
		TelegramUseUserBot:        useUserBot,
		BotToken:                  botToken,
		ChatID:                    sysCfg.TelegramChatID,
		Email:                     loadNotifyEmailConfig(ctx, repo),
		NotifyLogin:               sysCfg.NotifyLogin,
		NotifySubscribeFetch:      sysCfg.NotifySubscribeFetch,
		NotifyDailyTraffic:        sysCfg.NotifyDailyTraffic,
		NotifyServerOffline:       sysCfg.NotifyServerOffline,
		NotifyServerOnline:        sysCfg.NotifyServerOnline,
		NotifyTrafficThreshold:    sysCfg.NotifyTrafficThreshold,
		DailyTrafficTime:          sysCfg.NotifyDailyTrafficTime,
		TrafficThresholdPercent:   sysCfg.NotifyTrafficThresholdPercent,
		NotifyTrafficThreshold80:  sysCfg.NotifyTrafficThreshold80,
		NotifyOverLimit:           sysCfg.NotifyOverLimit,
		NotifyPackageExpiring:     sysCfg.NotifyPackageExpiring,
		PackageExpiringDaysAhead:  sysCfg.NotifyPackageExpiringDays,
		NotifyPackageExpired:      sysCfg.NotifyPackageExpired,
		NotifyUserRegistered:      sysCfg.NotifyUserRegistered,
		NotifyTelegramBound:       sysCfg.NotifyTelegramBound,
		NotifyCertResult:          sysCfg.NotifyCertResult,
		NotifyAgentLongOffline:    sysCfg.NotifyAgentLongOffline,
		AgentLongOfflineMinutes:   sysCfg.NotifyAgentLongOfflineMinutes,
		NotifyDeviceLimitExceeded: sysCfg.NotifyDeviceLimitExceeded,
	}
}

func syncNotifierUserBotToken(token string) {
	n := GetNotifier()
	if n == nil {
		return
	}
	cfg := n.GetConfig()
	if !cfg.TelegramUseUserBot {
		return
	}
	cfg.BotToken = strings.TrimSpace(token)
	n.UpdateConfig(cfg)
}

func (h *NotifyConfigHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/test") && r.Method == http.MethodPost {
		h.handleTest(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleGet(w, r)
	case http.MethodPut:
		h.handleUpdate(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *NotifyConfigHandler) handleGet(w http.ResponseWriter, r *http.Request) {
	sysCfg, err := h.repo.GetSystemConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	emailCfg := loadNotifyEmailConfig(r.Context(), h.repo)
	emailCfg.SMTPPassword = maskNotifySecret(emailCfg.SMTPPassword)
	emailCfg.APIKey = maskNotifySecret(emailCfg.APIKey)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(notifyConfigResponse{
		NotifyEnabled:                 sysCfg.NotifyEnabled,
		TelegramUseUserBot:            loadTelegramUseUserBot(r.Context(), h.repo),
		TelegramBotToken:              maskNotifySecret(sysCfg.TelegramBotToken),
		TelegramChatID:                sysCfg.TelegramChatID,
		NotifyLogin:                   sysCfg.NotifyLogin,
		NotifySubscribeFetch:          sysCfg.NotifySubscribeFetch,
		NotifyDailyTraffic:            sysCfg.NotifyDailyTraffic,
		NotifyServerOffline:           sysCfg.NotifyServerOffline,
		NotifyServerOnline:            sysCfg.NotifyServerOnline,
		NotifyTrafficThreshold:        sysCfg.NotifyTrafficThreshold,
		NotifyDailyTrafficTime:        sysCfg.NotifyDailyTrafficTime,
		NotifyTrafficThresholdPct:     sysCfg.NotifyTrafficThresholdPercent,
		NotifyTrafficThreshold80:      sysCfg.NotifyTrafficThreshold80,
		NotifyOverLimit:               sysCfg.NotifyOverLimit,
		NotifyPackageExpiring:         sysCfg.NotifyPackageExpiring,
		NotifyPackageExpiringDays:     sysCfg.NotifyPackageExpiringDays,
		NotifyPackageExpired:          sysCfg.NotifyPackageExpired,
		NotifyUserRegistered:          sysCfg.NotifyUserRegistered,
		NotifyTelegramBound:           sysCfg.NotifyTelegramBound,
		NotifyCertResult:              sysCfg.NotifyCertResult,
		NotifyAgentLongOffline:        sysCfg.NotifyAgentLongOffline,
		NotifyAgentLongOfflineMinutes: sysCfg.NotifyAgentLongOfflineMinutes,
		NotifyDeviceLimitExceeded:     sysCfg.NotifyDeviceLimitExceeded,
		NotifyServerToleranceSeconds:  h.repo.GetServerNotifyToleranceSeconds(r.Context()),
		EmailConfig:                   emailCfg,
	})
}

func (h *NotifyConfigHandler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var req notifyConfigRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	sysCfg, err := h.repo.GetSystemConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	if req.TelegramBotToken != "" && !strings.Contains(req.TelegramBotToken, "*") {
		sysCfg.TelegramBotToken = req.TelegramBotToken
	}

	sysCfg.NotifyEnabled = req.NotifyEnabled
	sysCfg.TelegramChatID = req.TelegramChatID
	sysCfg.NotifyLogin = req.NotifyLogin
	sysCfg.NotifySubscribeFetch = req.NotifySubscribeFetch
	sysCfg.NotifyDailyTraffic = req.NotifyDailyTraffic
	sysCfg.NotifyServerOffline = req.NotifyServerOffline
	sysCfg.NotifyServerOnline = req.NotifyServerOnline
	sysCfg.NotifyTrafficThreshold = req.NotifyTrafficThreshold
	if req.NotifyDailyTrafficTime != "" {
		sysCfg.NotifyDailyTrafficTime = req.NotifyDailyTrafficTime
	}
	if req.NotifyTrafficThresholdPct > 0 && req.NotifyTrafficThresholdPct <= 100 {
		sysCfg.NotifyTrafficThresholdPercent = req.NotifyTrafficThresholdPct
	}

	sysCfg.NotifyTrafficThreshold80 = req.NotifyTrafficThreshold80
	sysCfg.NotifyOverLimit = req.NotifyOverLimit
	sysCfg.NotifyPackageExpiring = req.NotifyPackageExpiring
	if req.NotifyPackageExpiringDays > 0 && req.NotifyPackageExpiringDays <= 365 {
		sysCfg.NotifyPackageExpiringDays = req.NotifyPackageExpiringDays
	}
	sysCfg.NotifyPackageExpired = req.NotifyPackageExpired
	sysCfg.NotifyUserRegistered = req.NotifyUserRegistered
	sysCfg.NotifyTelegramBound = req.NotifyTelegramBound
	sysCfg.NotifyCertResult = req.NotifyCertResult
	sysCfg.NotifyAgentLongOffline = req.NotifyAgentLongOffline
	if req.NotifyAgentLongOfflineMinutes > 0 && req.NotifyAgentLongOfflineMinutes <= 1440 {
		sysCfg.NotifyAgentLongOfflineMinutes = req.NotifyAgentLongOfflineMinutes
	}
	sysCfg.NotifyDeviceLimitExceeded = req.NotifyDeviceLimitExceeded

	if err := h.repo.UpdateSystemConfig(r.Context(), sysCfg); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	useUserBotVal := "0"
	if req.TelegramUseUserBot {
		useUserBotVal = "1"
	}
	if err := h.repo.SetSystemSetting(r.Context(), notifyTelegramUseUserBotKey, useUserBotVal); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	existingEmail := loadNotifyEmailConfig(r.Context(), h.repo)
	nextEmail := req.EmailConfig
	nextEmail.Provider = notify.NormalizeEmailProvider(nextEmail.Provider)
	nextEmail.SMTPSecurity = notify.NormalizeSMTPSecurity(nextEmail.SMTPSecurity)
	nextEmail.FromName = sanitizeHeaderSingleLine(nextEmail.FromName)
	nextEmail.FromAddress = sanitizeHeaderSingleLine(nextEmail.FromAddress)
	nextEmail.To = sanitizeHeaderSingleLine(nextEmail.To)
	nextEmail.SMTPHost = sanitizeHeaderSingleLine(nextEmail.SMTPHost)
	nextEmail.SMTPUsername = sanitizeHeaderSingleLine(nextEmail.SMTPUsername)
	nextEmail.MailgunDomain = sanitizeHeaderSingleLine(nextEmail.MailgunDomain)
	nextEmail.APIEndpoint = strings.TrimSpace(nextEmail.APIEndpoint)
	if nextEmail.APIEndpoint != "" {
		parsedEP, perr := url.Parse(nextEmail.APIEndpoint)
		if perr != nil || (parsedEP.Scheme != "https" && parsedEP.Scheme != "http") || parsedEP.Host == "" {
			writeError(w, http.StatusBadRequest, errors.New("邮件接口地址必须为合法的 http(s) URL"))
			return
		}
		if _, pubErr := resolvePublicProbeHost(r.Context(), parsedEP.Hostname()); pubErr != nil {
			writeError(w, http.StatusBadRequest, errors.New("邮件接口地址禁止指向内网或保留地址"))
			return
		}
	}
	if nextEmail.MailgunRegion == "" {
		nextEmail.MailgunRegion = "us"
	}
	if nextEmail.SMTPPassword == "" || strings.Contains(nextEmail.SMTPPassword, "*") {
		if strings.Contains(nextEmail.SMTPPassword, "*") {
			nextEmail.SMTPPassword = existingEmail.SMTPPassword
		}
	}
	if strings.Contains(nextEmail.APIKey, "*") {
		nextEmail.APIKey = existingEmail.APIKey
	}
	if encodedEmail, err := json.Marshal(nextEmail); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	} else if err := h.repo.SetSystemSetting(r.Context(), notifyEmailConfigKey, string(encodedEmail)); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	if req.NotifyServerToleranceSeconds != nil {
		if err := h.repo.SetServerNotifyToleranceSeconds(r.Context(), *req.NotifyServerToleranceSeconds); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}

	if n := GetNotifier(); n != nil {
		n.UpdateConfig(BuildRuntimeNotifyConfig(r.Context(), h.repo, sysCfg))
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (h *NotifyConfigHandler) handleTest(w http.ResponseWriter, r *http.Request) {
	n := GetNotifier()
	if n == nil {
		writeError(w, http.StatusInternalServerError, errors.New("notifier unavailable"))
		return
	}

	var req struct {
		Channel string `json:"channel"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	channel := strings.TrimSpace(req.Channel)
	if channel == "" {
		channel = "telegram"
	}

	if err := n.SendTestChannel(r.Context(), channel); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}
