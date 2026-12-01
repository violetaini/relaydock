package notify

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

type Notifier struct {
	mu  sync.RWMutex
	cfg Config
	// sendMu 串行化所有 Telegram 发送:多个 goroutine 同时 go n.Send(...) 会导致 HTTP 请求乱序到达,
	// 用户看到的消息顺序就和事件触发顺序对不上(典型现象:重启 agent 后"上线"比"下线"先收到)。
	sendMu sync.Mutex
}

func New(cfg Config) *Notifier {
	return &Notifier{cfg: cfg}
}

func (n *Notifier) UpdateConfig(cfg Config) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cfg = cfg
}

func (n *Notifier) GetConfig() Config {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.cfg
}

// SkipReason 取值:enabled / global_disabled / bot_token_empty / chat_id_empty / event_disabled
// 上层 helper 根据 reason 做 throttled log,排查"为什么有时不发"用。
type SkipReason string

const (
	ReasonEnabled        SkipReason = ""
	ReasonGlobalDisabled SkipReason = "global_disabled"
	ReasonBotTokenEmpty  SkipReason = "bot_token_empty"
	ReasonChatIDEmpty    SkipReason = "chat_id_empty"
	ReasonEventDisabled  SkipReason = "event_disabled"
)

func (n *Notifier) telegramReadyLocked() (bool, SkipReason) {
	if !n.cfg.Enabled {
		return false, ReasonGlobalDisabled
	}
	if n.cfg.BotToken == "" {
		return false, ReasonBotTokenEmpty
	}
	if n.cfg.ChatID == "" {
		return false, ReasonChatIDEmpty
	}
	return true, ReasonEnabled
}

// CheckEnabled 返回 (是否启用, 不启用原因)。
//   - 至少一个通知渠道(Telegram 或邮件)配置就绪 + 该事件开关打开:(true, ReasonEnabled)
//   - 全部渠道均未启用或缺少必要配置 / 该事件开关 off:(false, 对应 reason)
//
// 上层 notifyAsync 拿 reason 做 throttled log,避免静默丢消息时用户无法排查。
func (n *Notifier) CheckEnabled(eventType EventType) (bool, SkipReason) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	tgOK, tgReason := n.telegramReadyLocked()
	emailOK := n.cfg.Email.Ready()
	if !tgOK && !emailOK {
		return false, tgReason
	}

	var on bool
	switch eventType {
	case EventLogin:
		on = n.cfg.NotifyLogin
	case EventSubscribeFetch:
		on = n.cfg.NotifySubscribeFetch
	case EventDailyTraffic:
		on = n.cfg.NotifyDailyTraffic
	case EventServerOffline:
		on = n.cfg.NotifyServerOffline
	case EventServerOnline:
		on = n.cfg.NotifyServerOnline
	case EventTrafficThreshold:
		on = n.cfg.NotifyTrafficThreshold
	case EventTrafficThreshold80:
		on = n.cfg.NotifyTrafficThreshold80
	case EventOverLimit:
		on = n.cfg.NotifyOverLimit
	case EventPackageExpiring:
		on = n.cfg.NotifyPackageExpiring
	case EventPackageExpired:
		on = n.cfg.NotifyPackageExpired
	case EventUserRegistered:
		on = n.cfg.NotifyUserRegistered
	case EventTelegramBound:
		on = n.cfg.NotifyTelegramBound
	case EventCertResult:
		on = n.cfg.NotifyCertResult
	case EventAgentLongOffline:
		on = n.cfg.NotifyAgentLongOffline
	case EventDeviceLimitExceeded:
		on = n.cfg.NotifyDeviceLimitExceeded
	default:
		on = false
	}
	if !on {
		return false, ReasonEventDisabled
	}
	return true, ReasonEnabled
}

func (n *Notifier) Send(ctx context.Context, event Event) error {
	if ok, _ := n.CheckEnabled(event.Type); !ok {
		return nil
	}

	cfg := n.GetConfig()
	var (
		errs   []string
		errsMu sync.Mutex
		wg     sync.WaitGroup
	)
	if cfg.Enabled && cfg.BotToken != "" && cfg.ChatID != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// 仅对 Telegram 串行加锁以保持事件到达顺序，避免邮件网络超时阻塞 Telegram。
			n.sendMu.Lock()
			defer n.sendMu.Unlock()
			text := fmt.Sprintf("*%s*\n%s", event.Title, event.Message)
			if err := sendTelegram(ctx, cfg.BotToken, cfg.ChatID, text); err != nil {
				errsMu.Lock()
				errs = append(errs, "telegram: "+err.Error())
				errsMu.Unlock()
			}
		}()
	}
	if cfg.Email.Ready() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sendEmail(ctx, cfg.Email, event.Title, event.Message); err != nil {
				errsMu.Lock()
				errs = append(errs, "email: "+err.Error())
				errsMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (n *Notifier) SendTest(ctx context.Context) error {
	return n.SendTestChannel(ctx, "telegram")
}

func (n *Notifier) SendTestChannel(ctx context.Context, channel string) error {
	cfg := n.GetConfig()
	if strings.EqualFold(strings.TrimSpace(channel), "email") {
		return sendEmail(ctx, cfg.Email, "测试通知", "RelayDock 邮件通知配置成功 ✓")
	}
	if cfg.BotToken == "" || cfg.ChatID == "" {
		return fmt.Errorf("bot token or chat ID is empty")
	}
	return sendTelegram(ctx, cfg.BotToken, cfg.ChatID, "*测试通知*\nRelayDock 通知配置成功 ✓")
}
