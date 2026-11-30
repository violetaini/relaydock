package bot

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-telegram/bot"
	"github.com/go-telegram/bot/models"
)

// handleAdminInvite /admin_invite [list|revoke <code>|create→指 web]
func (s *Service) handleAdminInvite(ctx context.Context, b *bot.Bot, update *models.Update) {
	if update.Message == nil || update.Message.From == nil {
		return
	}
	chatID := update.Message.Chat.ID
	tgID := update.Message.From.ID

	if !s.cfg.IsAdmin(tgID) {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "本命令仅管理员可用。"})
		return
	}

	args := strings.Fields(strings.TrimSpace(strings.TrimPrefix(update.Message.Text, "/admin_invite")))
	subcmd := "list"
	if len(args) > 0 {
		subcmd = strings.ToLower(args[0])
	}

	switch subcmd {
	case "list":
		items, err := s.client.ListInvites(ctx, 20)
		if err != nil {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "list 失败:" + err.Error()})
			return
		}
		if len(items) == 0 {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "暂无邀请码。"})
			return
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("邀请码(最近 %d 条):\n\n", len(items)))
		for _, ic := range items {
			status := "✓ 可用"
			if ic.Revoked {
				status = "✗ 已撤销"
			} else if !ic.Usable {
				status = "○ 已用尽/过期"
			}
			purpose := map[string]string{"register": "注册", "bind": "绑定", "renew": "续期"}[ic.Purpose]
			if purpose == "" {
				purpose = "旧版"
			}
			sb.WriteString(fmt.Sprintf("%s [%s] %s · %d/%d\n", ic.Code, purpose, status, ic.UsedCount, ic.MaxUses))
		}
		sb.WriteString("\n完整管理请用 web UI:/tg-bot-invites")
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: sb.String()})

	case "revoke":
		if len(args) < 2 {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "用法: /admin_invite revoke <code>"})
			return
		}
		if err := s.client.RevokeInvite(ctx, args[1]); err != nil {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "撤销失败:" + err.Error()})
			return
		}
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "已撤销:" + args[1]})

	case "delete":
		if len(args) < 2 {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "用法: /admin_invite delete <code>\n仅可删除已撤销、已用尽或已过期的邀请码。"})
			return
		}
		if err := s.client.DeleteInvite(ctx, args[1]); err != nil {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "删除失败:" + err.Error()})
			return
		}
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "已删除不可用邀请码:" + args[1]})

	case "create":
		s.startInviteCreate(ctx, b, chatID)

	default:
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{
			ChatID: chatID,
			Text:   "用法: /admin_invite list | create | revoke <code> | delete <code>\n删除仅适用于已撤销、已用尽或已过期的邀请码。",
		})
	}
}

// handleAdminUser /admin_user <username>
func (s *Service) handleAdminUser(ctx context.Context, b *bot.Bot, update *models.Update) {
	if update.Message == nil || update.Message.From == nil {
		return
	}
	chatID := update.Message.Chat.ID
	tgID := update.Message.From.ID

	if !s.cfg.IsAdmin(tgID) {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "本命令仅管理员可用。"})
		return
	}

	args := strings.Fields(strings.TrimSpace(strings.TrimPrefix(update.Message.Text, "/admin_user")))
	if len(args) < 1 {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "用法: /admin_user <username>"})
		return
	}
	summary, err := s.client.UserSummary(ctx, args[0])
	if err != nil {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "查询失败:" + err.Error()})
		return
	}
	_, _ = b.SendMessage(ctx, &bot.SendMessageParams{
		ChatID: chatID,
		Text:   formatSummaryFromClient(summary),
	})
}

// handleAnnounce /announce <公告内容> — 管理员发布一条公告(广播给所有绑定 TG 的用户 + Mini App 横幅)。
func (s *Service) handleAnnounce(ctx context.Context, b *bot.Bot, update *models.Update) {
	if update.Message == nil || update.Message.From == nil {
		return
	}
	chatID := update.Message.Chat.ID
	tgID := update.Message.From.ID
	if !s.cfg.IsAdmin(tgID) {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "本命令仅管理员可用。"})
		return
	}
	body := strings.TrimSpace(strings.TrimPrefix(update.Message.Text, "/announce"))
	if body == "" {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "用法:\n/announce <正文>\n/announce <标题> | <正文>\n发送给有有效套餐的 Telegram 用户，并同步显示在 Mini App。完整渠道、范围与有效期设置请用管理面板公告管理。"})
		return
	}
	title, text := "公告", body
	if divider := strings.Index(body, "|"); divider >= 0 {
		if candidate := strings.TrimSpace(body[:divider]); candidate != "" {
			title = candidate
		}
		text = strings.TrimSpace(body[divider+1:])
	}
	if text == "" {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "公告正文不能为空。用法: /announce <标题> | <正文>"})
		return
	}
	if err := s.client.PostAnnouncement(ctx, title, text); err != nil {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "发布失败:" + err.Error()})
		return
	}
	_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "✅ 公告已进入发送队列，Bot 将在约 1 分钟内开始投递给有有效套餐的 Telegram 用户，并显示在 Mini App。\n完整投递情况可用 /admin_announcement list 查看。"})
}
