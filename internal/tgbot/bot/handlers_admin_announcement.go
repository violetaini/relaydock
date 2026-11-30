package bot

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-telegram/bot"
	"github.com/go-telegram/bot/models"
)

func (s *Service) handleAdminAnnouncement(ctx context.Context, b *bot.Bot, update *models.Update) {
	if update.Message == nil || update.Message.From == nil {
		return
	}
	chatID := update.Message.Chat.ID
	if !s.cfg.IsAdmin(update.Message.From.ID) {
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "本命令仅管理员可用。"})
		return
	}

	args := strings.Fields(strings.TrimSpace(strings.TrimPrefix(update.Message.Text, "/admin_announcement")))
	subcmd := "list"
	if len(args) > 0 {
		subcmd = strings.ToLower(args[0])
	}
	switch subcmd {
	case "list":
		items, err := s.client.ListAnnouncementDeliveries(ctx)
		if err != nil {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "读取公告失败:" + err.Error()})
			return
		}
		var out strings.Builder
		out.WriteString("最近 Telegram 公告（最多 10 条）：\n\n")
		shown := 0
		for _, item := range items {
			if !item.ViaBot {
				continue
			}
			shown++
			title := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(item.Title, "\n", " "), "\r", " "))
			if title == "" {
				title = "公告"
			}
			state := fmt.Sprintf("已送达 %d · 待发送 %d · 失败 %d", item.Sent, item.Pending, item.Failed)
			if item.BotRecall.Requested {
				state = fmt.Sprintf("撤回中/已处理：已撤回 %d · 待处理 %d · 失败 %d", item.BotRecall.Deleted, item.BotRecall.Pending, item.BotRecall.Failed)
			}
			out.WriteString(fmt.Sprintf("#%d  %s\n%s · %s\n", item.ID, title, item.CreatedAt.Local().Format("2006-01-02 15:04"), state))
			if shown == 10 {
				break
			}
		}
		if shown == 0 {
			out.WriteString("暂无 Telegram 公告。\n")
		}
		out.WriteString("\n撤回：/admin_announcement recall <id>")
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: out.String()})

	case "recall":
		if len(args) != 2 {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "用法: /admin_announcement recall <公告ID>\n先用 /admin_announcement list 查看 ID。"})
			return
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || id < 1 {
			_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "公告 ID 无效，请使用正整数。"})
			return
		}
		keyboard := &models.InlineKeyboardMarkup{InlineKeyboard: [][]models.InlineKeyboardButton{
			{{Text: "确认撤回", CallbackData: fmt.Sprintf("ar:c:%d", id)}, {Text: "取消", CallbackData: "ar:x"}},
		}}
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{
			ChatID: chatID, Text: fmt.Sprintf("确认撤回公告 #%d 已发送的 Telegram 私信？\nTelegram 仅允许撤回发送未超过 48 小时的消息。", id), ReplyMarkup: keyboard,
		})

	default:
		_, _ = b.SendMessage(ctx, &bot.SendMessageParams{ChatID: chatID, Text: "用法: /admin_announcement list | recall <公告ID>"})
	}
}

func (s *Service) handleAnnouncementRecallCallback(ctx context.Context, b *bot.Bot, update *models.Update) {
	cq := update.CallbackQuery
	if cq == nil {
		return
	}
	if !s.cfg.IsAdmin(cq.From.ID) {
		_, _ = b.AnswerCallbackQuery(ctx, &bot.AnswerCallbackQueryParams{CallbackQueryID: cq.ID, Text: "仅管理员可用", ShowAlert: true})
		return
	}
	_, _ = b.AnswerCallbackQuery(ctx, &bot.AnswerCallbackQueryParams{CallbackQueryID: cq.ID})
	if cq.Message.Message == nil {
		return
	}
	chatID, messageID := cq.Message.Message.Chat.ID, cq.Message.Message.ID
	parts := strings.Split(cq.Data, ":")
	if len(parts) < 2 {
		return
	}
	if parts[1] == "x" {
		s.editText(ctx, b, chatID, messageID, "已取消撤回公告。")
		return
	}
	if parts[1] != "c" || len(parts) != 3 {
		return
	}
	id, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || id < 1 {
		s.editText(ctx, b, chatID, messageID, "公告 ID 无效，请重新发起撤回。")
		return
	}
	if err := s.client.RequestAnnouncementRecall(ctx, id); err != nil {
		s.editText(ctx, b, chatID, messageID, "撤回请求失败："+err.Error())
		return
	}
	s.editText(ctx, b, chatID, messageID, fmt.Sprintf("已提交公告 #%d 的 Telegram 消息撤回，Bot 将开始处理可撤回消息。", id))
}
