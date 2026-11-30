package bot

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/go-telegram/bot"
)

func (s *Service) runAnnouncementRecalls(ctx context.Context, b *bot.Bot) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.recallAnnouncementMessages(ctx, b)
		}
	}
}

func (s *Service) recallAnnouncementMessages(ctx context.Context, b *bot.Bot) {
	items, err := s.client.PendingAnnouncementRecalls(ctx, b.ID())
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[announce] 拉取待撤回公告失败: %v", err)
		}
		return
	}
	for _, message := range items {
		if ctx.Err() != nil {
			return
		}
		if time.Since(time.Unix(message.SentAt, 0)) >= 48*time.Hour {
			continue
		}
		deleted, err := b.DeleteMessage(ctx, &bot.DeleteMessageParams{ChatID: message.ChatID, MessageID: int(message.MessageID)})
		var rateLimit *bot.TooManyRequestsError
		if errors.As(err, &rateLimit) {
			waitForContext(ctx, time.Duration(rateLimit.RetryAfter)*time.Second)
			return
		}
		if ctx.Err() != nil {
			return
		}
		// The message may have been deleted before a previous result was saved.
		if errors.Is(err, bot.ErrorBadRequest) && strings.Contains(strings.ToLower(err.Error()), "message to delete not found") {
			deleted = true
		}
		if err := s.client.FinishAnnouncementRecall(ctx, message, deleted); err != nil {
			log.Printf("[announce] 回填公告 %d 撤回结果失败: %v", message.AnnouncementID, err)
			return
		}
		if !waitForContext(ctx, 50*time.Millisecond) {
			return
		}
	}
}
