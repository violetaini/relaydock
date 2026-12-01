package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// NormalizeEmailProvider normalizes the email provider identifier.
func NormalizeEmailProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "resend", "sendgrid", "mailgun", "webhook":
		return strings.ToLower(strings.TrimSpace(provider))
	default:
		return "smtp"
	}
}

// NormalizeSMTPSecurity normalizes SMTP transport encryption mode.
func NormalizeSMTPSecurity(sec string) string {
	switch strings.ToLower(strings.TrimSpace(sec)) {
	case "tls", "ssl", "smtps":
		return "tls"
	case "none", "plain":
		return "none"
	default:
		return "starttls"
	}
}

// ParseEmailRecipients splits comma/semicolon/newline separated addresses.
func ParseEmailRecipients(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		addr := strings.TrimSpace(f)
		if addr == "" {
			continue
		}
		key := strings.ToLower(addr)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, addr)
	}
	return out
}

// Ready reports whether the email channel is enabled and has enough config to send.
func (e EmailConfig) Ready() bool {
	if !e.Enabled {
		return false
	}
	if strings.TrimSpace(e.FromAddress) == "" || len(ParseEmailRecipients(e.To)) == 0 {
		return false
	}
	switch NormalizeEmailProvider(e.Provider) {
	case "resend", "sendgrid":
		return strings.TrimSpace(e.APIKey) != ""
	case "mailgun":
		return strings.TrimSpace(e.APIKey) != "" && strings.TrimSpace(e.MailgunDomain) != ""
	case "webhook":
		return strings.TrimSpace(e.APIEndpoint) != ""
	default:
		return strings.TrimSpace(e.SMTPHost) != ""
	}
}

var markdownStripper = strings.NewReplacer("\\_", "_", "\\*", "*", "\\`", "`", "\\[", "[")

func formatEmailBody(title, message string) (plainBody string, htmlBody string) {
	cleanMsg := markdownStripper.Replace(strings.TrimSpace(message))
	cleanTitle := markdownStripper.Replace(strings.TrimSpace(title))
	if cleanTitle != "" {
		plainBody = cleanTitle + "\n\n" + cleanMsg
	} else {
		plainBody = cleanMsg
	}

	escapedTitle := html.EscapeString(cleanTitle)
	escapedMsg := strings.ReplaceAll(html.EscapeString(cleanMsg), "\n", "<br>")
	htmlBody = fmt.Sprintf(
		`<div style="font-family:system-ui,-apple-system,sans-serif;max-width:600px;margin:0 auto;padding:20px;color:#1e293b;background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;"><h2 style="margin:0 0 12px;font-size:18px;color:#0f172a;">%s</h2><div style="font-size:14px;line-height:1.6;color:#334155;">%s</div><hr style="border:none;border-top:1px solid #e2e8f0;margin:16px 0 8px;"><div style="font-size:12px;color:#64748b;">RelayDock Notification</div></div>`,
		escapedTitle,
		escapedMsg,
	)
	return plainBody, htmlBody
}

func sanitizeEmailHeaderValue(v string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(v))
}

func formatFromHeader(cfg EmailConfig) string {
	addr := sanitizeEmailHeaderValue(cfg.FromAddress)
	name := sanitizeEmailHeaderValue(cfg.FromName)
	if name == "" {
		return addr
	}
	return (&mail.Address{Name: name, Address: addr}).String()
}

func sendEmail(ctx context.Context, cfg EmailConfig, subject, body string) error {
	fromAddr := strings.TrimSpace(cfg.FromAddress)
	if fromAddr == "" {
		return fmt.Errorf("发件人邮箱不能为空")
	}
	recipients := ParseEmailRecipients(cfg.To)
	if len(recipients) == 0 {
		return fmt.Errorf("接收通知邮箱不能为空")
	}
	plainBody, htmlBody := formatEmailBody(subject, body)

	provider := NormalizeEmailProvider(cfg.Provider)
	var err error
	switch provider {
	case "resend":
		err = sendEmailResend(ctx, cfg, recipients, subject, plainBody, htmlBody)
	case "sendgrid":
		err = sendEmailSendGrid(ctx, cfg, recipients, subject, plainBody, htmlBody)
	case "mailgun":
		err = sendEmailMailgun(ctx, cfg, recipients, subject, plainBody, htmlBody)
	case "webhook":
		err = sendEmailWebhook(ctx, cfg, recipients, subject, plainBody, htmlBody)
	default:
		err = sendEmailSMTP(ctx, cfg, recipients, subject, plainBody, htmlBody)
	}
	if err != nil {
		return redactTelegramError(err, cfg.APIKey, cfg.SMTPPassword)
	}
	return nil
}

func sendEmailSMTP(ctx context.Context, cfg EmailConfig, recipients []string, subject, plainBody, htmlBody string) error {
	host := strings.TrimSpace(cfg.SMTPHost)
	if host == "" {
		return fmt.Errorf("SMTP 主机地址不能为空")
	}
	security := NormalizeSMTPSecurity(cfg.SMTPSecurity)
	port := cfg.SMTPPort
	if port <= 0 {
		switch security {
		case "tls":
			port = 465
		case "none":
			port = 25
		default:
			port = 587
		}
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("连接 SMTP 服务器失败: %w", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: cfg.SMTPSkipTLS,
	}

	var client *smtp.Client
	if security == "tls" {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("SMTPS TLS 握手失败: %w", err)
		}
		client, err = smtp.NewClient(tlsConn, host)
	} else {
		client, err = smtp.NewClient(conn, host)
	}
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("初始化 SMTP 客户端失败: %w", err)
	}
	defer client.Close()

	if security == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("SMTP 服务器不支持 STARTTLS")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("SMTP STARTTLS 升级失败: %w", err)
		}
	}

	username := strings.TrimSpace(cfg.SMTPUsername)
	password := cfg.SMTPPassword
	if username != "" || password != "" {
		auth := &flexiblePlainAuth{username: username, password: password}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 认证失败: %w", err)
		}
	}

	fromAddr := strings.TrimSpace(cfg.FromAddress)
	if err := client.Mail(fromAddr); err != nil {
		return fmt.Errorf("SMTP MAIL FROM 失败: %w", err)
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("SMTP RCPT TO (%s) 失败: %w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA 失败: %w", err)
	}
	rawMsg := buildMIMEMessage(formatFromHeader(cfg), recipients, subject, plainBody, htmlBody)
	if _, err := wc.Write(rawMsg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("写入邮件正文失败: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("提交邮件失败: %w", err)
	}
	return client.Quit()
}

// flexiblePlainAuth allows PLAIN auth on both TLS and self-hosted plain port 25 servers.
type flexiblePlainAuth struct {
	username string
	password string
}

func (a *flexiblePlainAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a *flexiblePlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, fmt.Errorf("unexpected SMTP auth challenge")
	}
	return nil, nil
}

func buildMIMEMessage(fromHeader string, recipients []string, subject, plainBody, htmlBody string) []byte {
	var b [12]byte
	_, _ = rand.Read(b[:])
	boundary := "relaydock-" + hex.EncodeToString(b[:])

	var buf bytes.Buffer
	buf.WriteString("From: " + fromHeader + "\r\n")
	buf.WriteString("To: " + strings.Join(recipients, ", ") + "\r\n")
	buf.WriteString("Subject: " + mime.QEncoding.Encode("UTF-8", subject) + "\r\n")
	buf.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n")

	buf.WriteString("--" + boundary + "\r\n")
	buf.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	buf.WriteString(wrapBase64(plainBody) + "\r\n\r\n")

	buf.WriteString("--" + boundary + "\r\n")
	buf.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	buf.WriteString(wrapBase64(htmlBody) + "\r\n\r\n")

	buf.WriteString("--" + boundary + "--\r\n")
	return buf.Bytes()
}

func wrapBase64(s string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(s))
	var out strings.Builder
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		if i > 0 {
			out.WriteString("\r\n")
		}
		out.WriteString(encoded[i:end])
	}
	return out.String()
}

func sendEmailResend(ctx context.Context, cfg EmailConfig, recipients []string, subject, plainBody, htmlBody string) error {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return fmt.Errorf("Resend API Key 不能为空")
	}
	endpoint := strings.TrimSpace(cfg.APIEndpoint)
	if endpoint == "" {
		endpoint = "https://api.resend.com/emails"
	}
	payload := map[string]any{
		"from":    formatFromHeader(cfg),
		"to":      recipients,
		"subject": subject,
		"text":    plainBody,
		"html":    htmlBody,
	}
	return postJSONEmail(ctx, endpoint, apiKey, payload, "Resend")
}

func sendEmailSendGrid(ctx context.Context, cfg EmailConfig, recipients []string, subject, plainBody, htmlBody string) error {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return fmt.Errorf("SendGrid API Key 不能为空")
	}
	endpoint := strings.TrimSpace(cfg.APIEndpoint)
	if endpoint == "" {
		endpoint = "https://api.sendgrid.com/v3/mail/send"
	}
	toList := make([]map[string]string, 0, len(recipients))
	for _, r := range recipients {
		toList = append(toList, map[string]string{"email": r})
	}
	fromObj := map[string]string{"email": strings.TrimSpace(cfg.FromAddress)}
	if name := strings.TrimSpace(cfg.FromName); name != "" {
		fromObj["name"] = name
	}
	payload := map[string]any{
		"personalizations": []map[string]any{{"to": toList}},
		"from":             fromObj,
		"subject":          subject,
		"content": []map[string]string{
			{"type": "text/plain", "value": plainBody},
			{"type": "text/html", "value": htmlBody},
		},
	}
	return postJSONEmail(ctx, endpoint, apiKey, payload, "SendGrid")
}

func sendEmailMailgun(ctx context.Context, cfg EmailConfig, recipients []string, subject, plainBody, htmlBody string) error {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return fmt.Errorf("Mailgun API Key 不能为空")
	}
	domain := strings.TrimSpace(cfg.MailgunDomain)
	if domain == "" {
		return fmt.Errorf("Mailgun 域名不能为空")
	}
	endpoint := strings.TrimSpace(cfg.APIEndpoint)
	if endpoint == "" {
		base := "https://api.mailgun.net"
		if strings.EqualFold(strings.TrimSpace(cfg.MailgunRegion), "eu") {
			base = "https://api.eu.mailgun.net"
		}
		endpoint = base + "/v3/" + url.PathEscape(domain) + "/messages"
	}

	form := url.Values{
		"from":    {formatFromHeader(cfg)},
		"to":      {strings.Join(recipients, ",")},
		"subject": {subject},
		"text":    {plainBody},
		"html":    {htmlBody},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("构造 Mailgun 请求失败: %w", err)
	}
	req.SetBasicAuth("api", apiKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("发送 Mailgun 请求失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("Mailgun API 错误 (status %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func sendEmailWebhook(ctx context.Context, cfg EmailConfig, recipients []string, subject, plainBody, htmlBody string) error {
	endpoint := strings.TrimSpace(cfg.APIEndpoint)
	if endpoint == "" {
		return fmt.Errorf("自定义邮件接口地址不能为空")
	}
	payload := map[string]any{
		"from":         formatFromHeader(cfg),
		"from_address": strings.TrimSpace(cfg.FromAddress),
		"from_name":    strings.TrimSpace(cfg.FromName),
		"to":           recipients,
		"subject":      subject,
		"text":         plainBody,
		"html":         htmlBody,
	}
	return postJSONEmail(ctx, endpoint, strings.TrimSpace(cfg.APIKey), payload, "自定义邮件接口")
}

func postJSONEmail(ctx context.Context, endpoint, bearerToken string, payload any, label string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("序列化 %s 请求失败: %w", label, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("构造 %s 请求失败: %w", label, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("发送 %s 请求失败: %w", label, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("%s API 错误 (status %d): %s", label, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}
