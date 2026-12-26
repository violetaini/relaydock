package handler

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/logger"
	"github.com/violetaini/relaydock/internal/storage"
)

const (
	webSSHFrameLimit   = 8192
	webSSHTicketTTL    = 30 * time.Second
	webSSHAttachTTL    = 10 * time.Second
	webSSHIdleTimeout  = 10 * time.Minute
	webSSHLease        = time.Hour
	webSSHHandshakeTTL = 4 * time.Second
)

type webSSHPeer struct {
	current func() bool
	invite  func(sessionID, ticket string) error
}

type webSSHSession struct {
	id          string
	user        string
	login       string
	server      int64
	peer        webSSHPeer
	expires     time.Time
	agentTicket string
	agent       chan *websocket.Conn
	done        chan struct{}
	stopReason  string // Written before closing done.
	claimed     bool
}

type WebSSHHandler struct {
	repo         *storage.TrafficRepository
	enabled      func(context.Context, int64) (bool, bool, error)
	setEnabled   func(context.Context, string, int64, bool) (bool, error)
	agentState   func(int64) string
	agentDetail  func(int64) string
	filesCapable func(int64) bool
	callAgent    func(context.Context, int64, string, string, string, []byte, time.Duration) (int, []byte, error)
	admin        func(context.Context, string) (storage.User, bool)
	identity     func(context.Context, string) (storage.User, bool)
	peer         func(context.Context, int64) (webSSHPeer, bool)
	audit        func(event string, s *webSSHSession)
	lifecycle    sync.Mutex // serializes new session issuance with package and switch changes
	mu           sync.Mutex
	sessions     map[string]*webSSHSession // browser tickets remain reserved until cleanup
	handshakes   chan struct{}
}

func newWebSSHHandler() *WebSSHHandler {
	return &WebSSHHandler{
		sessions:   make(map[string]*webSSHSession),
		handshakes: make(chan struct{}, 32),
	}
}

func NewWebSSHHandler(tokens *auth.TokenStore, repo *storage.TrafficRepository, remote *RemoteWSHandler) *WebSSHHandler {
	h := newWebSSHHandler()
	h.repo = repo
	h.enabled = repo.WebSSHEnabled
	h.setEnabled = repo.SetWebSSHEnabled
	h.admin = func(ctx context.Context, login string) (storage.User, bool) {
		name, ok := tokens.LookupInteractive(login)
		if !ok {
			return storage.User{}, false
		}
		user, err := repo.GetUser(ctx, name)
		return user, err == nil && user.IsActive && user.Role == auth.RoleAdmin
	}
	h.identity = func(ctx context.Context, login string) (storage.User, bool) {
		user, ok := h.admin(ctx, login)
		if !ok {
			return storage.User{}, false
		}
		founder, err := repo.IsInstallationFounder(ctx, user.Username)
		return user, err == nil && founder
	}
	h.agentState = func(id int64) string {
		conn, ok := remote.GetConnectionByServerID(id)
		if !ok {
			return "offline"
		}
		return conn.webSSHState()
	}
	h.agentDetail = func(id int64) string {
		conn, ok := remote.GetConnectionByServerID(id)
		if !ok {
			return ""
		}
		_, detail := conn.webSSHStatusDetail()
		return detail
	}
	h.filesCapable = func(id int64) bool {
		conn, ok := remote.GetConnectionByServerID(id)
		return ok && conn.Capabilities.RPC && conn.Capabilities.WebSSHFiles
	}
	h.callAgent = remote.CallAgent
	h.peer = func(ctx context.Context, id int64) (webSSHPeer, bool) {
		conn, ok := remote.GetConnectionByServerID(id)
		if !ok || conn.webSSHState() != "ready" {
			return webSSHPeer{}, false
		}
		return webSSHPeer{
			current: func() bool {
				active, ok := remote.GetConnectionByServerID(id)
				return ok && active == conn && conn.webSSHState() == "ready"
			},
			invite: func(sessionID, ticket string) error {
				data, err := json.Marshal(map[string]string{"session_id": sessionID, "ticket": ticket})
				if err != nil {
					return err
				}
				return remote.sendEncryptedMessageWithTimeout(conn, WSMessage{Type: "webssh_open_v1", Payload: data}, 3*time.Second)
			},
		}, true
	}
	h.audit = func(event string, s *webSSHSession) {
		logger.Info("WebSSH "+event, "operator", s.user, "server_id", s.server, "session", s.id)
	}
	return h
}

func (h *WebSSHHandler) authorization(ctx context.Context, s *webSSHSession) bool {
	return h.authorizationFailure(ctx, s) == ""
}

func (h *WebSSHHandler) authorizationFailure(ctx context.Context, s *webSSHSession) string {
	select {
	case <-s.done:
		return s.revokedReason("authorization revoked")
	default:
	}
	if !h.allows(ctx, s.server) {
		return "authorization revoked"
	}
	if user, ok := h.identity(ctx, s.login); !ok || user.Username != s.user {
		return "authorization revoked"
	}
	if _, available := h.peer(ctx, s.server); !available || !s.peer.current() {
		return "Agent is unavailable"
	}
	return ""
}

func (h *WebSSHHandler) allows(ctx context.Context, id int64) bool {
	global, node, err := h.enabled(ctx, id)
	return id > 0 && err == nil && global && node
}

func (h *WebSSHHandler) RequireFounder(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := h.identity(r.Context(), auth.BearerToken(r)); !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func webSSHSameOrigin(r *http.Request) bool {
	return r.Host != "" && strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host)
}

func (h *WebSSHHandler) Discovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, ok := h.identity(r.Context(), auth.BearerToken(r))
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	h.writeNodeStatus(w, r, user, id)
}

func (h *WebSSHHandler) writeNodeStatus(w http.ResponseWriter, r *http.Request, user storage.User, id int64) {
	global, node, err := h.enabled(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "WebSSH settings unavailable", http.StatusServiceUnavailable)
		return
	}
	state := h.agentState(id)
	detail := ""
	if h.agentDetail != nil {
		detail = h.agentDetail(id)
	}
	filesSupported := h.filesCapable != nil && h.filesCapable(id)
	capability := ""
	if h.repo != nil {
		if installed, ierr := h.repo.InstalledPlugins(r.Context()); ierr == nil {
			for _, plugin := range installed {
				if plugin.ID == "webssh" {
					capability = plugin.Capability
					break
				}
			}
		}
	}
	payload := map[string]any{
		"enabled": node, "plugin_enabled": global, "agent_state": state, "agent_detail": detail,
		"ready": global && node && state == "ready", "files_supported": filesSupported,
	}
	if capability != "" {
		payload["capability"] = capability
	}
	respondJSON(w, http.StatusOK, payload)
}

func (h *WebSSHHandler) Configure(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, ok := h.identity(r.Context(), auth.BearerToken(r))
	if !ok || !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var id int64
	if value := r.PathValue("id"); value != "" {
		var err error
		id, err = strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			http.NotFound(w, r)
			return
		}
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body.Enabled == nil {
		http.Error(w, "invalid WebSSH setting", http.StatusBadRequest)
		return
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	saved, err := h.setEnabled(r.Context(), user.Username, id, *body.Enabled)
	if err != nil {
		http.Error(w, "WebSSH settings unavailable", http.StatusServiceUnavailable)
		return
	}
	if !saved {
		http.NotFound(w, r)
		return
	}
	if !*body.Enabled {
		h.revokeSessions(id)
	}
	logger.Info("WebSSH setting changed", "operator", user.Username, "server_id", id, "enabled", *body.Enabled)
	if id > 0 {
		h.writeNodeStatus(w, r, user, id)
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"enabled": *body.Enabled})
}

func (h *WebSSHHandler) revokeSessions(id int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ticket, session := range h.sessions {
		if id == 0 || session.server == id {
			delete(h.sessions, ticket)
			close(session.done)
		}
	}
}

func webSSHRandom() string {
	var key [32]byte
	rand.Read(key[:]) // Go's crypto/rand never returns a partial key.
	return hex.EncodeToString(key[:])
}

func (h *WebSSHHandler) issue(user storage.User, login string, id int64, peer webSSHPeer, now time.Time) (string, *webSSHSession, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for oldTicket, session := range h.sessions {
		if session.server != id {
			continue
		}
		if session.user == user.Username {
			delete(h.sessions, oldTicket)
			session.stopReason = "terminal session replaced"
			close(session.done)
			break
		}
		return "", nil, http.StatusConflict
	}
	if len(h.sessions) >= 16 {
		return "", nil, http.StatusTooManyRequests
	}
	ticket := webSSHRandom()
	s := &webSSHSession{
		id:      webSSHRandom()[:24],
		user:    user.Username,
		login:   login,
		server:  id,
		peer:    peer,
		expires: now.Add(webSSHTicketTTL),
		agent:   make(chan *websocket.Conn, 1),
		done:    make(chan struct{}),
	}
	h.sessions[ticket] = s
	time.AfterFunc(webSSHTicketTTL, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.sessions[ticket] == s && !s.claimed {
			delete(h.sessions, ticket)
			close(s.done)
		}
	})
	return ticket, s, http.StatusCreated
}

func (h *WebSSHHandler) Issue(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	login := auth.BearerToken(r)
	user, ok := h.identity(r.Context(), login)
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if !ok || !h.allows(r.Context(), id) {
		http.Error(w, "WebSSH is not authorized", http.StatusForbidden)
		return
	}
	if r.Body != nil {
		var body struct{}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid session request", http.StatusBadRequest)
			return
		}
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	if !h.allows(r.Context(), id) {
		http.Error(w, "WebSSH is not authorized", http.StatusForbidden)
		return
	}
	peer, ok := h.peer(r.Context(), id)
	if !ok {
		http.Error(w, "WebSSH Agent is unavailable", http.StatusServiceUnavailable)
		return
	}
	ticket, s, status := h.issue(user, login, id, peer, time.Now())
	if s == nil {
		message := "all 16 terminal sessions are in use"
		if status == http.StatusConflict {
			message = "this Agent already has an active terminal session"
		}
		respondJSON(w, status, map[string]string{"error": message})
		return
	}
	h.audit("authorized", s)
	respondJSON(w, status, map[string]any{"ticket": ticket, "expires_at": s.expires})
}

func (h *WebSSHHandler) claimBrowser(ticket string) (*webSSHSession, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sessions[ticket]
	if s == nil || s.claimed || !time.Now().Before(s.expires) {
		return nil, ""
	}
	s.claimed = true
	s.agentTicket = webSSHRandom()
	s.expires = time.Now().Add(webSSHAttachTTL)
	return s, s.agentTicket
}

func (h *WebSSHHandler) release(ticket string, s *webSSHSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions[ticket] == s {
		delete(h.sessions, ticket)
		close(s.done)
	}
}

func (h *WebSSHHandler) claimAgent(ticket string) *webSSHSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range h.sessions {
		if s.claimed && s.agentTicket != "" && subtle.ConstantTimeCompare([]byte(s.agentTicket), []byte(ticket)) == 1 && time.Now().Before(s.expires) {
			s.agentTicket = ""
			return s
		}
	}
	return nil
}

func (h *WebSSHHandler) Agent(w http.ResponseWriter, r *http.Request) {
	// The Agent uses the configured HTTPS master and sends its one-time ticket
	// in Authorization. Browser traffic can never use this endpoint.
	if r.Header.Get("Origin") != "" || !websocket.IsWebSocketUpgrade(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s := h.claimAgent(auth.BearerToken(r))
	if s == nil || !h.authorization(r.Context(), s) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	upgrader := websocket.Upgrader{HandshakeTimeout: webSSHHandshakeTTL}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	select {
	case s.agent <- conn:
		<-s.done
	case <-s.done:
	}
}

func webSSHClose(conn *websocket.Conn, message string) {
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, message), time.Now().Add(time.Second))
}

func (s *webSSHSession) revokedReason(fallback string) string {
	select {
	case <-s.done:
		if s.stopReason != "" {
			return s.stopReason
		}
	default:
	}
	return fallback
}

func (h *WebSSHHandler) Browser(w http.ResponseWriter, r *http.Request) {
	if !webSSHSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	select {
	case h.handshakes <- struct{}{}:
	default:
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	upgrader := websocket.Upgrader{HandshakeTimeout: webSSHHandshakeTTL, CheckOrigin: webSSHSameOrigin}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		<-h.handshakes
		return
	}
	defer conn.Close()
	conn.SetReadLimit(64)
	_ = conn.SetReadDeadline(time.Now().Add(webSSHHandshakeTTL))
	kind, raw, err := conn.ReadMessage()
	<-h.handshakes
	if err != nil || kind != websocket.TextMessage || len(raw) != 64 {
		webSSHClose(conn, "invalid ticket")
		return
	}
	ticket := string(raw)
	s, agentTicket := h.claimBrowser(ticket)
	if s == nil {
		webSSHClose(conn, "expired or used ticket")
		return
	}
	defer h.release(ticket, s)
	if reason := h.authorizationFailure(r.Context(), s); reason != "" {
		webSSHClose(conn, s.revokedReason(reason))
		return
	}
	if s.peer.invite(s.id, agentTicket) != nil {
		webSSHClose(conn, s.revokedReason("Agent is unavailable"))
		return
	}
	timer := time.NewTimer(webSSHAttachTTL)
	defer timer.Stop()
	select {
	case <-s.done:
		webSSHClose(conn, s.revokedReason("authorization revoked"))
	case agent := <-s.agent:
		if reason := h.authorizationFailure(r.Context(), s); reason != "" {
			webSSHClose(conn, s.revokedReason(reason))
			return
		}
		_ = agent.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if err := agent.WriteMessage(websocket.TextMessage, []byte("start")); err != nil {
			webSSHClose(conn, "Agent did not start")
			return
		}
		h.audit("connected", s)
		defer h.audit("closed", s)
		query := r.URL.Query()
		h.bridge(conn, agent, s, query.Get("rtt") == "1", query.Get("segments") == "1")
	case <-timer.C:
		webSSHClose(conn, "Agent did not join")
	}
}

type webSSHSize struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

func webSSHInput(kind int, payload []byte) bool {
	if kind == websocket.BinaryMessage {
		return len(payload) > 0 && len(payload) <= webSSHFrameLimit
	}
	var size webSSHSize
	return kind == websocket.TextMessage && len(payload) <= 64 && json.Unmarshal(payload, &size) == nil &&
		size.Cols > 0 && size.Cols <= 512 && size.Rows > 0 && size.Rows <= 256
}

const webSSHRTTPrefix = "rtt:"

func webSSHRTTProbe(data string) bool {
	id, ok := strings.CutPrefix(data, webSSHRTTPrefix)
	if !ok || len(id) > 10 {
		return false
	}
	_, err := strconv.ParseUint(id, 10, 32)
	return err == nil
}

func writeWebSSHFrame(dst *websocket.Conn, kind int, data []byte) error {
	_ = dst.SetWriteDeadline(time.Now().Add(3 * time.Second))
	return dst.WriteMessage(kind, data)
}

func webSSHPump(src *websocket.Conn, forward func(int, []byte) error) error {
	for {
		kind, data, err := src.ReadMessage()
		if err != nil {
			return err
		}
		if err := forward(kind, data); err != nil {
			return err
		}
	}
}

func (h *WebSSHHandler) bridgeCloseReason(ctx context.Context, s *webSSHSession, lastInput time.Time) string {
	if reason := h.authorizationFailure(ctx, s); reason != "" {
		return reason
	}
	if time.Since(lastInput) >= webSSHIdleTimeout {
		return "terminal idle timeout"
	}
	return ""
}

func (h *WebSSHHandler) bridge(browser, agent *websocket.Conn, s *webSSHSession, measureRTT, segments bool) {
	defer agent.Close()
	for _, conn := range []*websocket.Conn{browser, agent} {
		conn.SetReadLimit(webSSHFrameLimit)
		_ = conn.SetReadDeadline(time.Now().Add(40 * time.Second))
		conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(40 * time.Second)) })
	}
	var lastInput atomic.Int64
	lastInput.Store(time.Now().Unix())
	stop := make(chan error, 2)
	var ready atomic.Bool
	readyBy := time.Now().Add(10 * time.Second)
	// Time the Agent portion of the same probe on the controller's monotonic clock.
	type probe struct {
		id   string
		sent time.Time
	}
	var pending atomic.Pointer[probe]
	if measureRTT {
		agent.SetPongHandler(func(data string) error {
			if err := agent.SetReadDeadline(time.Now().Add(40 * time.Second)); err != nil {
				return err
			}
			// Pong handlers run in the Agent reader, so they share its single browser writer.
			p := pending.Load()
			if p == nil || data != p.id || !pending.CompareAndSwap(p, nil) {
				return nil
			}
			if segments {
				data += ":" + strconv.FormatInt(time.Since(p.sent).Microseconds(), 10)
			}
			return writeWebSSHFrame(browser, websocket.TextMessage, []byte(data))
		})
	}
	go func() {
		var lastProbe time.Time
		stop <- webSSHPump(browser, func(kind int, data []byte) error {
			if !ready.Load() {
				return errors.New("terminal is not ready")
			}
			if measureRTT && kind == websocket.TextMessage && webSSHRTTProbe(string(data)) {
				now := time.Now()
				if now.Sub(lastProbe) < 2*time.Second {
					return nil
				}
				lastProbe = now
				pending.Store(&probe{id: string(data), sent: now})
				// The Agent answers this standard WebSocket Ping without touching the shell.
				return agent.WriteControl(websocket.PingMessage, data, now.Add(3*time.Second))
			}
			if !webSSHInput(kind, data) {
				return errors.New("invalid terminal input")
			}
			if kind == websocket.BinaryMessage {
				lastInput.Store(time.Now().Unix())
			}
			return writeWebSSHFrame(agent, kind, data)
		})
	}()
	go func() {
		stop <- webSSHPump(agent, func(kind int, data []byte) error {
			if !ready.Load() && kind == websocket.TextMessage && string(data) == "ready" {
				ready.Store(true)
				if err := writeWebSSHFrame(browser, kind, data); err != nil || !measureRTT {
					return err
				}
				return writeWebSSHFrame(browser, websocket.TextMessage, []byte("rtt:ready"))
			}
			if !ready.Load() || kind != websocket.BinaryMessage {
				return errors.New("invalid terminal output")
			}
			return writeWebSSHFrame(browser, kind, data)
		})
	}()
	lease := time.NewTimer(webSSHLease)
	defer lease.Stop()
	check := time.NewTicker(2 * time.Second)
	defer check.Stop()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-s.done:
			webSSHClose(browser, s.revokedReason("authorization revoked"))
			return
		case <-stop:
			webSSHClose(browser, s.revokedReason("terminal disconnected"))
			return
		case <-lease.C:
			webSSHClose(browser, "session expired")
			return
		case <-check.C:
			if !ready.Load() && time.Now().After(readyBy) {
				webSSHClose(browser, "Agent terminal did not start")
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			reason := h.bridgeCloseReason(ctx, s, time.Unix(lastInput.Load(), 0))
			cancel()
			if reason != "" {
				webSSHClose(browser, s.revokedReason(reason))
				return
			}
		case <-ping.C:
			for _, conn := range []*websocket.Conn{browser, agent} {
				if conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second)) != nil {
					return
				}
			}
		}
	}
}

const (
	webSSHQuickCommandsKey      = "webssh_quick_commands"
	webSSHQuickCommandsMaxCount = 24
	webSSHQuickCommandsMaxBody  = 64 << 10
)

type webSSHQuickCommand struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Command string `json:"command"`
}

func defaultWebSSHQuickCommands() []webSSHQuickCommand {
	return []webSSHQuickCommand{
		{ID: "sys-overview", Label: "系统概览", Command: "uptime && free -h && df -h /"},
		{ID: "ls-la", Label: "ls -la", Command: "ls -la"},
		{ID: "df-h", Label: "df -h", Command: "df -h"},
		{ID: "ports", Label: "监听端口", Command: "ss -tulpn"},
		{ID: "top-mem", Label: "内存排行", Command: "ps aux --sort=-%mem | head -n 11"},
		{ID: "logs", Label: "最近日志", Command: "journalctl -n 50 --no-pager"},
		{ID: "docker-ps", Label: "docker ps", Command: "docker ps"},
		{ID: "bbr", Label: "BBR", Command: "sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc"},
	}
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func sanitizeWebSSHQuickCommands(in []webSSHQuickCommand) ([]webSSHQuickCommand, error) {
	if len(in) > webSSHQuickCommandsMaxCount {
		return nil, errors.New("常用指令数量超出上限")
	}
	out := make([]webSSHQuickCommand, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for i, item := range in {
		cmd := strings.TrimSpace(strings.TrimRight(item.Command, "\r\n"))
		if cmd == "" {
			continue
		}
		if len([]rune(cmd)) > 500 {
			return nil, errors.New("单条常用指令不能超过 500 个字符")
		}
		label := strings.TrimSpace(item.Label)
		if label == "" {
			label = cmd
		}
		label = truncateRunes(label, 32)
		id := strings.TrimSpace(item.ID)
		if id == "" || len(id) > 64 {
			id = "cmd-" + strconv.Itoa(i+1)
		}
		if _, dup := seen[id]; dup {
			id = id + "-" + strconv.Itoa(i+1)
		}
		seen[id] = struct{}{}
		out = append(out, webSSHQuickCommand{ID: id, Label: label, Command: cmd})
	}
	return out, nil
}

// QuickCommands reads or saves the founder's WebSSH quick-command palette.
// Strictly restricted to the installation founder (same boundary as WebSSH) so
// a non-founder admin cannot inject shell commands into the founder's terminal.
func (h *WebSSHHandler) QuickCommands(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if _, ok := h.identity(r.Context(), auth.BearerToken(r)); !ok {
		writeError(w, http.StatusForbidden, errors.New("仅安装创始人可管理 WebSSH 常用指令"))
		return
	}
	if h.repo == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("repository unavailable"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		raw, err := h.repo.GetSystemSetting(r.Context(), webSSHQuickCommandsKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, errors.New("读取常用指令失败"))
			return
		}
		var list []webSSHQuickCommand
		if strings.TrimSpace(raw) == "" {
			list = defaultWebSSHQuickCommands()
		} else if jerr := json.Unmarshal([]byte(raw), &list); jerr != nil {
			list = defaultWebSSHQuickCommands()
		} else if clean, serr := sanitizeWebSSHQuickCommands(list); serr == nil {
			list = clean
		} else {
			list = defaultWebSSHQuickCommands()
		}
		respondJSON(w, http.StatusOK, map[string]any{
			"success":  true,
			"commands": list,
		})
	case http.MethodPut:
		if !webSSHSameOrigin(r) {
			writeError(w, http.StatusForbidden, errors.New("cross-origin request blocked"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, webSSHQuickCommandsMaxBody)
		var req struct {
			Reset    bool                 `json:"reset"`
			Commands []webSSHQuickCommand `json:"commands"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("请求格式错误"))
			return
		}
		if req.Reset {
			if err := h.repo.SetSystemSetting(r.Context(), webSSHQuickCommandsKey, ""); err != nil {
				writeError(w, http.StatusInternalServerError, errors.New("重置常用指令失败"))
				return
			}
			respondJSON(w, http.StatusOK, map[string]any{
				"success":  true,
				"commands": defaultWebSSHQuickCommands(),
			})
			return
		}
		clean, err := sanitizeWebSSHQuickCommands(req.Commands)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		encoded, err := json.Marshal(clean)
		if err != nil {
			writeError(w, http.StatusInternalServerError, errors.New("序列化常用指令失败"))
			return
		}
		if err := h.repo.SetSystemSetting(r.Context(), webSSHQuickCommandsKey, string(encoded)); err != nil {
			writeError(w, http.StatusInternalServerError, errors.New("保存常用指令失败"))
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{
			"success":  true,
			"commands": clean,
		})
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}
