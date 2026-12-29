package expiryguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TunnelRelayHealth reports live local-relay forwarding telemetry and whether
// Xray's current routing table allows 127.0.0.1 loopback delivery for this tag.
type TunnelRelayHealth struct {
	LoopbackRoutable  bool       `json:"loopback_routable"`
	RoutingWarning    string     `json:"routing_warning,omitempty"`
	ActiveConnections int        `json:"active_connections"`
	TotalConnections  int64      `json:"total_connections"`
	UpstreamErrors    int64      `json:"upstream_errors"`
	LastTrafficAt     *time.Time `json:"last_traffic_at,omitempty"`
}

// sharedSourcePortPoolRegistry deduplicates ECMP probe pools across multiple
// relays targeting the exact same (host, port, normalized config) 5-tuple
// endpoint so probes aren't duplicated and new forwards reuse warmed pools.
type sharedSourcePortPoolRegistry struct {
	mu    sync.Mutex
	pools map[string]*sharedPoolRef
}

type sharedPoolRef struct {
	pool *sourcePortPool
	refs int
}

func newSharedSourcePortPoolRegistry() *sharedSourcePortPoolRegistry {
	return &sharedSourcePortPoolRegistry{pools: make(map[string]*sharedPoolRef)}
}

func sharedPoolKey(host string, port int, cfg *SourcePortECMPConfig) string {
	if cfg == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d|%s|%s|%d-%d|%d|%d|%d|%d",
		strings.ToLower(strings.TrimSpace(host)), port,
		cfg.Mode, effectiveSourcePortSensitivity(cfg.Sensitivity),
		cfg.PortMin, cfg.PortMax, cfg.PoolGoal, cfg.CooldownSec, cfg.WarmupSamples, cfg.ProbeTimeout,
	)
}

func (reg *sharedSourcePortPoolRegistry) Acquire(
	targetID, host string,
	port int,
	cfg *SourcePortECMPConfig,
	probeFn SourcePortProbeFunc,
	rateDelay time.Duration,
) (string, *sourcePortPool) {
	if reg == nil {
		return "", newSourcePortPool(targetID, host, port, cfg, probeFn, nil, rateDelay)
	}
	key := sharedPoolKey(host, port, cfg)
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if existing, ok := reg.pools[key]; ok {
		existing.refs++
		return key, existing.pool
	}
	pool := newSourcePortPool(targetID, host, port, cfg, probeFn, nil, rateDelay)
	reg.pools[key] = &sharedPoolRef{pool: pool, refs: 1}
	return key, pool
}

func (reg *sharedSourcePortPoolRegistry) Release(key string, pool *sourcePortPool) {
	if pool == nil {
		return
	}
	if reg == nil || key == "" {
		pool.Stop()
		return
	}
	var toStop *sourcePortPool
	reg.mu.Lock()
	if entry, ok := reg.pools[key]; ok && entry.pool == pool {
		entry.refs--
		if entry.refs <= 0 {
			delete(reg.pools, key)
			toStop = entry.pool
		}
	}
	reg.mu.Unlock()
	if toStop != nil {
		toStop.Stop()
	}
}

const (
	sourcePortTCPDialTimeout = 8 * time.Second
	sourcePortTCPKeepAlive   = 30 * time.Second
	sourcePortUDPSessionTTL  = 60 * time.Second
	sourcePortUDPMaxSessions = 4096
)

type sourcePortUDPSession struct {
	upstream *net.UDPConn
	client   *net.UDPAddr
	lastSeen time.Time
}

// sourcePortRelay is a pure-Go loopback TCP+UDP relay sitting behind either a
// single-target dokodemo-door inbound or one freedom outbound member of a
// multi-target round_robin/failover hop group, binding healthy source ports
// from a dedicated sourcePortPool without modifying Xray core or nftables.
type sourcePortRelay struct {
	ctx    context.Context
	cancel context.CancelFunc

	tcpListener net.Listener
	udpConn     *net.UDPConn
	localPort   int

	mu         sync.RWMutex
	targetID   string
	targetHost string
	targetPort int
	cfg        *SourcePortECMPConfig
	poolReg    *sharedSourcePortPoolRegistry
	poolKey    string
	pool       *sourcePortPool
	probeFn    SourcePortProbeFunc
	rateDelay  time.Duration

	connMu          sync.Mutex
	activeConns     map[net.Conn]struct{}
	activeSessions  atomic.Int64
	totalConns      atomic.Int64
	upstreamErrors  atomic.Int64
	lastTrafficNano atomic.Int64

	udpMu       sync.Mutex
	udpSessions map[string]*sourcePortUDPSession

	stopOnce sync.Once
	wg       sync.WaitGroup
}

func bindLoopbackPair(preferredPort int) (net.Listener, *net.UDPConn, int, error) {
	tryBind := func(port int) (net.Listener, *net.UDPConn, int, error) {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, 0, err
		}
		actualPort := ln.Addr().(*net.TCPAddr).Port
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: actualPort})
		if err != nil {
			_ = ln.Close()
			return nil, nil, 0, err
		}
		return ln, udpConn, actualPort, nil
	}
	if preferredPort > 0 && preferredPort <= 65535 {
		if ln, udpConn, actualPort, err := tryBind(preferredPort); err == nil {
			return ln, udpConn, actualPort, nil
		}
	}
	for attempt := 0; attempt < 8; attempt++ {
		if ln, udpConn, actualPort, err := tryBind(0); err == nil {
			return ln, udpConn, actualPort, nil
		}
	}
	return nil, nil, 0, errors.New("unable to bind matched loopback TCP/UDP relay port")
}

func newSourcePortRelay(
	targetID string,
	host string,
	port int,
	cfg *SourcePortECMPConfig,
	preferredPort int,
	probeFn SourcePortProbeFunc,
	rateDelay time.Duration,
	poolReg *sharedSourcePortPoolRegistry,
) (*sourcePortRelay, error) {
	normalized, err := normalizeSourcePortECMPConfig(cfg)
	if err != nil || normalized == nil {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("source_port_ecmp configuration is required")
	}
	if strings.TrimSpace(targetID) == "" {
		targetID = "primary"
	}
	ln, udpConn, localPort, err := bindLoopbackPair(preferredPort)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &sourcePortRelay{
		ctx:         ctx,
		cancel:      cancel,
		tcpListener: ln,
		udpConn:     udpConn,
		localPort:   localPort,
		targetID:    targetID,
		targetHost:  host,
		targetPort:  port,
		cfg:         cloneSourcePortECMPConfig(normalized),
		poolReg:     poolReg,
		probeFn:     probeFn,
		rateDelay:   rateDelay,
		activeConns: make(map[net.Conn]struct{}),
		udpSessions: make(map[string]*sourcePortUDPSession),
	}
	r.poolKey, r.pool = poolReg.Acquire(targetID, host, port, r.cfg, probeFn, rateDelay)
	r.wg.Add(3)
	go r.acceptTCPLoop()
	go r.readUDPLoop()
	go r.sweepUDPLoop()
	return r, nil
}

func (r *sourcePortRelay) LocalPort() int { return r.localPort }

func (r *sourcePortRelay) UpdateConfig(targetID, host string, port int, cfg *SourcePortECMPConfig) error {
	normalized, err := normalizeSourcePortECMPConfig(cfg)
	if err != nil || normalized == nil {
		if err != nil {
			return err
		}
		return errors.New("source_port_ecmp configuration is required")
	}
	if strings.TrimSpace(targetID) == "" {
		targetID = "primary"
	}
	var oldPool *sourcePortPool
	var oldKey string
	var reg *sharedSourcePortPoolRegistry
	r.mu.Lock()
	nextKey := sharedPoolKey(host, port, normalized)
	poolChanged := r.pool == nil || r.targetHost != host || r.targetPort != port || (r.poolReg != nil && nextKey != r.poolKey)
	r.targetID = targetID
	r.targetHost = host
	r.targetPort = port
	r.cfg = cloneSourcePortECMPConfig(normalized)
	if poolChanged {
		oldPool = r.pool
		oldKey = r.poolKey
		reg = r.poolReg
		r.poolKey, r.pool = r.poolReg.Acquire(targetID, host, port, r.cfg, r.probeFn, r.rateDelay)
	} else {
		r.pool.UpdateConfig(r.cfg)
	}
	r.mu.Unlock()
	if oldPool != nil {
		reg.Release(oldKey, oldPool)
	}
	return nil
}

func (r *sourcePortRelay) TargetStatus() (SourcePortTargetStatus, bool) {
	r.mu.RLock()
	pool := r.pool
	tid := r.targetID
	r.mu.RUnlock()
	if pool == nil {
		return SourcePortTargetStatus{}, false
	}
	st := pool.Status()
	st.TargetID = tid
	return st, true
}

func (r *sourcePortRelay) RuntimeHealth() TunnelRelayHealth {
	out := TunnelRelayHealth{
		LoopbackRoutable:  true,
		ActiveConnections: int(r.activeSessions.Load()),
		TotalConnections:  r.totalConns.Load(),
		UpstreamErrors:    r.upstreamErrors.Load(),
	}
	if ts := r.lastTrafficNano.Load(); ts > 0 {
		t := time.Unix(0, ts).UTC()
		out.LastTrafficAt = &t
	}
	return out
}

func (r *sourcePortRelay) TriggerRetest() {
	r.mu.RLock()
	pool := r.pool
	r.mu.RUnlock()
	if pool != nil {
		pool.TriggerRetest()
	}
}

func (r *sourcePortRelay) Stop() {
	r.stopOnce.Do(func() {
		r.cancel()
		_ = r.tcpListener.Close()
		_ = r.udpConn.Close()

		r.mu.Lock()
		pool := r.pool
		key := r.poolKey
		reg := r.poolReg
		r.pool = nil
		r.poolKey = ""
		r.mu.Unlock()
		if pool != nil {
			reg.Release(key, pool)
		}

		r.connMu.Lock()
		for c := range r.activeConns {
			_ = c.Close()
			delete(r.activeConns, c)
		}
		r.connMu.Unlock()

		r.udpMu.Lock()
		for key, sess := range r.udpSessions {
			_ = sess.upstream.Close()
			delete(r.udpSessions, key)
		}
		r.udpMu.Unlock()

		r.wg.Wait()
	})
}

func (r *sourcePortRelay) trackConn(c net.Conn, add bool) {
	r.connMu.Lock()
	if add {
		r.activeConns[c] = struct{}{}
	} else {
		delete(r.activeConns, c)
	}
	r.connMu.Unlock()
}

func (r *sourcePortRelay) acceptTCPLoop() {
	defer r.wg.Done()
	for {
		client, err := r.tcpListener.Accept()
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		r.wg.Add(1)
		go r.handleTCP(client)
	}
}

func (r *sourcePortRelay) handleTCP(client net.Conn) {
	defer r.wg.Done()
	r.totalConns.Add(1)
	r.activeSessions.Add(1)
	r.lastTrafficNano.Store(time.Now().UnixNano())
	defer func() {
		r.activeSessions.Add(-1)
		r.trackConn(client, false)
		_ = client.Close()
	}()
	r.trackConn(client, true)
	if tcp, ok := client.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	r.mu.RLock()
	addr := net.JoinHostPort(r.targetHost, strconv.Itoa(r.targetPort))
	pool := r.pool
	r.mu.RUnlock()

	var conn net.Conn
	var err error
	srcPort := 0
	if pool != nil {
		srcPort = pool.AcquirePort()
	}
	if srcPort > 0 {
		preferredDialer := net.Dialer{
			Timeout:   sourcePortTCPDialTimeout,
			KeepAlive: sourcePortTCPKeepAlive,
			LocalAddr: &net.TCPAddr{Port: srcPort},
		}
		conn, err = preferredDialer.DialContext(r.ctx, "tcp", addr)
		if err != nil {
			pool.ReleasePort(srcPort, true)
			srcPort = 0
			ordinaryDialer := net.Dialer{Timeout: sourcePortTCPDialTimeout, KeepAlive: sourcePortTCPKeepAlive}
			conn, err = ordinaryDialer.DialContext(r.ctx, "tcp", addr)
		}
	} else {
		ordinaryDialer := net.Dialer{Timeout: sourcePortTCPDialTimeout, KeepAlive: sourcePortTCPKeepAlive}
		conn, err = ordinaryDialer.DialContext(r.ctx, "tcp", addr)
	}
	if err != nil {
		r.upstreamErrors.Add(1)
		return
	}
	r.trackConn(conn, true)
	defer func() {
		r.trackConn(conn, false)
		_ = conn.Close()
		if pool != nil && srcPort > 0 {
			pool.ReleasePort(srcPort, false)
		}
	}()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tcp, ok := dst.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(conn, client)
	go pipe(client, conn)
	<-done
	<-done
}

func (r *sourcePortRelay) readUDPLoop() {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := r.udpConn.ReadFromUDP(buf)
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "closed") {
				return
			}
			continue
		}
		sess := r.getOrCreateUDPSession(clientAddr)
		if sess == nil {
			continue
		}
		r.lastTrafficNano.Store(time.Now().UnixNano())
		_, _ = sess.upstream.Write(buf[:n])
	}
}

func (r *sourcePortRelay) getOrCreateUDPSession(client *net.UDPAddr) *sourcePortUDPSession {
	key := client.String()
	now := time.Now()
	r.udpMu.Lock()
	if sess, ok := r.udpSessions[key]; ok {
		sess.lastSeen = now
		r.udpMu.Unlock()
		return sess
	}
	if len(r.udpSessions) >= sourcePortUDPMaxSessions {
		r.udpMu.Unlock()
		return nil
	}
	r.udpMu.Unlock()

	r.mu.RLock()
	addr := net.JoinHostPort(r.targetHost, strconv.Itoa(r.targetPort))
	r.mu.RUnlock()
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil
	}
	upstream, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil
	}
	sess := &sourcePortUDPSession{upstream: upstream, client: client, lastSeen: now}
	r.udpMu.Lock()
	if existing, ok := r.udpSessions[key]; ok {
		r.udpMu.Unlock()
		_ = upstream.Close()
		return existing
	}
	r.udpSessions[key] = sess
	r.udpMu.Unlock()

	r.wg.Add(1)
	go r.readUDPUpstream(key, sess)
	return sess
}

func (r *sourcePortRelay) readUDPUpstream(key string, sess *sourcePortUDPSession) {
	defer r.wg.Done()
	defer func() {
		r.udpMu.Lock()
		if cur, ok := r.udpSessions[key]; ok && cur == sess {
			delete(r.udpSessions, key)
		}
		r.udpMu.Unlock()
		_ = sess.upstream.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, err := sess.upstream.Read(buf)
		if err != nil {
			return
		}
		r.udpMu.Lock()
		sess.lastSeen = time.Now()
		r.udpMu.Unlock()
		if _, err := r.udpConn.WriteToUDP(buf[:n], sess.client); err != nil {
			return
		}
	}
}

func (r *sourcePortRelay) sweepUDPLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-sourcePortUDPSessionTTL)
			r.udpMu.Lock()
			for key, sess := range r.udpSessions {
				if sess.lastSeen.Before(cutoff) {
					_ = sess.upstream.Close()
					delete(r.udpSessions, key)
				}
			}
			r.udpMu.Unlock()
		}
	}
}

// sourcePortRelaySet manages one independent sourcePortRelay per effective
// target on a TunnelResource. Single-target resources hold 1 relay; multi-target
// round_robin / failover resources hold N relays (one per member, so both LB
// members and pre/post-failover targets each have their own warmed ECMP pool).
type sourcePortRelaySet struct {
	mu        sync.RWMutex
	cfg       *SourcePortECMPConfig
	relays    []*sourcePortRelay
	poolReg   *sharedSourcePortPoolRegistry
	probeFn   SourcePortProbeFunc
	rateDelay time.Duration
}

func relayTargetID(index int, total int) string {
	if total <= 1 {
		return "primary"
	}
	return fmt.Sprintf("target-%d", index)
}

func newSourcePortRelaySet(
	targets []TunnelTarget,
	cfg *SourcePortECMPConfig,
	preferredPorts []int,
	probeFn SourcePortProbeFunc,
	rateDelay time.Duration,
	poolReg *sharedSourcePortPoolRegistry,
) (*sourcePortRelaySet, error) {
	normalized, err := normalizeSourcePortECMPConfig(cfg)
	if err != nil || normalized == nil {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("source_port_ecmp configuration is required")
	}
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	relays := make([]*sourcePortRelay, 0, len(targets))
	for i, t := range targets {
		pref := 0
		if i < len(preferredPorts) {
			pref = preferredPorts[i]
		}
		r, err := newSourcePortRelay(relayTargetID(i, len(targets)), t.Host, t.Port, normalized, pref, probeFn, rateDelay, poolReg)
		if err != nil {
			for _, created := range relays {
				created.Stop()
			}
			return nil, err
		}
		relays = append(relays, r)
	}
	return &sourcePortRelaySet{
		cfg:       cloneSourcePortECMPConfig(normalized),
		relays:    relays,
		poolReg:   poolReg,
		probeFn:   probeFn,
		rateDelay: rateDelay,
	}, nil
}

func (s *sourcePortRelaySet) LocalPorts() []int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]int, len(s.relays))
	for i, r := range s.relays {
		out[i] = r.LocalPort()
	}
	return out
}

func (s *sourcePortRelaySet) UpdateConfig(targets []TunnelTarget, cfg *SourcePortECMPConfig, preferredPorts []int) error {
	normalized, err := normalizeSourcePortECMPConfig(cfg)
	if err != nil || normalized == nil {
		if err != nil {
			return err
		}
		return errors.New("source_port_ecmp configuration is required")
	}
	if len(targets) == 0 {
		return errors.New("at least one target is required")
	}

	s.mu.Lock()
	existing := s.relays
	probeFn := s.probeFn
	rateDelay := s.rateDelay
	poolReg := s.poolReg
	s.mu.Unlock()

	next := make([]*sourcePortRelay, len(targets))
	var created []*sourcePortRelay
	for i, t := range targets {
		tid := relayTargetID(i, len(targets))
		if i < len(existing) {
			if err := existing[i].UpdateConfig(tid, t.Host, t.Port, normalized); err != nil {
				for _, r := range created {
					r.Stop()
				}
				return err
			}
			next[i] = existing[i]
		} else {
			pref := 0
			if i < len(preferredPorts) {
				pref = preferredPorts[i]
			}
			r, err := newSourcePortRelay(tid, t.Host, t.Port, normalized, pref, probeFn, rateDelay, poolReg)
			if err != nil {
				for _, c := range created {
					c.Stop()
				}
				return err
			}
			created = append(created, r)
			next[i] = r
		}
	}

	var toStop []*sourcePortRelay
	if len(existing) > len(targets) {
		toStop = append(toStop, existing[len(targets):]...)
	}

	s.mu.Lock()
	s.cfg = cloneSourcePortECMPConfig(normalized)
	s.relays = next
	s.mu.Unlock()

	for _, r := range toStop {
		r.Stop()
	}
	return nil
}

func (s *sourcePortRelaySet) SourcePortStatus() *SourcePortECMPStatus {
	s.mu.RLock()
	cfg := cloneSourcePortECMPConfig(s.cfg)
	relays := append([]*sourcePortRelay(nil), s.relays...)
	s.mu.RUnlock()
	if cfg == nil {
		return nil
	}
	targets := make([]SourcePortTargetStatus, 0, len(relays))
	for _, r := range relays {
		if st, ok := r.TargetStatus(); ok {
			targets = append(targets, st)
		}
	}
	return &SourcePortECMPStatus{
		Mode:    cfg.Mode,
		PortMin: cfg.PortMin,
		PortMax: cfg.PortMax,
		Targets: targets,
	}
}

func (s *sourcePortRelaySet) RuntimeHealth() TunnelRelayHealth {
	s.mu.RLock()
	relays := append([]*sourcePortRelay(nil), s.relays...)
	s.mu.RUnlock()
	out := TunnelRelayHealth{LoopbackRoutable: true}
	for _, r := range relays {
		h := r.RuntimeHealth()
		out.ActiveConnections += h.ActiveConnections
		out.TotalConnections += h.TotalConnections
		out.UpstreamErrors += h.UpstreamErrors
		if h.LastTrafficAt != nil && (out.LastTrafficAt == nil || h.LastTrafficAt.After(*out.LastTrafficAt)) {
			ts := *h.LastTrafficAt
			out.LastTrafficAt = &ts
		}
	}
	return out
}

func (s *sourcePortRelaySet) TriggerRetest() {
	s.mu.RLock()
	relays := append([]*sourcePortRelay(nil), s.relays...)
	s.mu.RUnlock()
	for _, r := range relays {
		r.TriggerRetest()
	}
}

func (s *sourcePortRelaySet) Stop() {
	s.mu.Lock()
	relays := s.relays
	s.relays = nil
	s.mu.Unlock()
	for _, r := range relays {
		r.Stop()
	}
}

func preferredRelayPorts(resource TunnelResource) []int {
	if len(resource.LocalRelayPorts) > 0 {
		return append([]int(nil), resource.LocalRelayPorts...)
	}
	if resource.LocalRelayPort > 0 {
		return []int{resource.LocalRelayPort}
	}
	return nil
}

func sameIntSlice(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (g *Guard) ensureSourcePortRelay(resource TunnelResource, preferredPorts []int) ([]int, bool, error) {
	targets := resource.effectiveTargets()
	g.mu.Lock()
	existing := g.relays[resource.ResourceID]
	probeFn := g.sourcePortProbeFn
	rateDelay := g.sourcePortRateDelay
	poolReg := g.sharedPools
	g.mu.Unlock()

	if existing != nil {
		if err := existing.UpdateConfig(targets, resource.SourcePortECMP, preferredPorts); err != nil {
			return nil, false, err
		}
		return existing.LocalPorts(), false, nil
	}
	set, err := newSourcePortRelaySet(targets, resource.SourcePortECMP, preferredPorts, probeFn, rateDelay, poolReg)
	if err != nil {
		return nil, false, err
	}
	g.mu.Lock()
	if cur := g.relays[resource.ResourceID]; cur != nil {
		g.mu.Unlock()
		set.Stop()
		if err := cur.UpdateConfig(targets, resource.SourcePortECMP, preferredPorts); err != nil {
			return nil, false, err
		}
		return cur.LocalPorts(), false, nil
	}
	g.relays[resource.ResourceID] = set
	g.mu.Unlock()
	return set.LocalPorts(), true, nil
}

func (g *Guard) stopSourcePortRelay(resourceID string) {
	g.mu.Lock()
	set := g.relays[resourceID]
	delete(g.relays, resourceID)
	g.mu.Unlock()
	if set != nil {
		set.Stop()
	}
}

func (g *Guard) sourcePortStatus(resourceID string) *SourcePortECMPStatus {
	g.mu.Lock()
	set := g.relays[resourceID]
	g.mu.Unlock()
	if set == nil {
		return nil
	}
	return set.SourcePortStatus()
}

func (g *Guard) relayRuntimeHealth(resourceID string) *TunnelRelayHealth {
	g.mu.Lock()
	set := g.relays[resourceID]
	g.mu.Unlock()
	if set == nil {
		return nil
	}
	h := set.RuntimeHealth()
	return &h
}

func (g *Guard) TriggerSourcePortRetest(resourceID string) error {
	resourceID = strings.TrimSpace(resourceID)
	if !validResourceID(resourceID) {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_resource_id", "invalid resource_id")
	}
	g.mu.Lock()
	set := g.relays[resourceID]
	g.mu.Unlock()
	if set == nil {
		return tunnelErr(http.StatusNotFound, "source_port_ecmp_inactive", "source-port ECMP pool is not active for this resource")
	}
	set.TriggerRetest()
	return nil
}
