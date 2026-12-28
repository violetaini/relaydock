package expiryguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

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

// sourcePortRelay is a pure-Go loopback TCP+UDP relay sitting behind a
// single-target dokodemo-door inbound so outbound TCP dials can bind healthy
// source ports from a sourcePortPool without modifying Xray core or nftables.
type sourcePortRelay struct {
	ctx    context.Context
	cancel context.CancelFunc

	tcpListener net.Listener
	udpConn     *net.UDPConn
	localPort   int

	mu              sync.RWMutex
	targetHost      string
	targetPort      int
	cfg             *SourcePortECMPConfig
	pool            *sourcePortPool
	probeFn         SourcePortProbeFunc
	rateDelay       time.Duration

	connMu      sync.Mutex
	activeConns map[net.Conn]struct{}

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
	host string,
	port int,
	cfg *SourcePortECMPConfig,
	preferredPort int,
	probeFn SourcePortProbeFunc,
	rateDelay time.Duration,
) (*sourcePortRelay, error) {
	normalized, err := normalizeSourcePortECMPConfig(cfg)
	if err != nil || normalized == nil {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("source_port_ecmp configuration is required")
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
		targetHost:  host,
		targetPort:  port,
		cfg:         cloneSourcePortECMPConfig(normalized),
		probeFn:     probeFn,
		rateDelay:   rateDelay,
		activeConns: make(map[net.Conn]struct{}),
		udpSessions: make(map[string]*sourcePortUDPSession),
	}
	r.pool = newSourcePortPool("primary", host, port, r.cfg, probeFn, nil, rateDelay)
	r.wg.Add(3)
	go r.acceptTCPLoop()
	go r.readUDPLoop()
	go r.sweepUDPLoop()
	return r, nil
}

func (r *sourcePortRelay) LocalPort() int { return r.localPort }

func (r *sourcePortRelay) UpdateConfig(host string, port int, cfg *SourcePortECMPConfig) error {
	normalized, err := normalizeSourcePortECMPConfig(cfg)
	if err != nil || normalized == nil {
		if err != nil {
			return err
		}
		return errors.New("source_port_ecmp configuration is required")
	}
	var toStop *sourcePortPool
	r.mu.Lock()
	targetChanged := r.targetHost != host || r.targetPort != port
	r.targetHost = host
	r.targetPort = port
	r.cfg = cloneSourcePortECMPConfig(normalized)
	if targetChanged || r.pool == nil {
		toStop = r.pool
		r.pool = newSourcePortPool("primary", host, port, r.cfg, r.probeFn, nil, r.rateDelay)
	} else {
		r.pool.UpdateConfig(r.cfg)
	}
	r.mu.Unlock()
	if toStop != nil {
		toStop.Stop()
	}
	return nil
}

func (r *sourcePortRelay) SourcePortStatus() *SourcePortECMPStatus {
	r.mu.RLock()
	cfg := cloneSourcePortECMPConfig(r.cfg)
	pool := r.pool
	r.mu.RUnlock()
	if cfg == nil {
		return nil
	}
	targets := make([]SourcePortTargetStatus, 0, 1)
	if pool != nil {
		targets = append(targets, pool.Status())
	}
	return &SourcePortECMPStatus{
		Mode:    cfg.Mode,
		PortMin: cfg.PortMin,
		PortMax: cfg.PortMax,
		Targets: targets,
	}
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
		r.pool = nil
		r.mu.Unlock()
		if pool != nil {
			pool.Stop()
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
	defer func() {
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
			// Immediately release the failed port with bind-error signal and
			// fall back to an ordinary OS ephemeral port with zero wait.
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

func (g *Guard) ensureSourcePortRelay(resource TunnelResource, preferredPort int) (int, bool, error) {
	g.mu.Lock()
	existing := g.relays[resource.ResourceID]
	probeFn := g.sourcePortProbeFn
	rateDelay := g.sourcePortRateDelay
	g.mu.Unlock()

	if existing != nil {
		if err := existing.UpdateConfig(resource.TargetIP, resource.TargetPort, resource.SourcePortECMP); err != nil {
			return 0, false, err
		}
		return existing.LocalPort(), false, nil
	}
	relay, err := newSourcePortRelay(resource.TargetIP, resource.TargetPort, resource.SourcePortECMP, preferredPort, probeFn, rateDelay)
	if err != nil {
		return 0, false, err
	}
	g.mu.Lock()
	if cur := g.relays[resource.ResourceID]; cur != nil {
		g.mu.Unlock()
		relay.Stop()
		if err := cur.UpdateConfig(resource.TargetIP, resource.TargetPort, resource.SourcePortECMP); err != nil {
			return 0, false, err
		}
		return cur.LocalPort(), false, nil
	}
	g.relays[resource.ResourceID] = relay
	g.mu.Unlock()
	return relay.LocalPort(), true, nil
}

func (g *Guard) stopSourcePortRelay(resourceID string) {
	g.mu.Lock()
	relay := g.relays[resourceID]
	delete(g.relays, resourceID)
	g.mu.Unlock()
	if relay != nil {
		relay.Stop()
	}
}

func (g *Guard) sourcePortStatus(resourceID string) *SourcePortECMPStatus {
	g.mu.Lock()
	relay := g.relays[resourceID]
	g.mu.Unlock()
	if relay == nil {
		return nil
	}
	return relay.SourcePortStatus()
}

func (g *Guard) TriggerSourcePortRetest(resourceID string) error {
	resourceID = strings.TrimSpace(resourceID)
	if !validResourceID(resourceID) {
		return tunnelErr(http.StatusUnprocessableEntity, "invalid_resource_id", "invalid resource_id")
	}
	g.mu.Lock()
	relay := g.relays[resourceID]
	g.mu.Unlock()
	if relay == nil {
		return tunnelErr(http.StatusNotFound, "source_port_ecmp_inactive", "source-port ECMP pool is not active for this resource")
	}
	relay.TriggerRetest()
	return nil
}
