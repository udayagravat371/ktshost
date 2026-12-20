package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/udayagravat371/ktshost/internal/protocol"
)

const (
	defaultMaxSessions        = 100
	defaultMaxGuestsPerSess   = 20
	defaultMaxAuthFailsPerIP  = 15
	defaultMaxConnsPerIP      = 30
	defaultReplayBytes        = 64 * 1024
	defaultKeepaliveInterval  = 20 * time.Second
	defaultAuthWindow         = time.Minute
	defaultMaxTrackedIPs      = 10000
	defaultGuestQueueSize     = 256
	defaultRegisterTimeout    = 10 * time.Second
	defaultGuestAttachTimeout = 10 * time.Second
)

// Config configures the self-hosted termshare SSH relay.
type Config struct {
	ListenAddr           string
	PublicHost           string
	PublicPort           int
	HostKeyPath          string
	HostKeySigner        ssh.Signer
	HostToken            string
	AuthorizedKeysPath   string
	MaxSessions          int
	MaxGuestsPerSession  int
	MaxAuthFailuresPerIP int
	MaxConnsPerIP        int
	MaxSessionDuration   time.Duration
	KeepaliveInterval    time.Duration
	ReplayBytes          int
	QuietGuestBanner     bool
	Logger               *log.Logger
}

// Server is the self-hosted SSH relay server.
type Server struct {
	cfg            Config
	logger         *log.Logger
	sshConfig      *ssh.ServerConfig
	hostKey        ssh.Signer
	authorizedKeys []ssh.PublicKey
	hostAuthReq    bool

	listenerMu sync.Mutex
	listener   net.Listener
	closed     atomic.Bool

	mu       sync.RWMutex
	sessions map[string]*session
	byToken  map[[32]byte]tokenEntry

	limiter *ipLimiter
	wg      sync.WaitGroup
}

type tokenEntry struct {
	sessionID string
	role      protocol.Role
	tokenHash [32]byte
}

type session struct {
	id         string
	rwHash     [32]byte
	roHash     [32]byte
	roOnly     bool
	hasRW      bool
	createdAt  time.Time
	expiresAt  time.Time
	server     *Server
	hostConn   *ssh.ServerConn
	hostCh     ssh.Channel
	hostWrite  sync.Mutex
	ring       *ringBuffer
	closeOnce  sync.Once
	closedChan chan struct{}

	mu     sync.Mutex
	cols   uint16
	rows   uint16
	guests map[string]*guest
}

type guest struct {
	id        string
	role      protocol.Role
	addr      string
	ch        ssh.Channel
	out       chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

// New validates configuration, loads/generates the host key, and constructs a Server.
func New(cfg Config) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":2222"
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	if cfg.MaxGuestsPerSession <= 0 {
		cfg.MaxGuestsPerSession = defaultMaxGuestsPerSess
	}
	if cfg.MaxAuthFailuresPerIP <= 0 {
		cfg.MaxAuthFailuresPerIP = defaultMaxAuthFailsPerIP
	}
	if cfg.MaxConnsPerIP <= 0 {
		cfg.MaxConnsPerIP = defaultMaxConnsPerIP
	}
	if cfg.ReplayBytes <= 0 {
		cfg.ReplayBytes = defaultReplayBytes
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = defaultKeepaliveInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stdout, "[termshare-server] ", log.LstdFlags)
	}

	if cfg.PublicPort <= 0 {
		_, portStr, err := net.SplitHostPort(cfg.ListenAddr)
		if err == nil {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
				cfg.PublicPort = p
			}
		}
	}
	if cfg.PublicHost == "" {
		cfg.PublicHost = "localhost"
	}

	signer := cfg.HostKeySigner
	if signer == nil {
		if cfg.HostKeyPath == "" {
			cfg.HostKeyPath = "termshare_host_ed25519"
		}
		var err error
		signer, err = LoadOrCreateHostKey(cfg.HostKeyPath)
		if err != nil {
			return nil, fmt.Errorf("host key: %w", err)
		}
	}

	var authKeys []ssh.PublicKey
	if cfg.AuthorizedKeysPath != "" {
		var err error
		authKeys, err = loadAuthorizedKeys(cfg.AuthorizedKeysPath)
		if err != nil {
			return nil, fmt.Errorf("authorized keys: %w", err)
		}
	}

	s := &Server{
		cfg:            cfg,
		logger:         cfg.Logger,
		hostKey:        signer,
		authorizedKeys: authKeys,
		hostAuthReq:    cfg.HostToken != "" || len(authKeys) > 0,
		sessions:       make(map[string]*session),
		byToken:        make(map[[32]byte]tokenEntry),
		limiter:        newIPLimiter(cfg.MaxAuthFailuresPerIP, cfg.MaxConnsPerIP, defaultAuthWindow),
	}

	sc := &ssh.ServerConfig{
		MaxAuthTries:  3,
		ServerVersion: "SSH-2.0-termshare",
		NoClientAuth:  true,
		NoClientAuthCallback: func(c ssh.ConnMetadata) (*ssh.Permissions, error) {
			return s.handleNoAuth(c)
		},
	}
	if cfg.HostToken != "" {
		sc.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return s.handlePasswordAuth(c, pass)
		}
	}
	if len(authKeys) > 0 {
		sc.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return s.handlePublicKeyAuth(c, key)
		}
	}
	sc.AddHostKey(signer)
	s.sshConfig = sc
	return s, nil
}

// Fingerprint returns the relay's SHA256 SSH host key fingerprint.
func (s *Server) Fingerprint() string {
	return ssh.FingerprintSHA256(s.hostKey.PublicKey())
}

// Addr returns the bound listener address, or empty string if not listening.
func (s *Server) Addr() string {
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// SetPublicEndpoint updates the external host and port advertised in guest SSH commands.
func (s *Server) SetPublicEndpoint(host string, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if host != "" {
		s.cfg.PublicHost = host
	}
	if port > 0 {
		s.cfg.PublicPort = port
	}
}

// ActiveSessions returns the number of active host sessions.
func (s *Server) ActiveSessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// ListenAndServe binds ListenAddr and serves SSH connections until Close is called.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts SSH connections on ln until ln is closed or Close is called.
func (s *Server) Serve(ln net.Listener) error {
	s.listenerMu.Lock()
	s.listener = ln
	s.listenerMu.Unlock()

	if s.cfg.PublicPort <= 0 || s.cfg.PublicHost == "" {
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			if s.cfg.PublicPort <= 0 {
				s.cfg.PublicPort = tcpAddr.Port
			}
		}
	}

	s.logger.Printf("listening on %s (public %s:%d, fingerprint %s)",
		ln.Addr().String(), s.cfg.PublicHost, s.effectivePublicPort(), s.Fingerprint())
	if !s.hostAuthReq {
		s.logger.Printf("WARNING: open host registration enabled; set --host-token or --authorized-keys on public relays")
	}

	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		ip := remoteIP(rawConn.RemoteAddr())
		if !s.limiter.acquireConn(ip) {
			_ = rawConn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.limiter.releaseConn(ip)
			s.handleConn(rawConn, ip)
		}()
	}
}

// Close shuts down the listener, terminates active sessions, and waits for handlers.
func (s *Server) Close() error {
	s.closed.Store(true)
	s.listenerMu.Lock()
	ln := s.listener
	s.listenerMu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}

	s.mu.RLock()
	active := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		active = append(active, sess)
	}
	s.mu.RUnlock()

	for _, sess := range active {
		sess.close("relay shutting down")
	}
	s.wg.Wait()
	return err
}

func (s *Server) handleNoAuth(c ssh.ConnMetadata) (*ssh.Permissions, error) {
	ip := remoteIP(c.RemoteAddr())
	user := c.User()

	if user == protocol.HostUser {
		if s.hostAuthReq {
			return nil, errors.New("host authentication required")
		}
		return &ssh.Permissions{
			Extensions: map[string]string{"kind": "host"},
		}, nil
	}

	role, ok := protocol.ParseToken(user)
	if !ok {
		s.limiter.recordFailure(ip)
		return nil, errors.New("invalid session token")
	}

	h := protocol.HashToken(user)
	s.mu.RLock()
	entry, exists := s.byToken[h]
	if exists {
		_, exists = s.sessions[entry.sessionID]
	}
	s.mu.RUnlock()
	if !exists || !protocol.ConstantTimeEqualHash(entry.tokenHash, h) || entry.role != role {
		s.limiter.recordFailure(ip)
		return nil, errors.New("unknown or expired session token")
	}

	return &ssh.Permissions{
		Extensions: map[string]string{
			"kind":       "guest",
			"role":       string(role),
			"session_id": entry.sessionID,
		},
	}, nil
}

func (s *Server) handlePasswordAuth(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
	ip := remoteIP(c.RemoteAddr())
	if c.User() != protocol.HostUser || s.cfg.HostToken == "" {
		s.limiter.recordFailure(ip)
		return nil, errors.New("password authentication rejected")
	}
	if !protocol.ConstantTimeEqualString(string(pass), s.cfg.HostToken) {
		s.limiter.recordFailure(ip)
		return nil, errors.New("invalid host token")
	}
	return &ssh.Permissions{
		Extensions: map[string]string{"kind": "host"},
	}, nil
}

func (s *Server) handlePublicKeyAuth(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	ip := remoteIP(c.RemoteAddr())
	if c.User() != protocol.HostUser {
		s.limiter.recordFailure(ip)
		return nil, errors.New("public key authentication rejected")
	}
	keyBytes := key.Marshal()
	for _, allowed := range s.authorizedKeys {
		if bytes.Equal(allowed.Marshal(), keyBytes) {
			return &ssh.Permissions{
				Extensions: map[string]string{"kind": "host"},
			}, nil
		}
	}
	s.limiter.recordFailure(ip)
	return nil, errors.New("unauthorized host key")
}

func (s *Server) handleConn(rawConn net.Conn, ip string) {
	defer rawConn.Close()

	// Bound SSH handshake time so idle TCP scanners cannot hold slots.
	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshConfig)
	if err != nil {
		return
	}
	defer sshConn.Close()
	_ = rawConn.SetDeadline(time.Time{})

	go s.handleGlobalRequests(reqs)

	kind := ""
	if sshConn.Permissions != nil {
		kind = sshConn.Permissions.Extensions["kind"]
	}

	switch kind {
	case "host":
		s.handleHostConn(sshConn, chans, ip)
	case "guest":
		role := protocol.Role(sshConn.Permissions.Extensions["role"])
		sessionID := sshConn.Permissions.Extensions["session_id"]
		s.handleGuestConn(sshConn, chans, sessionID, role, ip)
	default:
		return
	}
}

func (s *Server) handleGlobalRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if !req.WantReply {
			continue
		}
		if req.Type == "keepalive@openssh.com" {
			_ = req.Reply(true, nil)
			continue
		}
		_ = req.Reply(false, nil)
	}
}

func (s *Server) handleHostConn(sshConn *ssh.ServerConn, chans <-chan ssh.NewChannel, ip string) {
	var hostCh ssh.Channel
	var hostReqs <-chan *ssh.Request

	select {
	case nc, ok := <-chans:
		if !ok {
			return
		}
		if nc.ChannelType() != protocol.ChannelType {
			_ = nc.Reject(ssh.UnknownChannelType, "expected termshare host channel")
			return
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			return
		}
		hostCh = ch
		hostReqs = reqs
	case <-time.After(defaultRegisterTimeout):
		return
	}

	go ssh.DiscardRequests(hostReqs)
	// Reject any additional channels opened on the host connection.
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "only one host channel is allowed")
		}
	}()

	ft, payload, err := protocol.ReadFrame(hostCh)
	if err != nil || ft != protocol.FrameMeta {
		_ = hostCh.Close()
		return
	}
	reg, err := protocol.DecodeMeta(payload)
	if err != nil || reg.Type != "register" {
		_ = protocol.WriteMeta(hostCh, protocol.MetaMessage{Type: "error", Message: "expected register message"})
		_ = hostCh.Close()
		return
	}

	sess, roToken, rwToken, err := s.createSession(sshConn, hostCh, reg)
	if err != nil {
		_ = protocol.WriteMeta(hostCh, protocol.MetaMessage{Type: "error", Message: err.Error()})
		_ = hostCh.Close()
		return
	}
	defer sess.close("host disconnected")

	publicHost, publicPort := s.effectivePublicEndpoint()
	resp := protocol.MetaMessage{
		Type:      "registered",
		SessionID: sess.id,
		ROToken:   roToken,
		ROSSH:     protocol.FormatSSHCommand(roToken, publicHost, publicPort),
	}
	if !sess.roOnly {
		resp.RWToken = rwToken
		resp.RWSSH = protocol.FormatSSHCommand(rwToken, publicHost, publicPort)
	}
	if !sess.expiresAt.IsZero() {
		resp.ExpiresAt = sess.expiresAt.UTC().Format(time.RFC3339)
	}
	if err := sess.writeHostMeta(resp); err != nil {
		return
	}
	s.logger.Printf("session %s created from %s (ro_only=%v)", sess.id, ip, sess.roOnly)

	stopKeepalive := make(chan struct{})
	defer close(stopKeepalive)
	go sess.keepaliveLoop(stopKeepalive, s.cfg.KeepaliveInterval)

	var expireTimer *time.Timer
	if s.cfg.MaxSessionDuration > 0 {
		expireTimer = time.AfterFunc(s.cfg.MaxSessionDuration, func() {
			sess.close("session reached maximum duration")
		})
		defer expireTimer.Stop()
	}

	for {
		ft, payload, err := protocol.ReadFrame(hostCh)
		if err != nil {
			return
		}
		switch ft {
		case protocol.FrameData:
			sess.broadcast(payload)
		case protocol.FrameResize:
			cols, rows, err := protocol.DecodeResize(payload)
			if err == nil && cols > 0 && rows > 0 {
				sess.mu.Lock()
				sess.cols = cols
				sess.rows = rows
				sess.mu.Unlock()
			}
		case protocol.FramePing:
			_ = sess.writeHostFrame(protocol.FramePong, payload)
		case protocol.FramePong:
			// Keepalive acknowledged.
		case protocol.FrameClose:
			return
		}
	}
}

func (s *Server) createSession(hostConn *ssh.ServerConn, hostCh ssh.Channel, reg protocol.MetaMessage) (*session, string, string, error) {
	id, err := protocol.GenerateID(6)
	if err != nil {
		return nil, "", "", err
	}
	roToken, err := protocol.GenerateToken(protocol.RoleRO)
	if err != nil {
		return nil, "", "", err
	}
	var rwToken string
	if !reg.ROOnly {
		rwToken, err = protocol.GenerateToken(protocol.RoleRW)
		if err != nil {
			return nil, "", "", err
		}
	}

	cols := reg.Cols
	rows := reg.Rows
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	now := time.Now()
	var expiresAt time.Time
	if s.cfg.MaxSessionDuration > 0 {
		expiresAt = now.Add(s.cfg.MaxSessionDuration)
	}

	sess := &session{
		id:         id,
		roHash:     protocol.HashToken(roToken),
		roOnly:     reg.ROOnly,
		hasRW:      !reg.ROOnly,
		createdAt:  now,
		expiresAt:  expiresAt,
		server:     s,
		hostConn:   hostConn,
		hostCh:     hostCh,
		ring:       newRingBuffer(s.cfg.ReplayBytes),
		closedChan: make(chan struct{}),
		cols:       cols,
		rows:       rows,
		guests:     make(map[string]*guest),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessions) >= s.cfg.MaxSessions {
		return nil, "", "", errors.New("relay session limit reached")
	}
	s.sessions[id] = sess
	s.byToken[sess.roHash] = tokenEntry{sessionID: id, role: protocol.RoleRO, tokenHash: sess.roHash}
	if sess.hasRW {
		sess.rwHash = protocol.HashToken(rwToken)
		s.byToken[sess.rwHash] = tokenEntry{sessionID: id, role: protocol.RoleRW, tokenHash: sess.rwHash}
	}
	return sess, roToken, rwToken, nil
}

func (s *Server) removeSession(sess *session) {
	s.mu.Lock()
	delete(s.sessions, sess.id)
	delete(s.byToken, sess.roHash)
	if sess.hasRW {
		delete(s.byToken, sess.rwHash)
	}
	s.mu.Unlock()
}

func (s *Server) getSession(id string) (*session, bool) {
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	return sess, ok
}

func (s *Server) effectivePublicEndpoint() (string, int) {
	s.mu.RLock()
	host := s.cfg.PublicHost
	port := s.cfg.PublicPort
	s.mu.RUnlock()
	if port <= 0 {
		port = s.effectivePublicPort()
	}
	return host, port
}

func (s *Server) effectivePublicPort() int {
	s.mu.RLock()
	p := s.cfg.PublicPort
	s.mu.RUnlock()
	if p > 0 {
		return p
	}
	s.listenerMu.Lock()
	ln := s.listener
	s.listenerMu.Unlock()
	if ln != nil {
		if ta, ok := ln.Addr().(*net.TCPAddr); ok {
			return ta.Port
		}
	}
	return 2222
}

func (s *Server) handleGuestConn(sshConn *ssh.ServerConn, chans <-chan ssh.NewChannel, sessionID string, role protocol.Role, ip string) {
	var ch ssh.Channel
	var reqs <-chan *ssh.Request

	select {
	case nc, ok := <-chans:
		if !ok {
			return
		}
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session channels are allowed")
			return
		}
		var err error
		ch, reqs, err = nc.Accept()
		if err != nil {
			return
		}
	case <-time.After(defaultGuestAttachTimeout):
		return
	}
	defer ch.Close()

	// Reject any additional channels (port forwarding, extra shells, etc.).
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "multiple channels and forwarding are disabled")
		}
	}()

	shellReady := make(chan struct{}, 1)
	reqsClosed := make(chan struct{})
	var shellOnce sync.Once
	go func() {
		defer close(reqsClosed)
		for req := range reqs {
			switch req.Type {
			case "pty-req":
				_ = req.Reply(true, nil)
			case "window-change":
				// Keep host terminal dimensions authoritative so small viewers never scramble the host.
				_ = req.Reply(true, nil)
			case "shell":
				started := false
				shellOnce.Do(func() {
					started = true
					shellReady <- struct{}{}
				})
				if req.WantReply {
					_ = req.Reply(started, nil)
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()

	select {
	case <-shellReady:
	case <-reqsClosed:
		return
	case <-time.After(defaultGuestAttachTimeout):
		_, _ = io.WriteString(ch.Stderr(), "[termshare] timed out waiting for shell request\r\n")
		return
	}

	sess, ok := s.getSession(sessionID)
	if !ok {
		_, _ = io.WriteString(ch.Stderr(), "[termshare] session has ended\r\n")
		return
	}

	guestID, err := protocol.GenerateID(4)
	if err != nil {
		return
	}
	g := &guest{
		id:   guestID,
		role: role,
		addr: ip,
		ch:   ch,
		out:  make(chan []byte, defaultGuestQueueSize),
		done: make(chan struct{}),
	}

	cols, rows, roCount, rwCount, err := sess.addGuest(g, s.cfg.MaxGuestsPerSession)
	if err != nil {
		_, _ = io.WriteString(ch.Stderr(), "[termshare] "+err.Error()+"\r\n")
		return
	}
	defer func() {
		roLeft, rwLeft, wasClosed := sess.removeGuest(g.id)
		g.close()
		if !wasClosed {
			_ = sess.writeHostMeta(protocol.MetaMessage{
				Type:      "guest_left",
				Role:      role,
				GuestID:   g.id,
				GuestAddr: g.addr,
				ROCount:   roLeft,
				RWCount:   rwLeft,
			})
		}
		s.logger.Printf("session %s: %s guest %s disconnected (%s)", sess.id, role, g.id, g.addr)
	}()

	if !s.cfg.QuietGuestBanner {
		mode := "read-only"
		if role == protocol.RoleRW {
			mode = "read-write"
		}
		_, _ = fmt.Fprintf(ch.Stderr(), "[termshare] attached (%s, host %dx%d) — detach with Enter ~.\r\n", mode, cols, rows)
	}

	_ = sess.writeHostMeta(protocol.MetaMessage{
		Type:      "guest_joined",
		Role:      role,
		GuestID:   g.id,
		GuestAddr: g.addr,
		ROCount:   roCount,
		RWCount:   rwCount,
	})
	s.logger.Printf("session %s: %s guest %s connected (%s)", sess.id, role, g.id, g.addr)

	// Writer goroutine isolates slow guests from the host and other viewers.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-g.done:
				return
			case <-sess.closedChan:
				return
			case data := <-g.out:
				if _, err := ch.Write(data); err != nil {
					g.close()
					_ = ch.Close()
					return
				}
			}
		}
	}()

	// Keepalive detects half-open/dropped tunnel connections to guests promptly.
	stopGuestKA := make(chan struct{})
	defer close(stopGuestKA)
	go func() {
		ticker := time.NewTicker(s.cfg.KeepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopGuestKA:
				return
			case <-g.done:
				return
			case <-sess.closedChan:
				return
			case <-ticker.C:
				if _, _, err := sshConn.SendRequest("keepalive@openssh.com", true, nil); err != nil {
					g.close()
					_ = ch.Close()
					return
				}
			}
		}
	}()

	// Reader loop forwards bytes only for RW guests; RO guests are drained and ignored.
	buf := make([]byte, 32*1024)
	for {
		n, err := ch.Read(buf)
		if n > 0 && role == protocol.RoleRW && !sess.roOnly {
			if werr := sess.writeHostFrame(protocol.FrameData, buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}

	g.close()
	<-writerDone
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
}

func (sess *session) addGuest(g *guest, maxGuests int) (cols, rows uint16, roCount, rwCount int, err error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	select {
	case <-sess.closedChan:
		return 0, 0, 0, 0, errors.New("session has ended")
	default:
	}
	if len(sess.guests) >= maxGuests {
		return 0, 0, 0, 0, errors.New("session viewer limit reached")
	}
	// Enqueue replay snapshot before registering the guest in sess.guests so no
	// concurrent broadcast can arrive ahead of the replay buffer.
	if replay := sess.ring.Bytes(); len(replay) > 0 {
		g.enqueue(replay)
	}
	sess.guests[g.id] = g
	roCount, rwCount = sess.countsLocked()
	return sess.cols, sess.rows, roCount, rwCount, nil
}

func (sess *session) removeGuest(id string) (roCount, rwCount int, closed bool) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	delete(sess.guests, id)
	select {
	case <-sess.closedChan:
		closed = true
	default:
	}
	roCount, rwCount = sess.countsLocked()
	return roCount, rwCount, closed
}

func (sess *session) countsLocked() (roCount, rwCount int) {
	for _, g := range sess.guests {
		if g.role == protocol.RoleRW {
			rwCount++
		} else {
			roCount++
		}
	}
	return roCount, rwCount
}

func (sess *session) broadcast(data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)

	sess.mu.Lock()
	sess.ring.Write(cp)
	guests := make([]*guest, 0, len(sess.guests))
	for _, g := range sess.guests {
		guests = append(guests, g)
	}
	sess.mu.Unlock()

	for _, g := range guests {
		if !g.enqueue(cp) {
			// Disconnect fatally stalled guests instead of corrupting ANSI streams or lagging the host.
			g.close()
			_ = g.ch.Close()
		}
	}
}

func (sess *session) writeHostFrame(frameType byte, payload []byte) error {
	sess.hostWrite.Lock()
	defer sess.hostWrite.Unlock()
	return protocol.WriteFrame(sess.hostCh, frameType, payload)
}

func (sess *session) writeHostMeta(msg protocol.MetaMessage) error {
	sess.hostWrite.Lock()
	defer sess.hostWrite.Unlock()
	return protocol.WriteMeta(sess.hostCh, msg)
}

func (sess *session) keepaliveLoop(stop <-chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-sess.closedChan:
			return
		case <-ticker.C:
			if err := sess.writeHostFrame(protocol.FramePing, nil); err != nil {
				sess.close("keepalive failed")
				return
			}
		}
	}
}

func (sess *session) close(reason string) {
	sess.closeOnce.Do(func() {
		close(sess.closedChan)
		sess.server.removeSession(sess)

		sess.mu.Lock()
		guests := make([]*guest, 0, len(sess.guests))
		for _, g := range sess.guests {
			guests = append(guests, g)
		}
		sess.guests = make(map[string]*guest)
		sess.mu.Unlock()

		for _, g := range guests {
			_, _ = fmt.Fprintf(g.ch.Stderr(), "\r\n[termshare] %s\r\n", reason)
			g.close()
			_ = g.ch.Close()
		}
		_ = sess.hostCh.Close()
		_ = sess.hostConn.Close()
		sess.server.logger.Printf("session %s closed (%s)", sess.id, reason)
	})
}

func (g *guest) enqueue(data []byte) bool {
	select {
	case <-g.done:
		return false
	case g.out <- data:
		return true
	default:
		return false
	}
}

func (g *guest) close() {
	g.closeOnce.Do(func() {
		close(g.done)
	})
}

// LoadOrCreateHostKey reads an OpenSSH private key from path or generates a new Ed25519 key (0600).
func LoadOrCreateHostKey(path string) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(data)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "termshare relay host key")
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func loadAuthorizedKeys(path string) ([]ssh.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []ssh.PublicKey
	for len(data) > 0 {
		key, _, _, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			trimmed := bytes.TrimSpace(data)
			if len(trimmed) == 0 || bytes.HasPrefix(trimmed, []byte("#")) {
				break
			}
			return nil, err
		}
		keys = append(keys, key)
		data = rest
	}
	if len(keys) == 0 {
		return nil, errors.New("authorized_keys file contains no valid keys")
	}
	return keys, nil
}

type ringBuffer struct {
	buf  []byte
	pos  int
	full bool
}

func newRingBuffer(size int) *ringBuffer {
	return &ringBuffer{buf: make([]byte, size)}
}

func (r *ringBuffer) Write(p []byte) {
	if len(r.buf) == 0 || len(p) == 0 {
		return
	}
	if len(p) >= len(r.buf) {
		copy(r.buf, p[len(p)-len(r.buf):])
		r.pos = 0
		r.full = true
		return
	}
	n := copy(r.buf[r.pos:], p)
	r.pos += n
	if n < len(p) {
		r.pos = copy(r.buf[0:], p[n:])
		r.full = true
	}
	if r.pos == len(r.buf) {
		r.pos = 0
		r.full = true
	}
}

func (r *ringBuffer) Bytes() []byte {
	if !r.full {
		out := make([]byte, r.pos)
		copy(out, r.buf[:r.pos])
		return out
	}
	out := make([]byte, len(r.buf))
	n := copy(out, r.buf[r.pos:])
	copy(out[n:], r.buf[:r.pos])
	return out
}

type ipState struct {
	conns      int
	failures   int
	windowEnds time.Time
}

type ipLimiter struct {
	mu       sync.Mutex
	maxFails int
	maxConns int
	window   time.Duration
	entries  map[string]*ipState
}

func newIPLimiter(maxFails, maxConns int, window time.Duration) *ipLimiter {
	return &ipLimiter{
		maxFails: maxFails,
		maxConns: maxConns,
		window:   window,
		entries:  make(map[string]*ipState),
	}
}

func (l *ipLimiter) acquireConn(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.entries) >= defaultMaxTrackedIPs {
		l.pruneLocked(now)
	}
	st, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= defaultMaxTrackedIPs {
			return false
		}
		st = &ipState{windowEnds: now.Add(l.window)}
		l.entries[ip] = st
	}
	if now.After(st.windowEnds) {
		st.failures = 0
		st.windowEnds = now.Add(l.window)
	}
	if st.failures >= l.maxFails || st.conns >= l.maxConns {
		return false
	}
	st.conns++
	return true
}

func (l *ipLimiter) releaseConn(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, ok := l.entries[ip]; ok {
		if st.conns > 0 {
			st.conns--
		}
		if st.conns == 0 && st.failures == 0 && time.Now().After(st.windowEnds) {
			delete(l.entries, ip)
		}
	}
}

func (l *ipLimiter) recordFailure(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= defaultMaxTrackedIPs {
			return
		}
		st = &ipState{windowEnds: now.Add(l.window)}
		l.entries[ip] = st
	}
	if now.After(st.windowEnds) {
		st.failures = 0
		st.windowEnds = now.Add(l.window)
	}
	st.failures++
}

func (l *ipLimiter) pruneLocked(now time.Time) {
	for ip, st := range l.entries {
		if st.conns == 0 && now.After(st.windowEnds) {
			delete(l.entries, ip)
		}
	}
}

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}
