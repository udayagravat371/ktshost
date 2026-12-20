package tunnel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// DefaultPinggyAddr is Pinggy's public free SSH reverse-tunnel endpoint over port 443.
	DefaultPinggyAddr = "free.pinggy.io:443"
	// DefaultPinggyUser requests a raw TCP tunnel on Pinggy.
	DefaultPinggyUser = "tcp"
)

var tcpURLPattern = regexp.MustCompile(`tcp://([A-Za-z0-9.\[\]:-]+):(\d+)`)

// Config configures a pure-Go SSH reverse TCP tunnel (Pinggy-compatible).
type Config struct {
	Addr      string        // e.g. "free.pinggy.io:443"
	User      string        // e.g. "tcp" or "<token>+tcp"
	Password  string        // optional password/token if provider requires one
	LocalAddr string        // local TCP address to forward to (e.g. "127.0.0.1:2222")
	Timeout   time.Duration // max time to connect and receive assigned public host:port
}

// Tunnel represents an active reverse TCP tunnel forwarding public traffic to LocalAddr.
type Tunnel struct {
	PublicHost string
	PublicPort int

	client    *ssh.Client
	listener  net.Listener
	closeOnce sync.Once
	done      chan struct{}
}

// StartPinggy opens a reverse TCP tunnel to Pinggy (or any compatible SSH TCP forwarder)
// and forwards every accepted public connection to cfg.LocalAddr.
func StartPinggy(ctx context.Context, cfg Config) (*Tunnel, error) {
	if strings.TrimSpace(cfg.Addr) == "" {
		cfg.Addr = DefaultPinggyAddr
	}
	if strings.TrimSpace(cfg.User) == "" {
		cfg.User = DefaultPinggyUser
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.LocalAddr == "" {
		return nil, fmt.Errorf("tunnel local address is required")
	}

	var auth []ssh.AuthMethod
	if cfg.Password != "" {
		auth = append(auth, ssh.Password(cfg.Password))
	} else {
		auth = append(auth, ssh.Password(""))
	}

	sshCfg := &ssh.ClientConfig{
		User: cfg.User,
		Auth: auth,
		// The tunnel only transports an already-encrypted termshare SSH stream whose
		// inner Ed25519 host key and 120-bit ro_/rw_ tokens remain end-to-end verified.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         cfg.Timeout,
	}

	dialer := net.Dialer{Timeout: cfg.Timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial tunnel %s: %w", cfg.Addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, cfg.Addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake with %s: %w", cfg.Addr, err)
	}
	client := ssh.NewClient(c, chans, reqs)

	cleanup := func() {
		_ = client.Close()
	}

	// Request a dynamic remote TCP port (Pinggy maps tcp://host:port -> this listener).
	ln, err := client.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		// Some SSH tunnel servers accept localhost:0 instead of 0.0.0.0:0.
		ln, err = client.Listen("tcp", "localhost:0")
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("request remote tcp forward: %w", err)
		}
	}

	// Open a non-PTY session shell to read the assigned tcp://host:port banner line.
	sess, err := client.NewSession()
	if err != nil {
		_ = ln.Close()
		cleanup()
		return nil, fmt.Errorf("open tunnel session: %w", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = ln.Close()
		cleanup()
		return nil, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		_ = ln.Close()
		cleanup()
		return nil, err
	}
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = ln.Close()
		cleanup()
		return nil, fmt.Errorf("start tunnel shell: %w", err)
	}

	type foundAddr struct {
		host string
		port int
	}
	foundCh := make(chan foundAddr, 1)
	var logLines []string
	var logMu sync.Mutex

	scan := func(r io.Reader) {
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			line := scanner.Text()
			if host, port, ok := ParseTCPURL(line); ok {
				select {
				case foundCh <- foundAddr{host: host, port: port}:
				default:
				}
				continue
			}
			logMu.Lock()
			if len(logLines) < 8 && strings.TrimSpace(line) != "" {
				logLines = append(logLines, strings.TrimSpace(line))
			}
			logMu.Unlock()
		}
	}
	go scan(stdout)
	go scan(stderr)

	timer := time.NewTimer(cfg.Timeout)
	defer timer.Stop()

	var assigned foundAddr
	select {
	case assigned = <-foundCh:
	case <-ctx.Done():
		_ = sess.Close()
		_ = ln.Close()
		cleanup()
		return nil, ctx.Err()
	case <-timer.C:
		_ = sess.Close()
		_ = ln.Close()
		cleanup()
		logMu.Lock()
		detail := strings.Join(logLines, " | ")
		logMu.Unlock()
		if detail != "" {
			return nil, fmt.Errorf("timed out waiting for public tunnel URL from %s (%s)", cfg.Addr, detail)
		}
		return nil, fmt.Errorf("timed out waiting for public tunnel URL from %s", cfg.Addr)
	}

	t := &Tunnel{
		PublicHost: assigned.host,
		PublicPort: assigned.port,
		client:     client,
		listener:   ln,
		done:       make(chan struct{}),
	}

	go t.forwardLoop(cfg.LocalAddr)
	go t.keepaliveLoop()
	return t, nil
}

// Done is closed when the tunnel shuts down.
func (t *Tunnel) Done() <-chan struct{} {
	return t.done
}

// Close tears down the remote listener and SSH connection.
func (t *Tunnel) Close() error {
	var err error
	t.closeOnce.Do(func() {
		close(t.done)
		if t.listener != nil {
			_ = t.listener.Close()
		}
		if t.client != nil {
			err = t.client.Close()
		}
	})
	return err
}

func (t *Tunnel) forwardLoop(localAddr string) {
	defer func() { _ = t.Close() }()
	for {
		remoteConn, err := t.listener.Accept()
		if err != nil {
			return
		}
		go func(rc net.Conn) {
			defer rc.Close()
			localConn, err := net.DialTimeout("tcp", localAddr, 5*time.Second)
			if err != nil {
				return
			}
			defer localConn.Close()
			pipeBidirectional(rc, localConn)
		}(remoteConn)
	}
}

func (t *Tunnel) keepaliveLoop() {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-ticker.C:
			_, _, err := t.client.SendRequest("keepalive@openssh.com", true, nil)
			if err != nil {
				_ = t.Close()
				return
			}
		}
	}
}

func pipeBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

// ParseTCPURL extracts host and port from a tunnel banner line like "tcp://example.link:44003".
func ParseTCPURL(line string) (string, int, bool) {
	m := tcpURLPattern.FindStringSubmatch(line)
	if len(m) != 3 {
		return "", 0, false
	}
	host := strings.Trim(m[1], "[]")
	port, err := strconv.Atoi(m[2])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	return host, port, true
}
