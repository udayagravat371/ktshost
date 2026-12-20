package client

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/udayagravat371/ktshost/internal/protocol"
)

const (
	defaultRelayPort      = 2222
	defaultKeepalive      = 20 * time.Second
	defaultDialTimeout    = 15 * time.Second
	defaultRelayQueueSize = 256
)

// Config configures a termshare host session.
type Config struct {
	RelayAddr      string
	HostToken      string
	IdentityFile   string
	Fingerprint    string
	Insecure       bool
	KnownHostsPath string
	ROOnly         bool
	StatusFile     string
	JSONEvents     bool
	Quiet          bool
	Notify         string // auto | title | stderr | none
	Command        []string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	DisableRaw     bool
}

// StatusSnapshot is written atomically to StatusFile for external integrations such as termui.
type StatusSnapshot struct {
	Active         bool   `json:"active"`
	RelayConnected bool   `json:"relay_connected"`
	RelayAddr      string `json:"relay_addr"`
	Fingerprint    string `json:"fingerprint"`
	SessionID      string `json:"session_id"`
	ROToken        string `json:"ro_token,omitempty"`
	RWToken        string `json:"rw_token,omitempty"`
	ROSSH          string `json:"ro_ssh,omitempty"`
	RWSSH          string `json:"rw_ssh,omitempty"`
	ROOnly         bool   `json:"ro_only"`
	ROCount        int    `json:"ro_count"`
	RWCount        int    `json:"rw_count"`
	ExpiresAt      string `json:"expires_at,omitempty"`
	UpdatedAt      string `json:"updated_at"`
}

// Event is emitted as newline-delimited JSON on stderr when JSONEvents is enabled.
type Event struct {
	Event     string        `json:"event"`
	SessionID string        `json:"session_id,omitempty"`
	ROToken   string        `json:"ro_token,omitempty"`
	RWToken   string        `json:"rw_token,omitempty"`
	ROSSH     string        `json:"ro_ssh,omitempty"`
	RWSSH     string        `json:"rw_ssh,omitempty"`
	Role      protocol.Role `json:"role,omitempty"`
	GuestID   string        `json:"guest_id,omitempty"`
	GuestAddr string        `json:"guest_addr,omitempty"`
	ROCount   int           `json:"ro_count,omitempty"`
	RWCount   int           `json:"rw_count,omitempty"`
	Message   string        `json:"message,omitempty"`
}

// Run connects to the relay, registers a session, launches the PTY command, and relays I/O.
func Run(cfg Config) error {
	if cfg.Stdin == nil {
		cfg.Stdin = os.Stdin
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.Notify == "" {
		cfg.Notify = "auto"
	}

	relayAddr := protocol.NormalizeAddr(cfg.RelayAddr, defaultRelayPort)
	if cfg.KnownHostsPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cfg.KnownHostsPath = filepath.Join(home, ".termshare", "known_hosts")
		}
	}

	var authMethods []ssh.AuthMethod
	if cfg.IdentityFile != "" {
		signer, err := loadPrivateKey(cfg.IdentityFile)
		if err != nil {
			return fmt.Errorf("load identity %s: %w", cfg.IdentityFile, err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if cfg.HostToken != "" {
		authMethods = append(authMethods, ssh.Password(cfg.HostToken))
	}

	var peerFingerprint string
	hostKeyCB := BuildHostKeyCallback(relayAddr, cfg.Fingerprint, cfg.Insecure, cfg.KnownHostsPath, func(fp string) {
		peerFingerprint = fp
	}, func(msg string) {
		if !cfg.Quiet && !cfg.JSONEvents {
			fmt.Fprintln(cfg.Stderr, msg)
		}
	})

	sshCfg := &ssh.ClientConfig{
		User:            protocol.HostUser,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
		Timeout:         defaultDialTimeout,
	}

	sshConn, err := ssh.Dial("tcp", relayAddr, sshCfg)
	if err != nil {
		return fmt.Errorf("connect to relay %s: %w", relayAddr, err)
	}
	defer sshConn.Close()

	hostCh, hostReqs, err := sshConn.OpenChannel(protocol.ChannelType, nil)
	if err != nil {
		return fmt.Errorf("open relay channel: %w", err)
	}
	go ssh.DiscardRequests(hostReqs)
	defer hostCh.Close()

	stdinFile, stdinIsFile := cfg.Stdin.(*os.File)
	stdinIsTTY := stdinIsFile && term.IsTerminal(int(stdinFile.Fd()))

	cols, rows := 80, 24
	if stdinIsTTY {
		if w, h, err := term.GetSize(int(stdinFile.Fd())); err == nil && w > 0 && h > 0 {
			cols, rows = w, h
		}
	}

	var writeMu sync.Mutex
	writeFrame := func(ft byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return protocol.WriteFrame(hostCh, ft, payload)
	}
	writeMeta := func(msg protocol.MetaMessage) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return protocol.WriteMeta(hostCh, msg)
	}

	if err := writeMeta(protocol.MetaMessage{
		Type:   "register",
		Cols:   uint16(cols),
		Rows:   uint16(rows),
		Term:   os.Getenv("TERM"),
		ROOnly: cfg.ROOnly,
	}); err != nil {
		return fmt.Errorf("register session: %w", err)
	}

	ft, payload, err := protocol.ReadFrame(hostCh)
	if err != nil {
		return fmt.Errorf("read registration response: %w", err)
	}
	if ft != protocol.FrameMeta {
		return fmt.Errorf("unexpected registration frame type 0x%02x", ft)
	}
	reg, err := protocol.DecodeMeta(payload)
	if err != nil {
		return fmt.Errorf("decode registration response: %w", err)
	}
	if reg.Type == "error" {
		return fmt.Errorf("relay rejected session: %s", reg.Message)
	}
	if reg.Type != "registered" {
		return fmt.Errorf("unexpected registration message %q", reg.Type)
	}

	stdoutFile, stdoutIsFile := cfg.Stdout.(*os.File)
	stdoutIsTTY := stdoutIsFile && term.IsTerminal(int(stdoutFile.Fd()))
	notifyMode := cfg.Notify
	if notifyMode == "auto" {
		if cfg.JSONEvents {
			notifyMode = "none"
		} else if stdoutIsTTY {
			notifyMode = "title"
		} else {
			notifyMode = "stderr"
		}
	}

	status := StatusSnapshot{
		Active:         true,
		RelayConnected: true,
		RelayAddr:      relayAddr,
		Fingerprint:    peerFingerprint,
		SessionID:      reg.SessionID,
		ROToken:        reg.ROToken,
		RWToken:        reg.RWToken,
		ROSSH:          reg.ROSSH,
		RWSSH:          reg.RWSSH,
		ROOnly:         cfg.ROOnly,
		ExpiresAt:      reg.ExpiresAt,
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	var statusMu sync.Mutex
	flushStatus := func() {
		if cfg.StatusFile == "" {
			return
		}
		statusMu.Lock()
		status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		snap := status
		statusMu.Unlock()
		_ = WriteStatusFile(cfg.StatusFile, snap)
	}
	emitEvent := func(ev Event) {
		if !cfg.JSONEvents {
			return
		}
		statusMu.Lock()
		defer statusMu.Unlock()
		data, err := json.Marshal(ev)
		if err == nil {
			_, _ = fmt.Fprintf(cfg.Stderr, "%s\n", data)
		}
	}

	flushStatus()
	if cfg.JSONEvents {
		emitEvent(Event{
			Event:     "registered",
			SessionID: reg.SessionID,
			ROToken:   reg.ROToken,
			RWToken:   reg.RWToken,
			ROSSH:     reg.ROSSH,
			RWSSH:     reg.RWSSH,
		})
	} else if !cfg.Quiet {
		printBanner(cfg.Stderr, reg, peerFingerprint, cfg.ROOnly)
	}

	cmdArgs := resolveCommand(cfg.Command)
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	env := append([]string{}, os.Environ()...)
	env = append(env,
		"TERMSHARE=1",
		"TERMSHARE_SESSION_ID="+reg.SessionID,
		"TERMSHARE_RO_SSH="+reg.ROSSH,
	)
	if reg.RWSSH != "" {
		env = append(env, "TERMSHARE_RW_SSH="+reg.RWSSH)
	}
	cmd.Env = env

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Rows: uint16(rows),
		Cols: uint16(cols),
	})
	if err != nil {
		return fmt.Errorf("start pty (%s): %w", cmdArgs[0], err)
	}
	defer ptmx.Close()

	var oldState *term.State
	if stdinIsTTY && !cfg.DisableRaw {
		if st, err := term.MakeRaw(int(stdinFile.Fd())); err == nil {
			oldState = st
			defer func() {
				if oldState != nil {
					_ = term.Restore(int(stdinFile.Fd()), oldState)
				}
			}()
		}
	}

	var relayUp atomic.Bool
	relayUp.Store(true)
	var stdoutMu sync.Mutex
	writeStdout := func(p []byte) {
		stdoutMu.Lock()
		_, _ = cfg.Stdout.Write(p)
		stdoutMu.Unlock()
	}
	done := make(chan struct{})
	var doneOnce sync.Once
	closeDone := func() { doneOnce.Do(func() { close(done) }) }

	// Async outbound PTY output queue so relay latency never stalls the local terminal.
	relayOut := make(chan []byte, defaultRelayQueueSize)
	go func() {
		for {
			select {
			case <-done:
				return
			case chunk := <-relayOut:
				if !relayUp.Load() {
					return
				}
				if err := writeFrame(protocol.FrameData, chunk); err != nil {
					relayUp.Store(false)
					_ = hostCh.Close()
					return
				}
			}
		}
	}()

	// Keepalive pings detect dead relay connections promptly.
	go func() {
		ticker := time.NewTicker(defaultKeepalive)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if !relayUp.Load() {
					return
				}
				if err := writeFrame(protocol.FramePing, nil); err != nil {
					relayUp.Store(false)
					_ = hostCh.Close()
					return
				}
			}
		}
	}()

	// Forward terminal resize events to both local PTY and relay.
	sigWinch := make(chan os.Signal, 2)
	notifyResizeSignals(sigWinch)
	defer signal.Stop(sigWinch)
	if stdinIsTTY {
		go func() {
			for {
				select {
				case <-done:
					return
				case <-sigWinch:
					w, h, err := term.GetSize(int(stdinFile.Fd()))
					if err != nil || w <= 0 || h <= 0 {
						continue
					}
					_ = pty.Setsize(ptmx, &pty.Winsize{Cols: uint16(w), Rows: uint16(h)})
					if relayUp.Load() {
						_ = writeFrame(protocol.FrameResize, protocol.EncodeResize(uint16(w), uint16(h)))
					}
				}
			}
		}()
	}

	// Handle external termination signals cleanly.
	sigTerm := make(chan os.Signal, 1)
	notifyTerminateSignals(sigTerm)
	defer signal.Stop(sigTerm)
	go func() {
		select {
		case <-done:
		case <-sigTerm:
			if relayUp.Load() {
				_ = writeFrame(protocol.FrameClose, []byte("terminated"))
			}
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		}
	}()

	// Relay -> local PTY (RW guest keystrokes + control messages).
	go func() {
		defer func() {
			if relayUp.Swap(false) {
				statusMu.Lock()
				status.RelayConnected = false
				statusMu.Unlock()
				flushStatus()
				emitEvent(Event{Event: "relay_disconnected", SessionID: reg.SessionID})
				if notifyMode == "title" {
					writeStdout([]byte("\x1b]0;termshare [disconnected]\x07"))
				} else if notifyMode == "stderr" {
					_, _ = fmt.Fprintln(cfg.Stderr, "[termshare] relay disconnected (local shell still running)")
				}
			}
		}()

		for {
			ft, payload, err := protocol.ReadFrame(hostCh)
			if err != nil {
				return
			}
			switch ft {
			case protocol.FrameData:
				if !cfg.ROOnly && len(payload) > 0 {
					_, _ = ptmx.Write(payload)
				}
			case protocol.FramePing:
				_ = writeFrame(protocol.FramePong, payload)
			case protocol.FramePong:
				// Keepalive acknowledged.
			case protocol.FrameMeta:
				msg, err := protocol.DecodeMeta(payload)
				if err != nil {
					continue
				}
				switch msg.Type {
				case "guest_joined", "guest_left":
					statusMu.Lock()
					status.ROCount = msg.ROCount
					status.RWCount = msg.RWCount
					statusMu.Unlock()
					flushStatus()
					emitEvent(Event{
						Event:     msg.Type,
						SessionID: reg.SessionID,
						Role:      msg.Role,
						GuestID:   msg.GuestID,
						GuestAddr: msg.GuestAddr,
						ROCount:   msg.ROCount,
						RWCount:   msg.RWCount,
					})
					switch notifyMode {
					case "title":
						writeStdout([]byte(fmt.Sprintf("\x1b]0;termshare [ro:%d rw:%d]\x07", msg.ROCount, msg.RWCount)))
					case "stderr":
						action := "joined"
						if msg.Type == "guest_left" {
							action = "left"
						}
						_, _ = fmt.Fprintf(cfg.Stderr, "[termshare] %s guest %s (ro:%d rw:%d)\r\n", msg.Role, action, msg.ROCount, msg.RWCount)
					}
				}
			case protocol.FrameClose:
				return
			}
		}
	}()

	// Local stdin -> local PTY.
	go func() {
		_, _ = io.Copy(ptmx, cfg.Stdin)
	}()

	// Local PTY -> local stdout + async relay broadcast.
	stdoutDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				writeStdout(chunk)
				if relayUp.Load() {
					cp := make([]byte, n)
					copy(cp, chunk)
					select {
					case relayOut <- cp:
					default:
						// Relay queue full: mark disconnected rather than blocking local terminal.
						relayUp.Store(false)
						_ = hostCh.Close()
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = ptmx.Close()
	<-stdoutDone
	if relayUp.Load() {
		_ = writeFrame(protocol.FrameClose, []byte("host exited"))
	}
	closeDone()

	statusMu.Lock()
	status.Active = false
	status.RelayConnected = false
	status.ROCount = 0
	status.RWCount = 0
	statusMu.Unlock()
	flushStatus()
	emitEvent(Event{Event: "closed", SessionID: reg.SessionID})

	if oldState != nil {
		_ = term.Restore(int(stdinFile.Fd()), oldState)
		oldState = nil
	}
	if !cfg.Quiet && !cfg.JSONEvents {
		_, _ = fmt.Fprintln(cfg.Stderr, "[termshare] session closed")
	}

	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			return nil
		}
		return waitErr
	}
	return nil
}

// BuildHostKeyCallback enforces pinned fingerprint, insecure bypass, or TOFU known_hosts verification.
func BuildHostKeyCallback(addr, fingerprint string, insecure bool, knownHostsPath string, onSeen func(string), onNotice func(string)) ssh.HostKeyCallback {
	expectedFP := strings.TrimSpace(fingerprint)
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		gotFP := ssh.FingerprintSHA256(key)
		if onSeen != nil {
			onSeen(gotFP)
		}
		if expectedFP != "" {
			if gotFP != expectedFP {
				return fmt.Errorf("relay host key mismatch: expected %s, got %s", expectedFP, gotFP)
			}
			return nil
		}
		if insecure {
			if onNotice != nil {
				onNotice(fmt.Sprintf("[termshare] warning: skipping host key verification (%s)", gotFP))
			}
			return nil
		}
		if knownHostsPath == "" {
			return fmt.Errorf("cannot verify relay host key without --fingerprint or known_hosts path")
		}
		hostID := addr
		if hostID == "" {
			hostID = hostname
		}
		trusted, err := VerifyOrTrustKnownHost(knownHostsPath, hostID, key)
		if err != nil {
			return err
		}
		if trusted && onNotice != nil {
			onNotice(fmt.Sprintf("[termshare] trusted new relay host key %s (%s)", gotFP, hostID))
		}
		return nil
	}
}

// VerifyOrTrustKnownHost checks hostID against knownHostsPath (TOFU on first connection).
// Returns (true, nil) when a new host entry was saved.
func VerifyOrTrustKnownHost(path, hostID string, key ssh.PublicKey) (bool, error) {
	keyType := key.Type()
	encoded := base64.StdEncoding.EncodeToString(key.Marshal())

	if data, err := os.ReadFile(path); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for lineNo := 1; scanner.Scan(); lineNo++ {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			if fields[0] != hostID {
				continue
			}
			if fields[1] == keyType && fields[2] == encoded {
				return false, nil
			}
			return false, fmt.Errorf(
				"relay host key CHANGED for %s (line %d of %s); refusing to connect (got %s)",
				hostID, lineNo, path, ssh.FingerprintSHA256(key),
			)
		}
		if err := scanner.Err(); err != nil {
			return false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "%s %s %s\n", hostID, keyType, encoded); err != nil {
		return false, err
	}
	return true, nil
}

// WriteStatusFile writes snap atomically with mode 0600 so termui can safely poll or watch it.
func WriteStatusFile(path string, snap StatusSnapshot) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func resolveCommand(custom []string) []string {
	if len(custom) > 0 {
		return custom
	}
	sh := strings.TrimSpace(os.Getenv("SHELL"))
	// Prefer bash over bare /bin/sh when available so users get history, colors, and tab completion.
	if sh == "" || filepath.Base(sh) == "sh" {
		if bash, err := exec.LookPath("bash"); err == nil {
			return []string{bash}
		}
	}
	if sh != "" {
		return []string{sh}
	}
	return []string{"/bin/sh"}
}

func loadPrivateKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

func printBanner(w io.Writer, reg protocol.MetaMessage, fp string, roOnly bool) {
	fmt.Fprintln(w, "────────────────────────────────────────────────────────")
	fmt.Fprintf(w, "termshare session %s\n", reg.SessionID)
	fmt.Fprintf(w, "  Read-Only : %s\n", reg.ROSSH)
	if !roOnly && reg.RWSSH != "" {
		fmt.Fprintf(w, "  Read-Write: %s\n", reg.RWSSH)
	}
	if fp != "" {
		fmt.Fprintf(w, "  Relay Key : %s\n", fp)
	}
	fmt.Fprintln(w, "  Tip       : type 'exit' or press Ctrl-D to end sharing")
	fmt.Fprintln(w, "────────────────────────────────────────────────────────")
}
