package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/udayagravat371/ktshost/internal/protocol"
)

func startTestServer(t *testing.T, cfg Config) (*Server, string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.PublicHost = "127.0.0.1"
	cfg.HostKeySigner = signer
	cfg.QuietGuestBanner = true
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return srv, ln.Addr().String(), srv.Fingerprint()
}

func dialHost(t *testing.T, addr, fp, token string, key ssh.Signer, roOnly bool) (*ssh.Client, ssh.Channel, protocol.MetaMessage) {
	t.Helper()
	var auth []ssh.AuthMethod
	if key != nil {
		auth = append(auth, ssh.PublicKeys(key))
	}
	if token != "" {
		auth = append(auth, ssh.Password(token))
	}
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: protocol.HostUser,
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if got := ssh.FingerprintSHA256(k); got != fp {
				t.Errorf("unexpected host key fingerprint %s != %s", got, fp)
			}
			return nil
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial host: %v", err)
	}
	ch, reqs, err := client.OpenChannel(protocol.ChannelType, nil)
	if err != nil {
		_ = client.Close()
		t.Fatalf("open host channel: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	if err := protocol.WriteMeta(ch, protocol.MetaMessage{
		Type:   "register",
		Cols:   100,
		Rows:   30,
		ROOnly: roOnly,
	}); err != nil {
		_ = ch.Close()
		_ = client.Close()
		t.Fatalf("write register: %v", err)
	}
	ft, payload, err := protocol.ReadFrame(ch)
	if err != nil || ft != protocol.FrameMeta {
		_ = ch.Close()
		_ = client.Close()
		t.Fatalf("read register response: ft=%d err=%v", ft, err)
	}
	reg, err := protocol.DecodeMeta(payload)
	if err != nil || reg.Type != "registered" {
		_ = ch.Close()
		_ = client.Close()
		t.Fatalf("decode register response: reg=%+v err=%v", reg, err)
	}
	return client, ch, reg
}

func dialGuest(addr, token string) (*ssh.Client, ssh.Channel, error) {
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            token,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		return nil, nil, err
	}
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	go ssh.DiscardRequests(reqs)
	ok, err := ch.SendRequest("shell", true, nil)
	if err != nil || !ok {
		_ = ch.Close()
		_ = client.Close()
		return nil, nil, io.EOF
	}
	return client, ch, nil
}

func readUntilContains(t *testing.T, r io.Reader, want string, timeout time.Duration) string {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		tmp := make([]byte, 4096)
		for {
			n, err := r.Read(tmp)
			if n > 0 {
				mu.Lock()
				buf.Write(tmp[:n])
				found := strings.Contains(buf.String(), want)
				mu.Unlock()
				if found {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		mu.Lock()
		got := buf.String()
		mu.Unlock()
		t.Fatalf("timed out waiting for %q; got %q", want, got)
	}
	mu.Lock()
	defer mu.Unlock()
	return buf.String()
}

func TestRelaySeparateRORWAndReplay(t *testing.T) {
	_, addr, fp := startTestServer(t, Config{HostToken: "super-secret"})
	hostConn, hostCh, reg := dialHost(t, addr, fp, "super-secret", nil, false)
	defer hostConn.Close()
	defer hostCh.Close()

	if !strings.HasPrefix(reg.ROToken, protocol.ROPrefix) {
		t.Fatalf("expected ro_ prefix, got %q", reg.ROToken)
	}
	if !strings.HasPrefix(reg.RWToken, protocol.RWPrefix) {
		t.Fatalf("expected rw_ prefix, got %q", reg.RWToken)
	}
	if !strings.Contains(reg.ROSSH, reg.ROToken) || !strings.Contains(reg.RWSSH, reg.RWToken) {
		t.Fatalf("expected formatted ssh commands, got ro=%q rw=%q", reg.ROSSH, reg.RWSSH)
	}

	// Emit output before guests join to verify rolling replay buffer.
	if err := protocol.WriteFrame(hostCh, protocol.FrameData, []byte("PROMPT$ ")); err != nil {
		t.Fatalf("host write replay data: %v", err)
	}
	time.Sleep(30 * time.Millisecond)

	// Attach RO guest and expect replay + live data, while writes are ignored.
	roClient, roCh, err := dialGuest(addr, reg.ROToken)
	if err != nil {
		t.Fatalf("dial RO guest: %v", err)
	}
	defer roClient.Close()
	defer roCh.Close()
	readUntilContains(t, roCh, "PROMPT$ ", 2*time.Second)

	// Consume guest_joined notification on host.
	ft, payload, err := protocol.ReadFrame(hostCh)
	if err != nil || ft != protocol.FrameMeta {
		t.Fatalf("expected guest_joined meta, got ft=%d err=%v", ft, err)
	}
	meta, _ := protocol.DecodeMeta(payload)
	if meta.Type != "guest_joined" || meta.Role != protocol.RoleRO || meta.ROCount != 1 || meta.RWCount != 0 {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	// Attempt to inject keystrokes as RO guest — must NEVER reach host.
	_, _ = roCh.Write([]byte("EVIL_RO_INPUT\n"))

	// Attach RW guest and send real input — must reach host.
	rwClient, rwCh, err := dialGuest(addr, reg.RWToken)
	if err != nil {
		t.Fatalf("dial RW guest: %v", err)
	}
	defer rwClient.Close()
	defer rwCh.Close()
	readUntilContains(t, rwCh, "PROMPT$ ", 2*time.Second)

	// Consume RW guest_joined.
	ft, payload, err = protocol.ReadFrame(hostCh)
	if err != nil || ft != protocol.FrameMeta {
		t.Fatalf("expected RW guest_joined meta, got ft=%d err=%v", ft, err)
	}
	meta, _ = protocol.DecodeMeta(payload)
	if meta.Type != "guest_joined" || meta.Role != protocol.RoleRW || meta.ROCount != 1 || meta.RWCount != 1 {
		t.Fatalf("unexpected RW meta: %+v", meta)
	}

	if _, err := rwCh.Write([]byte("HELLO_RW\n")); err != nil {
		t.Fatalf("rw guest write: %v", err)
	}

	// Read host data frame: must be HELLO_RW, never EVIL_RO_INPUT.
	var received strings.Builder
	for !strings.Contains(received.String(), "HELLO_RW\n") {
		ft, payload, err = protocol.ReadFrame(hostCh)
		if err != nil {
			t.Fatalf("host read: %v", err)
		}
		if ft == protocol.FrameData {
			received.Write(payload)
		}
	}
	if strings.Contains(received.String(), "EVIL_RO_INPUT") {
		t.Fatalf("RO guest input leaked to host: %q", received.String())
	}

	// Broadcast live output and ensure both guests receive it.
	if err := protocol.WriteFrame(hostCh, protocol.FrameData, []byte("WORLD_LIVE\n")); err != nil {
		t.Fatalf("host broadcast: %v", err)
	}
	readUntilContains(t, roCh, "WORLD_LIVE", 2*time.Second)
	readUntilContains(t, rwCh, "WORLD_LIVE", 2*time.Second)
}

func TestRelayAuthRejectsInvalidTokensAndWrongHostToken(t *testing.T) {
	_, addr, _ := startTestServer(t, Config{HostToken: "right-token", MaxAuthFailuresPerIP: 20})

	// Wrong host password must fail.
	_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            protocol.HostUser,
		Auth:            []ssh.AuthMethod{ssh.Password("wrong-token")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err == nil {
		t.Fatal("expected wrong host token to be rejected")
	}

	// Invalid guest token must fail.
	if _, _, err := dialGuest(addr, "ro_aaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Fatal("expected unknown RO token to be rejected")
	}

	// Malformed username must fail.
	if _, _, err := dialGuest(addr, "root"); err == nil {
		t.Fatal("expected arbitrary username to be rejected")
	}
}

func TestRelayROOnlyDisablesRWToken(t *testing.T) {
	_, addr, fp := startTestServer(t, Config{})
	hostConn, hostCh, reg := dialHost(t, addr, fp, "", nil, true)
	defer hostConn.Close()
	defer hostCh.Close()

	if reg.RWToken != "" || reg.RWSSH != "" {
		t.Fatalf("expected no RW token in ro-only mode, got %+v", reg)
	}
	if _, _, err := dialGuest(addr, reg.ROToken); err != nil {
		t.Fatalf("expected RO guest to connect: %v", err)
	}
}

func TestRelayBlocksPortForwardingAndExec(t *testing.T) {
	_, addr, fp := startTestServer(t, Config{})
	hostConn, hostCh, reg := dialHost(t, addr, fp, "", nil, false)
	defer hostConn.Close()
	defer hostCh.Close()

	guestConn, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            reg.RWToken,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial guest: %v", err)
	}
	defer guestConn.Close()

	// exec request and secondary forwarding channels on session connection must be rejected.
	sessCh, reqs, err := guestConn.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	defer sessCh.Close()
	go ssh.DiscardRequests(reqs)
	ok, err := sessCh.SendRequest("exec", true, ssh.Marshal(struct{ Cmd string }{Cmd: "id"}))
	if err != nil {
		t.Fatalf("send exec: %v", err)
	}
	if ok {
		t.Fatal("expected exec request to be rejected on relay")
	}
	if ch, _, err := guestConn.OpenChannel("direct-tcpip", []byte{}); err == nil {
		_ = ch.Close()
		t.Fatal("expected direct-tcpip forwarding to be rejected")
	}
	if ch, _, err := guestConn.OpenChannel(protocol.ChannelType, nil); err == nil {
		_ = ch.Close()
		t.Fatal("expected guest opening host channel to be rejected")
	}

	// Opening direct-tcpip or host channel as the very first channel must also be rejected.
	for _, chType := range []string{"direct-tcpip", protocol.ChannelType} {
		c2, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User:            reg.RWToken,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         3 * time.Second,
		})
		if err != nil {
			t.Fatalf("dial guest for %s: %v", chType, err)
		}
		if ch, _, err := c2.OpenChannel(chType, nil); err == nil {
			_ = ch.Close()
			_ = c2.Close()
			t.Fatalf("expected initial %s channel to be rejected", chType)
		}
		_ = c2.Close()
	}
}

func TestRelayHostClosesDisconnectsGuestsAndInvalidatesTokens(t *testing.T) {
	srv, addr, fp := startTestServer(t, Config{})
	hostConn, hostCh, reg := dialHost(t, addr, fp, "", nil, false)

	roClient, roCh, err := dialGuest(addr, reg.ROToken)
	if err != nil {
		t.Fatalf("dial RO: %v", err)
	}
	defer roClient.Close()
	defer roCh.Close()

	// Close host session.
	_ = protocol.WriteFrame(hostCh, protocol.FrameClose, []byte("bye"))
	_ = hostCh.Close()
	_ = hostConn.Close()

	// Guest channel should hit EOF promptly.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, roCh)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("guest channel did not close after host disconnected")
	}

	if srv.ActiveSessions() != 0 {
		t.Fatalf("expected 0 active sessions, got %d", srv.ActiveSessions())
	}
	if _, _, err := dialGuest(addr, reg.ROToken); err == nil {
		t.Fatal("expected expired token to be rejected after session close")
	}
}

func TestRingBufferWraparound(t *testing.T) {
	r := newRingBuffer(5)
	r.Write([]byte("abc"))
	if got := string(r.Bytes()); got != "abc" {
		t.Fatalf("got %q, want abc", got)
	}
	r.Write([]byte("def"))
	if got := string(r.Bytes()); got != "bcdef" {
		t.Fatalf("got %q, want bcdef", got)
	}
	r.Write([]byte("0123456789"))
	if got := string(r.Bytes()); got != "56789" {
		t.Fatalf("got %q, want 56789", got)
	}
}
