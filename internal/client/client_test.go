package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return sshPub
}

func TestVerifyOrTrustKnownHost(t *testing.T) {
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	key1 := testPubKey(t)
	key2 := testPubKey(t)

	// First connection trusts and saves key.
	trusted, err := VerifyOrTrustKnownHost(kh, "relay.example.com:2222", key1)
	if err != nil || !trusted {
		t.Fatalf("first trust failed: trusted=%v err=%v", trusted, err)
	}

	// Second connection with same key succeeds silently.
	trusted, err = VerifyOrTrustKnownHost(kh, "relay.example.com:2222", key1)
	if err != nil || trusted {
		t.Fatalf("second verify failed: trusted=%v err=%v", trusted, err)
	}

	// Different key for same host must be rejected loudly.
	_, err = VerifyOrTrustKnownHost(kh, "relay.example.com:2222", key2)
	if err == nil || !strings.Contains(err.Error(), "CHANGED") {
		t.Fatalf("expected key change error, got %v", err)
	}
}

func TestBuildHostKeyCallbackPinning(t *testing.T) {
	key1 := testPubKey(t)
	key2 := testPubKey(t)
	fp1 := ssh.FingerprintSHA256(key1)

	cb := BuildHostKeyCallback("relay.example.com:2222", fp1, false, "", nil, nil)
	if err := cb("relay.example.com:2222", nil, key1); err != nil {
		t.Fatalf("expected pinned key to pass: %v", err)
	}
	if err := cb("relay.example.com:2222", nil, key2); err == nil {
		t.Fatal("expected mismatched pinned key to fail")
	}
}

func TestWriteStatusFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	snap := StatusSnapshot{
		Active:         true,
		RelayConnected: true,
		SessionID:      "abc123",
		ROSSH:          "ssh -p 2222 ro_test@relay.example.com",
		RWSSH:          "ssh -p 2222 rw_test@relay.example.com",
		ROCount:        2,
		RWCount:        1,
	}
	if err := WriteStatusFile(path, snap); err != nil {
		t.Fatalf("WriteStatusFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	var got StatusSnapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if got.SessionID != "abc123" || got.ROCount != 2 || got.RWCount != 1 {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
}
