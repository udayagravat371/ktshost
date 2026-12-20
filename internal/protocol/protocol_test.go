package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestGenerateAndParseToken(t *testing.T) {
	rw, err := GenerateToken(RoleRW)
	if err != nil {
		t.Fatalf("GenerateToken RW: %v", err)
	}
	role, ok := ParseToken(rw)
	if !ok || role != RoleRW {
		t.Fatalf("ParseToken(%q) = (%q, %v), want (rw, true)", rw, role, ok)
	}

	ro, err := GenerateToken(RoleRO)
	if err != nil {
		t.Fatalf("GenerateToken RO: %v", err)
	}
	role, ok = ParseToken(ro)
	if !ok || role != RoleRO {
		t.Fatalf("ParseToken(%q) = (%q, %v), want (ro, true)", ro, role, ok)
	}

	for _, bad := range []string{"", "host", "root", "ro_short", "rw_UPPERCASE12345678901234", "xx_" + rw[3:], "ro_" + rw[3:len(rw)-1] + "1"} {
		if _, ok := ParseToken(bad); ok {
			t.Fatalf("ParseToken(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestFrameRoundTripAndSizeLimit(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameData, []byte("hello world")); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if ft != FrameData || string(payload) != "hello world" {
		t.Fatalf("got (%d, %q)", ft, payload)
	}

	var oversized [5]byte
	oversized[0] = FrameData
	binary.BigEndian.PutUint32(oversized[1:5], MaxFrameSize+1)
	if _, _, err := ReadFrame(bytes.NewReader(oversized[:])); !errors.Is(err, ErrFrameTooBig) {
		t.Fatalf("expected ErrFrameTooBig, got %v", err)
	}
}

func TestFormatSSHCommand(t *testing.T) {
	if got := FormatSSHCommand("ro_abc", "relay.example.com", 22); got != "ssh ro_abc@relay.example.com" {
		t.Fatalf("port 22 got %q", got)
	}
	if got := FormatSSHCommand("rw_abc", "relay.example.com", 2222); got != "ssh -p 2222 rw_abc@relay.example.com" {
		t.Fatalf("port 2222 got %q", got)
	}
	if got := FormatSSHCommand("ro_abc", "2001:db8::1", 2222); got != "ssh -p 2222 ro_abc@2001:db8::1" {
		t.Fatalf("ipv6 got %q", got)
	}
	if got := FormatSSHCommand("ro_abc", "[2001:db8::1]", 2222); got != "ssh -p 2222 ro_abc@2001:db8::1" {
		t.Fatalf("bracketed ipv6 got %q", got)
	}
}
