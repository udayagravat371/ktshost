package protocol

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	// ChannelType is the custom SSH channel opened by a termshare host.
	// Guests only ever open standard "session" channels.
	ChannelType = "termshare-host-v1"

	// HostUser is the SSH username used by host clients when registering a session.
	HostUser = "host"

	// Token prefixes identify the permission level of a guest SSH login.
	RWPrefix = "rw_"
	ROPrefix = "ro_"

	// tokenRandomBytes gives 120 bits of entropy (24 base32 characters).
	tokenRandomBytes = 15
	tokenBodyLen     = 24

	// MaxFrameSize limits allocations for a single protocol frame (1 MiB).
	MaxFrameSize = 1 << 20

	// Protocol frame types.
	FrameData   byte = 0x01
	FrameResize byte = 0x02
	FrameMeta   byte = 0x03
	FramePing   byte = 0x04
	FramePong   byte = 0x05
	FrameClose  byte = 0x06
)

// Role represents a guest's access level.
type Role string

const (
	RoleRO Role = "ro"
	RoleRW Role = "rw"
)

// Version is overridden at build time with -ldflags.
var Version = "0.1.0"

var (
	base32Enc       = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	ErrFrameTooBig  = errors.New("protocol frame exceeds maximum size")
	ErrInvalidFrame = errors.New("invalid protocol frame")
)

// MetaMessage carries JSON control messages inside FrameMeta frames.
type MetaMessage struct {
	Type      string `json:"type"`
	Cols      uint16 `json:"cols,omitempty"`
	Rows      uint16 `json:"rows,omitempty"`
	Term      string `json:"term,omitempty"`
	ROOnly    bool   `json:"ro_only,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	RWToken   string `json:"rw_token,omitempty"`
	ROToken   string `json:"ro_token,omitempty"`
	RWSSH     string `json:"rw_ssh,omitempty"`
	ROSSH     string `json:"ro_ssh,omitempty"`
	Role      Role   `json:"role,omitempty"`
	GuestID   string `json:"guest_id,omitempty"`
	GuestAddr string `json:"guest_addr,omitempty"`
	RWCount   int    `json:"rw_count,omitempty"`
	ROCount   int    `json:"ro_count,omitempty"`
	Message   string `json:"message,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// WriteFrame writes a single length-prefixed binary frame.
// Callers must serialize concurrent writes to the same io.Writer.
func WriteFrame(w io.Writer, frameType byte, payload []byte) error {
	if len(payload) > MaxFrameSize {
		return ErrFrameTooBig
	}
	var hdr [5]byte
	hdr[0] = frameType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if len(payload) == 0 {
		_, err := w.Write(hdr[:])
		return err
	}
	// Coalesce small frames into one write to reduce syscall/SSH packet overhead.
	if len(payload) <= 64*1024 {
		buf := make([]byte, 5+len(payload))
		copy(buf[:5], hdr[:])
		copy(buf[5:], payload)
		_, err := w.Write(buf)
		return err
	}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads a single length-prefixed binary frame.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	frameType := hdr[0]
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > MaxFrameSize {
		return 0, nil, ErrFrameTooBig
	}
	if n == 0 {
		return frameType, nil, nil
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return frameType, payload, nil
}

// WriteMeta encodes and writes a JSON control frame.
func WriteMeta(w io.Writer, msg MetaMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return WriteFrame(w, FrameMeta, data)
}

// DecodeMeta decodes a JSON payload from a FrameMeta frame.
func DecodeMeta(payload []byte) (MetaMessage, error) {
	var msg MetaMessage
	if err := json.Unmarshal(payload, &msg); err != nil {
		return MetaMessage{}, err
	}
	return msg, nil
}

// EncodeResize encodes terminal dimensions into a 4-byte payload.
func EncodeResize(cols, rows uint16) []byte {
	var b [4]byte
	binary.BigEndian.PutUint16(b[0:2], cols)
	binary.BigEndian.PutUint16(b[2:4], rows)
	return b[:]
}

// DecodeResize decodes terminal dimensions from a FrameResize payload.
func DecodeResize(payload []byte) (cols, rows uint16, err error) {
	if len(payload) != 4 {
		return 0, 0, ErrInvalidFrame
	}
	return binary.BigEndian.Uint16(payload[0:2]), binary.BigEndian.Uint16(payload[2:4]), nil
}

// GenerateToken creates a cryptographically random guest login token with role prefix.
func GenerateToken(role Role) (string, error) {
	var raw [tokenRandomBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	body := base32Enc.EncodeToString(raw[:])
	switch role {
	case RoleRW:
		return RWPrefix + body, nil
	case RoleRO:
		return ROPrefix + body, nil
	default:
		return "", fmt.Errorf("unknown role %q", role)
	}
}

// GenerateID creates a short cryptographically random identifier for logs and status UI.
func GenerateID(nBytes int) (string, error) {
	raw := make([]byte, nBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32Enc.EncodeToString(raw), nil
}

// ParseToken validates the prefix, length, and alphabet of a candidate guest SSH username.
func ParseToken(user string) (Role, bool) {
	var role Role
	var body string
	switch {
	case strings.HasPrefix(user, RWPrefix):
		role = RoleRW
		body = user[len(RWPrefix):]
	case strings.HasPrefix(user, ROPrefix):
		role = RoleRO
		body = user[len(ROPrefix):]
	default:
		return "", false
	}
	if len(body) != tokenBodyLen {
		return "", false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return "", false
		}
	}
	return role, true
}

// HashToken hashes a token so relays do not retain raw tokens in lookup maps.
func HashToken(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}

// ConstantTimeEqualHash compares two SHA-256 digests in constant time.
func ConstantTimeEqualHash(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// ConstantTimeEqualString compares two strings in constant time.
func ConstantTimeEqualString(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// FormatSSHCommand formats a copy-pasteable OpenSSH command for a guest token.
// OpenSSH user@host syntax takes bare IPv6 literals without square brackets.
func FormatSSHCommand(token, host string, port int) string {
	displayHost := strings.Trim(strings.TrimSpace(host), "[]")
	if port <= 0 || port == 22 {
		return fmt.Sprintf("ssh %s@%s", token, displayHost)
	}
	return fmt.Sprintf("ssh -p %d %s@%s", port, token, displayHost)
}

// NormalizeAddr adds defaultPort when addr does not include a port.
func NormalizeAddr(addr string, defaultPort int) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(defaultPort))
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(defaultPort))
}
