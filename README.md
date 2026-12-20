# termshare

Self-hosted, single-binary **tmate-style terminal sharing over native SSH**.
Guests connect with standard `ssh` (Linux, macOS, Windows OpenSSH, Termux, PuTTY) — no browser UI, no third-party relay, and separate **read-only (`ro_`)** and **read-write (`rw_`)** tokens per session.

---

## Quick Start: `apt install ktsssh` + `kts`

### Install via APT (Ubuntu / Debian)
1. Enable **Settings → Pages → Deploy from a branch → `gh-pages` / `(root)`** once on GitHub.
2. On any Ubuntu/Debian server (or bake this line into your KTS Host OS template so users only type `apt install ktsssh`):

```bash
echo "deb [trusted=yes] https://udayagravat371.github.io/ktshost/ stable main" | sudo tee /etc/apt/sources.list.d/ktsssh.list
sudo apt update && sudo apt install -y ktsssh
```

*(For GPG-signed APT verification without `[trusted=yes]`, add `GPG_PRIVATE_KEY` (and optional `GPG_PASSPHRASE`) as GitHub Actions secrets; the release workflow automatically signs `Release` into `InRelease`/`Release.gpg` and publishes `ktsssh.gpg`.)*

You can also install via Go or download the `.deb` directly from Releases:

```bash
go install github.com/udayagravat371/ktshost/cmd/termshare@latest
```

```bash
curl -fsSL https://github.com/udayagravat371/ktshost/releases/latest/download/ktsssh_0.4.0_amd64.deb -o /tmp/ktsssh.deb
sudo apt install -y /tmp/ktsssh.deb
```

For submitting `ktsssh` to official Debian/Ubuntu repositories, see [docs/DEBIAN_SUBMISSION.md](docs/DEBIAN_SUBMISSION.md).

### Run it
Just type:

```bash
kts
```

`kts` (and `ktsssh`) runs `termshare host` automatically (prefers `bash` over bare `/bin/sh` when available) and prints copy-pasteable `ro_` and `rw_` `ssh` commands with zero VPS setup.

---

## Zero-VPS Mode (`termshare host`)

Need an instant `tmate`-like `ssh` command **without** running a relay VPS?

```bash
termshare host
```

This runs an embedded SSH server in the same process and opens a free reverse TCP tunnel via `free.pinggy.io:443` (pure Go, no OpenSSH binary required). It prints separate `ro_` and `rw_` commands that work from anywhere — even behind Docker/NAT.

- End-to-end encrypted by `termshare`'s own Ed25519 host key and 120-bit tokens (the tunnel only sees opaque SSH bytes).
- Free Pinggy tunnels expire after ~60 minutes and assign a new port each run.
- Options: `--ro-only`, `-- <command>`, `--tunnel none --public-host 192.168.1.10 --listen :2222` (for LAN/Tailscale/custom forwarders), `--tunnel-addr`, `--tunnel-user`, `--status-file`, `--json`.

---

## Build

Requires Go 1.26+ (cross-compiles to a single static binary with `CGO_ENABLED=0`).

```bash
cd termshare
go build -o termshare ./cmd/termshare
```

Or build release binaries for Linux, macOS, and Windows:

```bash
make build-all
```

---

## 1. Host the Relay Server

Run on a VPS with a public IP or domain (e.g. `relay.ktshost.com`):

```bash
./termshare server \
  --listen :2222 \
  --public-host relay.ktshost.com \
  --public-port 2222 \
  --host-key /var/lib/termshare/host_ed25519 \
  --host-token "REPLACE_WITH_LONG_RANDOM_SECRET"
```

On startup it creates an Ed25519 host key (`0600`) if missing and prints its fingerprint:

```text
[termshare-server] listening on [::]:2222 (public relay.ktshost.com:2222, fingerprint SHA256:...)
```

Save that `SHA256:...` fingerprint so hosts can pin it with `--fingerprint`.

### Host Authentication Options

- `--host-token SECRET` (or env `TERMSHARE_HOST_TOKEN`): shared secret required to *create* sessions. Guests still join passwordlessly using their `ro_` / `rw_` token.
- `--authorized-keys /path/to/authorized_keys` (or env `TERMSHARE_AUTHORIZED_KEYS`): allow session creation only with listed SSH public keys.
- If neither flag is set, any host can open a session (useful for private LAN/VPN relays; prints a warning on startup).

### Deployment Templates

Ready-to-use files are included in [deploy/](deploy/):
- [deploy/Dockerfile](deploy/Dockerfile) — non-root static Alpine image
- [deploy/docker-compose.yml](deploy/docker-compose.yml) — Compose deployment with persistent host key volume
- [deploy/termshare-server.service](deploy/termshare-server.service) — hardened systemd unit

---

## 2. Share a Terminal Session

```bash
./termshare \
  --relay relay.ktshost.com:2222 \
  --host-token "REPLACE_WITH_LONG_RANDOM_SECRET" \
  --fingerprint "SHA256:YOUR_RELAY_FINGERPRINT"
```

You get two separate SSH commands:

```text
────────────────────────────────────────────────────────
termshare session k7x2m9p4ab
  Read-Only : ssh -p 2222 ro_...@relay.ktshost.com
  Read-Write: ssh -p 2222 rw_...@relay.ktshost.com
  Relay Key : SHA256:...
  Tip       : type 'exit' or press Ctrl-D to end sharing
────────────────────────────────────────────────────────
```

Useful host flags:
- `--ro-only`: only create a read-only token (disables all remote keystrokes on both relay and host).
- `-- <command> [args...]`: share a specific program instead of `$SHELL` (e.g., `-- tmux new -A -s support` or `-- htop`).
- `--identity ~/.ssh/id_ed25519`: authenticate as host with an SSH key instead of `--host-token`.
- `--notify title|stderr|none`: how join/leave notices appear (`title` uses OSC 0 so full-screen TUIs like `vim`/`htop`/`termui` are never scrambled).
- Environment variables exported inside the shared shell:
  - `TERMSHARE=1`
  - `TERMSHARE_SESSION_ID`
  - `TERMSHARE_RO_SSH`
  - `TERMSHARE_RW_SSH` (omitted with `--ro-only`)

Guests can detach without ending the host session using standard OpenSSH escape: **`Enter` `~` `.`**

---

## 3. Wire It into `termui`

`termshare` provides two machine-readable hooks so `termui` can display live share commands and viewer counts without scraping terminal output:

### Option A: Status File (`--status-file`)

```bash
termshare --relay relay.ktshost.com:2222 --status-file /run/user/$(id -u)/termshare.json
```

Updated atomically (`0600`) whenever the session starts, a guest joins/leaves, the relay disconnects, or the session closes:

```json
{
  "active": true,
  "relay_connected": true,
  "relay_addr": "relay.ktshost.com:2222",
  "fingerprint": "SHA256:...",
  "session_id": "k7x2m9p4ab",
  "ro_token": "ro_...",
  "rw_token": "rw_...",
  "ro_ssh": "ssh -p 2222 ro_...@relay.ktshost.com",
  "rw_ssh": "ssh -p 2222 rw_...@relay.ktshost.com",
  "ro_only": false,
  "ro_count": 1,
  "rw_count": 0,
  "updated_at": "2026-12-20T10:45:00Z"
}
```

### Option B: JSON Events (`--json`)

Run `termshare` with `--json` to receive newline-delimited JSON events on **stderr** while keeping **stdout** strictly as the clean PTY stream:

- `{"event":"registered","session_id":"...","ro_ssh":"...","rw_ssh":"..."}`
- `{"event":"guest_joined","role":"ro","ro_count":1,"rw_count":0,...}`
- `{"event":"guest_left","role":"ro","ro_count":0,"rw_count":0,...}`
- `{"event":"relay_disconnected","session_id":"..."}`
- `{"event":"closed","session_id":"..."}`

Default flags can also be supplied via env vars: `TERMSHARE_RELAY`, `TERMSHARE_HOST_TOKEN`, `TERMSHARE_IDENTITY`, `TERMSHARE_FINGERPRINT`.

---

## Security Notes

- **Zero shell execution on the relay**: the relay only routes bytes in memory; `exec`, `subsystem`, `direct-tcpip`, and X11 requests are rejected.
- **Separate cryptographically random tokens**: 120-bit `ro_` and `rw_` tokens generated via `crypto/rand`, stored on the relay only as SHA-256 hashes and compared in constant time.
- **Strict read-only enforcement**: keystrokes from `ro_` logins are discarded on the relay and additionally ignored on the host when `--ro-only` is set.
- **Host key verification**: pins `--fingerprint`, or falls back to TOFU (`~/.termshare/known_hosts`) that refuses connections if a relay's host key ever changes.
- **Abuse limits**: per-IP auth failure throttling, per-IP concurrent connection caps, max sessions, max guests per session, optional `--max-duration`, and non-blocking guest fan-out so slow viewers cannot lag the host.
- **Note on OS support**: `termshare server` runs on Linux, macOS, and Windows. `termshare share` requires a Unix PTY (Linux, macOS, WSL).

---

## Run Tests

```bash
go test -race -v ./...
```

## License

MIT — see [LICENSE](LICENSE).
