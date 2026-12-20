#!/usr/bin/env bash
set -euo pipefail

# termshare installer & runner
# Usage:
#   ./install.sh host   [--github OWNER/REPO] [--version TAG] [--prefix DIR] [--url BASE_URL] [--run] [-- host flags...]
#   ./install.sh client [--github OWNER/REPO] [--version TAG] [--relay host:port] [--token SECRET] [--fingerprint SHA256:...] [--prefix DIR] [--url BASE_URL] [--run]
#   ./install.sh server --public-host HOST [--github OWNER/REPO] [--version TAG] [--port 2222] [--public-port PORT] [--token SECRET] [--url BASE_URL]
#   ./install.sh run [-- extra termshare flags...]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
MODE="${1:-client}"
if [[ "$MODE" == "host" || "$MODE" == "client" || "$MODE" == "server" || "$MODE" == "run" ]]; then
  shift || true
else
  MODE="client"
fi

RELAY="${TERMSHARE_RELAY:-}"
TOKEN="${TERMSHARE_HOST_TOKEN:-}"
FINGERPRINT="${TERMSHARE_FINGERPRINT:-}"
PUBLIC_HOST="${TERMSHARE_PUBLIC_HOST:-}"
PORT="2222"
PUBLIC_PORT=""
BASE_URL="${TERMSHARE_DOWNLOAD_URL:-}"
GITHUB_REPO="${TERMSHARE_GITHUB_REPO:-}"
RELEASE_VERSION="${TERMSHARE_VERSION:-latest}"
PREFIX=""
RUN_AFTER=0
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --relay)       RELAY="$2"; shift 2 ;;
    --token)       TOKEN="$2"; shift 2 ;;
    --fingerprint) FINGERPRINT="$2"; shift 2 ;;
    --public-host) PUBLIC_HOST="$2"; shift 2 ;;
    --port)        PORT="$2"; shift 2 ;;
    --public-port) PUBLIC_PORT="$2"; shift 2 ;;
    --url)         BASE_URL="$2"; shift 2 ;;
    --github)      GITHUB_REPO="$2"; shift 2 ;;
    --version)     RELEASE_VERSION="$2"; shift 2 ;;
    --prefix)      PREFIX="$2"; shift 2 ;;
    --run)         RUN_AFTER=1; shift ;;
    --)            shift; EXTRA_ARGS=("$@"); break ;;
    -h|--help)
      sed -n '3,7p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

detect_platform() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "$os" in
    linux)  OS="linux" ;;
    darwin) OS="darwin" ;;
    *)
      echo "Unsupported OS: $os (use dist/termshare-windows-amd64.exe on Windows)" >&2
      exit 1
      ;;
  esac
  case "$arch" in
    x86_64|amd64)   ARCH="amd64" ;;
    aarch64|arm64)  ARCH="arm64" ;;
    *)
      echo "Unsupported architecture: $arch" >&2
      exit 1
      ;;
  esac
}

gen_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

install_binary() {
  detect_platform
  local target_dir="$PREFIX"
  if [[ -z "$target_dir" ]]; then
    if [[ "$(id -u)" -eq 0 ]] || command -v sudo >/dev/null 2>&1; then
      target_dir="/usr/local/bin"
    else
      target_dir="${HOME}/.local/bin"
    fi
  fi

  local bin_name="termshare-${OS}-${ARCH}"
  local src=""
  local tmp=""
  local dl_base="$BASE_URL"
  if [[ -z "$dl_base" && -n "$GITHUB_REPO" ]]; then
    if [[ "$RELEASE_VERSION" == "latest" ]]; then
      dl_base="https://github.com/${GITHUB_REPO}/releases/latest/download"
    else
      dl_base="https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_VERSION}"
    fi
  fi

  if [[ "$OS" == "linux" && "$ARCH" == "amd64" && -f "${SCRIPT_DIR}/dist/termshare" ]]; then
    src="${SCRIPT_DIR}/dist/termshare"
  elif [[ -f "${SCRIPT_DIR}/dist/${bin_name}" ]]; then
    src="${SCRIPT_DIR}/dist/${bin_name}"
  elif [[ -n "$dl_base" ]]; then
    tmp="$(mktemp)"
    echo "Downloading ${dl_base%/}/${bin_name}..."
    curl -fsSL "${dl_base%/}/${bin_name}" -o "$tmp"

    local sums_tmp
    sums_tmp="$(mktemp)"
    if curl -fsSL "${dl_base%/}/checksums.txt" -o "$sums_tmp" 2>/dev/null; then
      local expected got
      expected="$(awk -v f="$bin_name" '$2 == f || $2 == ("*" f) { print $1; exit }' "$sums_tmp")"
      if [[ -n "$expected" ]]; then
        if command -v sha256sum >/dev/null 2>&1; then
          got="$(sha256sum "$tmp" | awk '{print $1}')"
        elif command -v shasum >/dev/null 2>&1; then
          got="$(shasum -a 256 "$tmp" | awk '{print $1}')"
        else
          got=""
        fi
        if [[ -n "$got" && "$got" != "$expected" ]]; then
          rm -f "$sums_tmp" "$tmp"
          echo "SHA256 verification failed for ${bin_name}!" >&2
          exit 1
        fi
        if [[ -n "$got" ]]; then
          echo "SHA256 verified OK"
        fi
      fi
    fi
    rm -f "$sums_tmp"
    src="$tmp"
  elif [[ -f "${SCRIPT_DIR}/go.mod" ]] && command -v go >/dev/null 2>&1; then
    tmp="$(mktemp)"
    echo "Building termshare from source for ${OS}/${ARCH}..."
    (cd "$SCRIPT_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$tmp" ./cmd/termshare)
    src="$tmp"
  else
    echo "No prebuilt binary found for ${OS}/${ARCH}." >&2
    echo "Build it first ('go build -o dist/termshare ./cmd/termshare') or pass --url <base-url>." >&2
    exit 1
  fi

  local dest="${target_dir}/termshare"
  if [[ -w "$target_dir" ]] || [[ ! -e "$target_dir" && -w "$(dirname "$target_dir")" ]]; then
    mkdir -p "$target_dir"
    install -m 0755 "$src" "$dest"
  elif [[ "$(id -u)" -eq 0 ]]; then
    mkdir -p "$target_dir"
    install -m 0755 "$src" "$dest"
  else
    sudo mkdir -p "$target_dir"
    sudo install -m 0755 "$src" "$dest"
  fi

  if [[ -n "$tmp" ]]; then
    rm -f "$tmp"
  fi
  INSTALLED_BIN="$dest"
  echo "Installed termshare to ${dest}"
}

load_saved_env() {
  local env_file="${HOME}/.config/termshare/env"
  if [[ -f "$env_file" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$env_file"
    set +a
  fi
}

case "$MODE" in
  host)
    install_binary
    if [[ "$RUN_AFTER" -eq 1 ]]; then
      exec "$INSTALLED_BIN" host "${EXTRA_ARGS[@]}"
    fi
    echo
    echo "Start instant zero-VPS sharing:"
    echo "  termshare host"
    ;;

  client)
    install_binary
    if [[ -n "$RELAY" || -n "$TOKEN" || -n "$FINGERPRINT" ]]; then
      env_dir="${HOME}/.config/termshare"
      env_file="${env_dir}/env"
      mkdir -p "$env_dir"
      chmod 0700 "$env_dir"
      umask 077
      {
        if [[ -n "$RELAY" ]]; then printf 'TERMSHARE_RELAY=%q\n' "$RELAY"; fi
        if [[ -n "$TOKEN" ]]; then printf 'TERMSHARE_HOST_TOKEN=%q\n' "$TOKEN"; fi
        if [[ -n "$FINGERPRINT" ]]; then printf 'TERMSHARE_FINGERPRINT=%q\n' "$FINGERPRINT"; fi
      } > "$env_file"
      chmod 0600 "$env_file"
      echo "Saved defaults to ${env_file}"
    fi

    if [[ "$RUN_AFTER" -eq 1 ]]; then
      load_saved_env
      exec "$INSTALLED_BIN" "${EXTRA_ARGS[@]}"
    fi

    echo
    echo "Run termshare:"
    if [[ -n "$RELAY" ]]; then
      echo "  set -a && source ~/.config/termshare/env && set +a && termshare"
    else
      echo "  termshare --relay YOUR_DOMAIN_OR_IP:2222 --host-token YOUR_SECRET --fingerprint SHA256:..."
    fi
    ;;

  run)
    load_saved_env
    if command -v termshare >/dev/null 2>&1; then
      exec termshare "${EXTRA_ARGS[@]}"
    elif [[ -x "${HOME}/.local/bin/termshare" ]]; then
      exec "${HOME}/.local/bin/termshare" "${EXTRA_ARGS[@]}"
    else
      install_binary
      exec "$INSTALLED_BIN" "${EXTRA_ARGS[@]}"
    fi
    ;;

  server)
    if [[ -z "$PUBLIC_HOST" ]]; then
      echo "Error: --public-host is required for server mode." >&2
      echo "Example: sudo ./install.sh server --public-host relay.example.com --port 2222" >&2
      exit 1
    fi
    if [[ -z "$PUBLIC_PORT" ]]; then
      PUBLIC_PORT="$PORT"
    fi
    if [[ -z "$TOKEN" ]]; then
      TOKEN="$(gen_secret)"
    fi

    PREFIX="/usr/local/bin"
    install_binary

    SUDO=""
    if [[ "$(id -u)" -ne 0 ]]; then
      SUDO="sudo"
    fi

    if ! id -u termshare >/dev/null 2>&1; then
      $SUDO useradd --system --no-create-home --shell /usr/sbin/nologin termshare 2>/dev/null \
        || $SUDO useradd --system --no-create-home --shell /sbin/nologin termshare
    fi
    $SUDO mkdir -p /var/lib/termshare /etc/termshare
    $SUDO chown termshare:termshare /var/lib/termshare
    $SUDO chmod 0700 /var/lib/termshare

    $SUDO tee /etc/termshare/server.env >/dev/null <<EOF
TERMSHARE_PUBLIC_HOST=${PUBLIC_HOST}
TERMSHARE_HOST_TOKEN=${TOKEN}
EOF
    $SUDO chmod 0600 /etc/termshare/server.env

    $SUDO tee /etc/systemd/system/termshare-server.service >/dev/null <<EOF
[Unit]
Description=termshare SSH Relay Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=termshare
Group=termshare
WorkingDirectory=/var/lib/termshare
EnvironmentFile=/etc/termshare/server.env
ExecStart=/usr/local/bin/termshare server --listen :${PORT} --public-port ${PUBLIC_PORT} --host-key /var/lib/termshare/host_ed25519
Restart=on-failure
RestartSec=3

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/termshare
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
EOF

    $SUDO systemctl daemon-reload
    $SUDO systemctl enable termshare-server
    $SUDO systemctl restart termshare-server
    sleep 1

    FP=""
    if command -v journalctl >/dev/null 2>&1; then
      FP="$($SUDO journalctl -u termshare-server -n 20 --no-pager 2>/dev/null | grep -oE 'SHA256:[^ )]+' | tail -n 1 || true)"
    fi

    echo
    echo "Relay service is running (port ${PORT}/tcp)."
    echo "Check status:  sudo systemctl status termshare-server"
    echo "Open firewall: sudo ufw allow ${PORT}/tcp   (if UFW is enabled)"
    echo
    echo "Share command for your servers:"
    if [[ -n "$FP" ]]; then
      echo "  termshare --relay ${PUBLIC_HOST}:${PUBLIC_PORT} --host-token ${TOKEN} --fingerprint ${FP}"
    else
      echo "  sudo journalctl -u termshare-server -n 20 | grep SHA256"
      echo "  termshare --relay ${PUBLIC_HOST}:${PUBLIC_PORT} --host-token ${TOKEN} --fingerprint SHA256:..."
    fi
    ;;
esac
