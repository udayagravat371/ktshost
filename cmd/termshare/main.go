package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/udayagravat371/ktshost/internal/client"
	"github.com/udayagravat371/ktshost/internal/protocol"
	"github.com/udayagravat371/ktshost/internal/server"
	"github.com/udayagravat371/ktshost/internal/tunnel"
)

func main() {
	if err := run(os.Args[0], os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", progName(os.Args[0]), err)
		os.Exit(1)
	}
}

func progName(argv0 string) string {
	base := strings.ToLower(filepath.Base(argv0))
	return strings.TrimSuffix(base, ".exe")
}

func run(argv0 string, args []string) error {
	name := progName(argv0)
	isKTSAlias := name == "kts" || name == "ktsssh"

	if len(args) == 0 {
		if isKTSAlias {
			return runHost(nil)
		}
		return runShare(nil)
	}
	switch args[0] {
	case "host":
		return runHost(args[1:])
	case "share":
		return runShare(args[1:])
	case "server":
		return runServer(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("%s %s\n", name, protocol.Version)
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		// `kts --ro-only` / `kts -- bash` defaults to zero-VPS host mode;
		// `termshare --relay ...` defaults to relay client mode.
		if strings.HasPrefix(args[0], "-") {
			if isKTSAlias {
				return runHost(args)
			}
			return runShare(args)
		}
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func runHost(args []string) error {
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		tunnelMode  string
		tunnelAddr  string
		tunnelUser  string
		tunnelPass  string
		listenAddr  string
		publicHost  string
		publicPort  int
		hostKeyPath string
		maxGuests   int
		maxDuration time.Duration
		roOnly      bool
		statusFile  string
		jsonEvents  bool
		quiet       bool
		notify      string
	)
	fs.StringVar(&tunnelMode, "tunnel", "pinggy", "reverse tunnel mode: pinggy (free, no VPS) or none")
	fs.StringVar(&tunnelAddr, "tunnel-addr", tunnel.DefaultPinggyAddr, "SSH tunnel endpoint (host:port)")
	fs.StringVar(&tunnelUser, "tunnel-user", tunnel.DefaultPinggyUser, "SSH tunnel username (e.g. tcp or TOKEN+tcp)")
	fs.StringVar(&tunnelPass, "tunnel-password", os.Getenv("TERMSHARE_TUNNEL_PASSWORD"), "optional SSH tunnel password")
	fs.StringVar(&listenAddr, "listen", "", "local listen address (defaults to 127.0.0.1:0 with pinggy, :2222 with none)")
	fs.StringVar(&publicHost, "public-host", envOr("TERMSHARE_PUBLIC_HOST", "localhost"), "hostname/IP printed when --tunnel none")
	fs.IntVar(&publicPort, "public-port", 0, "external port printed when --tunnel none")
	fs.StringVar(&hostKeyPath, "host-key", "", "optional persistent Ed25519 host key (ephemeral in-memory if omitted)")
	fs.IntVar(&maxGuests, "max-guests", 20, "maximum concurrent guests")
	fs.DurationVar(&maxDuration, "max-duration", 0, "optional max session lifetime (e.g. 2h, 0 disables)")
	fs.BoolVar(&roOnly, "ro-only", false, "only issue a read-only share token")
	fs.StringVar(&statusFile, "status-file", "", "atomically write live session JSON status to this path")
	fs.BoolVar(&jsonEvents, "json", false, "emit newline-delimited JSON lifecycle events on stderr")
	fs.BoolVar(&quiet, "quiet", false, "suppress the startup banner")
	fs.StringVar(&notify, "notify", "auto", "guest join/leave notices: auto, title, stderr, or none")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}

	tunnelMode = strings.ToLower(strings.TrimSpace(tunnelMode))
	if tunnelMode != "pinggy" && tunnelMode != "none" {
		return fmt.Errorf("unsupported --tunnel %q (expected pinggy or none)", tunnelMode)
	}
	if listenAddr == "" {
		if tunnelMode == "pinggy" {
			listenAddr = "127.0.0.1:0"
		} else {
			listenAddr = ":2222"
		}
	}

	ephemeralToken, err := protocol.GenerateID(24)
	if err != nil {
		return fmt.Errorf("generate ephemeral host token: %w", err)
	}

	var signer ssh.Signer
	if hostKeyPath == "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("generate ephemeral host key: %w", err)
		}
		signer, err = ssh.NewSignerFromKey(priv)
		if err != nil {
			return fmt.Errorf("create host signer: %w", err)
		}
	}

	srv, err := server.New(server.Config{
		ListenAddr:          listenAddr,
		PublicHost:          publicHost,
		PublicPort:          publicPort,
		HostKeyPath:         hostKeyPath,
		HostKeySigner:       signer,
		HostToken:           ephemeralToken,
		MaxSessions:         1,
		MaxGuestsPerSession: maxGuests,
		MaxConnsPerIP:       50,
		MaxSessionDuration:  maxDuration,
		Logger:              log.New(io.Discard, "", 0),
	})
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer srv.Close()

	localAddr := ln.Addr().String()
	// Ensure wildcard listeners dial back cleanly over loopback.
	if host, port, err := net.SplitHostPort(localAddr); err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" {
			localAddr = net.JoinHostPort("127.0.0.1", port)
		}
	}

	if tunnelMode == "pinggy" {
		if !quiet && !jsonEvents {
			fmt.Fprintf(os.Stderr, "[termshare] opening free TCP tunnel via %s...\n", tunnelAddr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		tun, err := tunnel.StartPinggy(ctx, tunnel.Config{
			Addr:      tunnelAddr,
			User:      tunnelUser,
			Password:  tunnelPass,
			LocalAddr: localAddr,
			Timeout:   25 * time.Second,
		})
		cancel()
		if err != nil {
			return err
		}
		defer tun.Close()
		srv.SetPublicEndpoint(tun.PublicHost, tun.PublicPort)
		if !quiet && !jsonEvents {
			fmt.Fprintf(os.Stderr, "[termshare] tunnel active: %s:%d (free tier expires in ~60 min)\n", tun.PublicHost, tun.PublicPort)
		}
	}

	return client.Run(client.Config{
		RelayAddr:   localAddr,
		HostToken:   ephemeralToken,
		Fingerprint: srv.Fingerprint(),
		ROOnly:      roOnly,
		StatusFile:  statusFile,
		JSONEvents:  jsonEvents,
		Quiet:       quiet,
		Notify:      notify,
		Command:     fs.Args(),
	})
}

func runShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var cfg client.Config
	fs.StringVar(&cfg.RelayAddr, "relay", envOr("TERMSHARE_RELAY", "127.0.0.1:2222"), "relay host[:port]")
	fs.StringVar(&cfg.HostToken, "host-token", os.Getenv("TERMSHARE_HOST_TOKEN"), "host auth token if relay requires one")
	fs.StringVar(&cfg.IdentityFile, "identity", os.Getenv("TERMSHARE_IDENTITY"), "SSH private key path for relay host auth")
	fs.StringVar(&cfg.Fingerprint, "fingerprint", os.Getenv("TERMSHARE_FINGERPRINT"), "pinned SHA256 relay host key fingerprint")
	fs.BoolVar(&cfg.Insecure, "insecure", false, "skip relay host key verification (testing only)")
	fs.StringVar(&cfg.KnownHostsPath, "known-hosts", "", "custom TOFU known_hosts path (default ~/.termshare/known_hosts)")
	fs.BoolVar(&cfg.ROOnly, "ro-only", false, "only issue a read-only share token")
	fs.StringVar(&cfg.StatusFile, "status-file", "", "atomically write live session JSON status to this path")
	fs.BoolVar(&cfg.JSONEvents, "json", false, "emit newline-delimited JSON lifecycle events on stderr")
	fs.BoolVar(&cfg.Quiet, "quiet", false, "suppress the startup banner")
	fs.StringVar(&cfg.Notify, "notify", "auto", "guest join/leave notices: auto, title, stderr, or none")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	cfg.Command = fs.Args()
	return client.Run(cfg)
}

func runServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var cfg server.Config
	var maxDuration time.Duration
	fs.StringVar(&cfg.ListenAddr, "listen", envOr("TERMSHARE_LISTEN", ":2222"), "TCP address to listen on")
	fs.StringVar(&cfg.PublicHost, "public-host", envOr("TERMSHARE_PUBLIC_HOST", "localhost"), "hostname/IP printed in share ssh commands")
	fs.IntVar(&cfg.PublicPort, "public-port", 0, "external port printed in share ssh commands (defaults to listen port)")
	fs.StringVar(&cfg.HostKeyPath, "host-key", envOr("TERMSHARE_HOST_KEY", "termshare_host_ed25519"), "path to relay Ed25519 private host key")
	fs.StringVar(&cfg.HostToken, "host-token", os.Getenv("TERMSHARE_HOST_TOKEN"), "require hosts to authenticate with this shared token")
	fs.StringVar(&cfg.AuthorizedKeysPath, "authorized-keys", os.Getenv("TERMSHARE_AUTHORIZED_KEYS"), "path to OpenSSH authorized_keys for host auth")
	fs.IntVar(&cfg.MaxSessions, "max-sessions", 100, "maximum concurrent shared sessions")
	fs.IntVar(&cfg.MaxGuestsPerSession, "max-guests", 20, "maximum concurrent guests per session")
	fs.IntVar(&cfg.MaxAuthFailuresPerIP, "max-auth-fails", 15, "maximum failed auth attempts per IP per minute")
	fs.IntVar(&cfg.MaxConnsPerIP, "max-conns-per-ip", 30, "maximum concurrent TCP connections per IP")
	fs.DurationVar(&maxDuration, "max-duration", 0, "optional max session lifetime (e.g. 2h, 0 disables)")
	fs.IntVar(&cfg.ReplayBytes, "replay-bytes", 64*1024, "ring buffer size replayed to newly attached guests")
	fs.BoolVar(&cfg.QuietGuestBanner, "quiet-guest", false, "do not print attach banner to guest stderr")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	cfg.MaxSessionDuration = maxDuration

	srv, err := server.New(cfg)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case err := <-errCh:
		return err
	case <-sigCh:
		_ = srv.Close()
		return <-errCh
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `ktsssh / termshare — tmate-style terminal sharing over native SSH

Usage:
  kts [flags] [-- command [args...]]               # Shortcut for 'termshare host' (zero-VPS)
  termshare host [flags] [-- command [args...]]    # Zero-VPS mode (built-in SSH + free Pinggy tunnel)
  termshare [share] [flags] [-- command [args...]] # Connect to a self-hosted relay
  termshare server [flags]                         # Run a self-hosted SSH relay
  termshare version

Examples:
  kts
  kts --ro-only -- htop
  termshare host --tunnel none --public-host 192.168.1.10 --listen :2222
  termshare server --public-host relay.example.com --listen :2222 --host-token SECRET
  termshare --relay relay.example.com:2222 --host-token SECRET

Run 'termshare host -h', 'termshare share -h', or 'termshare server -h' for all flags.`)
}
