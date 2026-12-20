package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"termshare/internal/client"
	"termshare/internal/protocol"
	"termshare/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "termshare: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return runShare(nil)
	}
	switch args[0] {
	case "share":
		return runShare(args[1:])
	case "server":
		return runServer(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("termshare %s\n", protocol.Version)
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		// Allow invoking `termshare --relay host:2222` or `termshare -- bash` directly.
		if strings.HasPrefix(args[0], "-") {
			return runShare(args)
		}
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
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
	fmt.Fprintln(os.Stderr, `termshare — self-hosted tmate-style terminal sharing over native SSH

Usage:
  termshare [share] [flags] [-- command [args...]]
  termshare server [flags]
  termshare version

Examples:
  termshare server --public-host relay.example.com --listen :2222 --host-token SECRET
  termshare --relay relay.example.com:2222 --host-token SECRET
  termshare --relay relay.example.com:2222 --ro-only -- htop
  termshare --relay relay.example.com:2222 --status-file /tmp/termshare.json --json

Run 'termshare share -h' or 'termshare server -h' for all flags.`)
}
