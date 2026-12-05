// Command networkrelay2tailscale terminates Apple network relay (HTTP/2
// CONNECT) connections authenticated with device certificates and forwards
// them into a Tailscale tailnet via an embedded tsnet node.
//
// Configuration is via environment variables; see README.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	_ "tailscale.com/feature/identityfederation"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsnet"

	"lds.li/networkrelay2tailscale/internal/deviceauth"
	"lds.li/networkrelay2tailscale/internal/devicenode"
	"lds.li/networkrelay2tailscale/internal/flyoidc"
	"lds.li/networkrelay2tailscale/internal/relay"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel()}))
	if err := run(log); err != nil {
		log.Error("fatal", slog.Any("err", err))
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listen := env("NR_LISTEN", ":443")
	stateDir := env("NR_STATE_DIR", "/data")
	suffixes := list(os.Getenv("NR_ALLOWED_SUFFIXES"))
	if len(suffixes) == 0 {
		return errors.New("NR_ALLOWED_SUFFIXES is required")
	}

	caPEM, err := clientCA()
	if err != nil {
		return err
	}
	deny := deviceauth.Denylist{Devices: map[string]bool{}, Certs: map[string]bool{}}
	for _, d := range list(os.Getenv("NR_DENY_DEVICES")) {
		deny.Devices[strings.ToUpper(d)] = true
	}
	for _, c := range list(os.Getenv("NR_DENY_CERTS")) {
		deny.Certs[strings.ToLower(c)] = true
	}
	verifier, err := deviceauth.NewVerifier(caPEM, deny)
	if err != nil {
		return err
	}

	dial, closeEgress, err := egress(ctx, log, stateDir)
	if err != nil {
		return err
	}
	defer closeEgress()

	h := &relay.Handler{
		Verifier:        verifier,
		Dial:            dial,
		AllowedSuffixes: suffixes,
		Log:             log,
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Request, then verify ourselves: lets ACME TLS-ALPN-01 validation
		// connections through and gives us useful rejection logs.
		ClientAuth:       tls.RequestClientCert,
		VerifyConnection: h.VerifyConnection,
		NextProtos:       []string{"h2", "http/1.1"},
	}
	if certFile, keyFile := os.Getenv("NR_TLS_CERT"), os.Getenv("NR_TLS_KEY"); certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("load server cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	} else {
		host := os.Getenv("NR_HOSTNAME")
		if host == "" {
			return errors.New("NR_HOSTNAME (or NR_TLS_CERT/NR_TLS_KEY) is required")
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(host),
			Cache:      autocert.DirCache(filepath.Join(stateDir, "acme")),
			Email:      os.Getenv("NR_ACME_EMAIL"),
		}
		tlsCfg.GetCertificate = m.GetCertificate
		tlsCfg.NextProtos = append(tlsCfg.NextProtos, acme.ALPNProto)
	}

	srv := &http.Server{
		Handler:           h,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	log.Info("relay listening", slog.String("addr", listen), slog.Any("allowed_suffixes", suffixes))

	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

// egress returns how tunnels reach their targets:
//   - NR_DIRECT_DIAL=1: dial directly (development).
//   - NR_TS_CLIENT_ID set: one ephemeral tailnet node per device, joined via
//     workload identity federation with this machine's Fly OIDC token.
//   - otherwise: one shared, persistent tailnet node (TS_AUTHKEY).
func egress(ctx context.Context, log *slog.Logger, stateDir string) (relay.DialFunc, func(), error) {
	if os.Getenv("NR_DIRECT_DIAL") == "1" {
		log.Warn("NR_DIRECT_DIAL=1: dialing targets directly, not via the tailnet")
		d := &net.Dialer{}
		return func(ctx context.Context, _ deviceauth.Identity, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		}, func() {}, nil
	}
	tsLog := func(node string) func(string, ...any) {
		return func(format string, args ...any) {
			log.Debug(fmt.Sprintf(format, args...), slog.String("component", "tsnet"), slog.String("node", node))
		}
	}

	if clientID := os.Getenv("NR_TS_CLIENT_ID"); clientID != "" {
		return deviceEgress(log, clientID, tsLog)
	}

	ts := &tsnet.Server{
		Hostname: env("NR_TS_HOSTNAME", "tsbridge"),
		Dir:      filepath.Join(stateDir, "tsnet"),
		// AuthKey is read from TS_AUTHKEY; only needed on first start.
		Logf: tsLog("shared"),
	}
	upCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	st, err := ts.Up(upCtx)
	cancel()
	if err != nil {
		_ = ts.Close()
		return nil, nil, fmt.Errorf("tsnet up: %w", err)
	}
	log.Info("joined tailnet", slog.String("name", st.Self.DNSName), slog.Any("ips", st.TailscaleIPs))
	return func(ctx context.Context, _ deviceauth.Identity, network, addr string) (net.Conn, error) {
		return dialPreferV4(ctx, ts, network, addr)
	}, func() { _ = ts.Close() }, nil
}

func deviceEgress(log *slog.Logger, clientID string, tsLog func(string) func(string, ...any)) (relay.DialFunc, func(), error) {
	tags := list(env("NR_TS_DEVICE_TAGS", "tag:relay-device"))
	bareID, _, _ := strings.Cut(clientID, "?")
	audience := env("NR_TS_AUDIENCE", "api.tailscale.com/"+bareID)
	idle, err := time.ParseDuration(env("NR_DEVICE_NODE_IDLE", "10m"))
	if err != nil {
		return nil, nil, fmt.Errorf("NR_DEVICE_NODE_IDLE: %w", err)
	}
	maxNodes := 32
	if v := os.Getenv("NR_MAX_DEVICE_NODES"); v != "" {
		if _, err := fmt.Sscan(v, &maxNodes); err != nil {
			return nil, nil, fmt.Errorf("NR_MAX_DEVICE_NODES: %w", err)
		}
	}
	// tsnet prefers TS_AUTHKEY over federation; a leftover shared-node key
	// would be (re)used for every device node.
	for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET"} {
		if os.Getenv(k) != "" {
			log.Warn("ignoring "+k+" in per-device mode; unset it", slog.String("var", k))
			_ = os.Unsetenv(k)
		}
	}

	fly := &flyoidc.Client{}
	var loggedClaims sync.Once
	m := &devicenode.Manager{
		Idle: idle,
		Max:  maxNodes,
		Log:  log,
		Start: func(ctx context.Context, hostname string) (devicenode.Node, error) {
			tok, err := fly.Token(ctx, audience)
			if err != nil {
				return nil, err
			}
			loggedClaims.Do(func() {
				iss, sub, aud := flyoidc.Claims(tok)
				log.Info("fly oidc token", slog.String("iss", iss), slog.String("sub", sub), slog.Any("aud", aud))
			})
			dir, err := os.MkdirTemp("", "tsnet-"+hostname+"-")
			if err != nil {
				return nil, err
			}
			store, err := mem.New(nil, "")
			if err != nil {
				return nil, err
			}
			s := &tsnet.Server{
				Hostname:      hostname,
				Dir:           dir,
				Store:         store,
				Ephemeral:     true,
				ClientID:      clientID,
				IDToken:       tok,
				AdvertiseTags: tags,
				Logf:          tsLog(hostname),
			}
			n := &tsNode{s: s, dir: dir}
			if _, err := s.Up(ctx); err != nil {
				_ = n.Close()
				return nil, fmt.Errorf("tsnet up %s: %w", hostname, err)
			}
			return n, nil
		},
	}
	log.Info("per-device tailnet nodes", slog.Any("tags", tags), slog.Duration("idle", idle), slog.Int("max", maxNodes))
	return m.Dial, func() { _ = m.Close() }, nil
}

// tsNode is a per-device ephemeral tsnet node.
type tsNode struct {
	s   *tsnet.Server
	dir string
}

func (n *tsNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialPreferV4(ctx, n.s, network, addr)
}

// Close logs the node out first: ephemeral nodes are only removed from the
// tailnet some time after going offline, and a lingering node makes the next
// one for the same device get a suffixed MagicDNS name.
func (n *tsNode) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if lc, lerr := n.s.LocalClient(); lerr == nil {
		err = lc.Logout(ctx)
	}
	_ = n.s.Close()
	_ = os.RemoveAll(n.dir)
	return err
}

// dialPreferV4 prefers IPv4: every tailnet node and Service has one, and some
// Service hosts don't forward their IPv6 VIP. It falls back to dual-stack for
// anything without an IPv4 address.
func dialPreferV4(ctx context.Context, ts *tsnet.Server, network, addr string) (net.Conn, error) {
	c, err4 := ts.Dial(ctx, "tcp4", addr)
	if err4 == nil {
		return c, nil
	}
	c, err := ts.Dial(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("tcp4: %w; %s: %w", err4, network, err)
	}
	return c, nil
}

func clientCA() ([]byte, error) {
	if p := os.Getenv("NR_CLIENT_CA"); p != "" {
		return []byte(p), nil
	}
	if f := os.Getenv("NR_CLIENT_CA_FILE"); f != "" {
		return os.ReadFile(f)
	}
	return nil, errors.New("NR_CLIENT_CA (PEM) or NR_CLIENT_CA_FILE is required")
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func list(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func logLevel() slog.Level {
	var l slog.Level
	_ = l.UnmarshalText([]byte(env("NR_LOG_LEVEL", "info")))
	return l
}
