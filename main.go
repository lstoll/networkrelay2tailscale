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
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"tailscale.com/tsnet"

	"lds.li/networkrelay2tailscale/internal/deviceauth"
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

	// Egress: tailnet via tsnet, or direct dialing for local development.
	var dial relay.DialFunc
	if os.Getenv("NR_DIRECT_DIAL") == "1" {
		log.Warn("NR_DIRECT_DIAL=1: dialing targets directly, not via the tailnet")
		dial = (&net.Dialer{}).DialContext
	} else {
		ts := &tsnet.Server{
			Hostname: env("NR_TS_HOSTNAME", "tsbridge"),
			Dir:      filepath.Join(stateDir, "tsnet"),
			// AuthKey is read from TS_AUTHKEY; only needed on first start.
			Logf: func(format string, args ...any) {
				log.Debug(fmt.Sprintf(format, args...), slog.String("component", "tsnet"))
			},
		}
		defer func() { _ = ts.Close() }()
		upCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		st, err := ts.Up(upCtx)
		cancel()
		if err != nil {
			return fmt.Errorf("tsnet up: %w", err)
		}
		log.Info("joined tailnet", slog.String("name", st.Self.DNSName), slog.Any("ips", st.TailscaleIPs))
		// Prefer IPv4: every tailnet node and Service has one, and some
		// Service hosts don't forward their IPv6 VIP. Fall back to
		// dual-stack for anything without an IPv4 address.
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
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
	}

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
