// Package relay implements the HTTP side of an Apple network relay: classic
// HTTP/2 CONNECT host:port tunnels, authorised by a device client cert, dialled
// through a pluggable dialer (the tailnet in production).
package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"lds.li/networkrelay2tailscale/internal/deviceauth"
)

// DialFunc dials a target address ("host:port") on behalf of a verified
// device.
type DialFunc func(ctx context.Context, id deviceauth.Identity, network, addr string) (net.Conn, error)

// Handler serves relay requests.
type Handler struct {
	Verifier *deviceauth.Verifier
	Dial     DialFunc
	// AllowedSuffixes restricts CONNECT targets to these DNS suffixes (a
	// target matches if it equals a suffix or is a subdomain of it).
	AllowedSuffixes []string
	Log             *slog.Logger
	DialTimeout     time.Duration
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := h.Log
	if r.TLS == nil {
		http.Error(w, "TLS required", http.StatusForbidden)
		return
	}
	// Re-verify per request: device connections are long-lived, so a cert can
	// expire (or the handshake-time check be skipped) mid-connection.
	id, err := h.Verifier.Verify(r.TLS.PeerCertificates)
	if err != nil {
		logReject(log, "request rejected", err, slog.String("method", r.Method), slog.String("target", r.Host))
		http.Error(w, "device certificate rejected", http.StatusForbidden)
		return
	}
	log = log.With(slog.String("user", id.User), slog.String("device", id.DeviceID),
		slog.String("username", id.Username), slog.String("device_name", id.DisplayName))

	if r.Method != http.MethodConnect {
		// Devices fetch /.well-known/pvd from the relay; we publish no
		// provisioning-domain info.
		log.Debug("non-CONNECT request", slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.String("proto", r.Proto))
		http.NotFound(w, r)
		return
	}
	if r.ProtoMajor != 2 || r.Header.Get(":protocol") != "" || r.URL.Path != "" {
		log.Warn("unsupported CONNECT form", slog.String("proto", r.Proto), slog.String("target", r.Host))
		http.Error(w, "only HTTP/2 CONNECT host:port is supported", http.StatusNotImplemented)
		return
	}

	target, ok := h.allowedTarget(r.Host)
	if !ok {
		log.Warn("target not allowed", slog.String("target", r.Host))
		http.Error(w, "target not allowed", http.StatusForbidden)
		return
	}
	log = log.With(slog.String("target", target))

	timeout := h.DialTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	dctx, cancel := context.WithTimeout(r.Context(), timeout)
	conn, err := h.Dial(dctx, *id, "tcp", target)
	cancel()
	if err != nil {
		log.Warn("dial failed", slog.Any("err", err))
		http.Error(w, "dial failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = conn.Close() }()

	rc := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		log.Warn("flush failed", slog.Any("err", err))
		return
	}
	start := time.Now()
	log.Info("tunnel open")
	up, down := pipe(conn, r.Body, w, rc)
	log.Info("tunnel closed", slog.Int64("up", up), slog.Int64("down", down), slog.Duration("dur", time.Since(start).Round(time.Millisecond)))
}

// allowedTarget validates a CONNECT authority and returns the normalised
// host:port to dial.
func (h *Handler) allowedTarget(authority string) (string, bool) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || port == "" {
		return "", false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if net.ParseIP(host) != nil {
		return "", false
	}
	for _, s := range h.AllowedSuffixes {
		s = strings.TrimSuffix(strings.ToLower(s), ".")
		if host == s || strings.HasSuffix(host, "."+s) {
			return net.JoinHostPort(host, port), true
		}
	}
	return "", false
}

func pipe(conn net.Conn, body io.Reader, w io.Writer, rc *http.ResponseController) (up, down int64) {
	var wg sync.WaitGroup
	wg.Go(func() {
		up, _ = io.Copy(conn, body)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	buf := make([]byte, 32*1024)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			if rc.Flush() != nil {
				break
			}
			down += int64(n)
		}
		if err != nil {
			break
		}
	}
	// Target finished (or client went away). Unblock the upload copy.
	_ = conn.Close()
	wg.Wait()
	return up, down
}

// logReject logs a verification failure with whatever identity was parsed.
func logReject(log *slog.Logger, msg string, err error, attrs ...any) {
	attrs = append(attrs, slog.String("reason", err.Error()))
	var ve *deviceauth.Error
	if errors.As(err, &ve) && ve.Identity != nil {
		id := ve.Identity
		attrs = append(attrs,
			slog.String("device", id.DeviceID), slog.String("user", id.User),
			slog.String("serial", id.Serial), slog.String("aki", id.AKI),
			slog.String("username", id.Username), slog.String("device_name", id.DisplayName),
			slog.Time("not_after", id.NotAfter), slog.String("subject", id.Subject))
	}
	log.Warn(msg, attrs...)
}

// TLSConfig returns the relay's server TLS config, without certificates.
//
// TLS 1.3 only: in TLS 1.2 the client certificate is sent in the clear,
// exposing the device identity (user, serial, device name) to observers.
// Curve preferences are left at Go's defaults, which include the
// post-quantum X25519MLKEM768 hybrid.
func (h *Handler) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Request, then verify ourselves: lets ACME TLS-ALPN-01 validation
		// connections through and gives us useful rejection logs.
		ClientAuth:       tls.RequestClientCert,
		VerifyConnection: h.VerifyConnection,
		NextProtos:       []string{"h2", "http/1.1"},
	}
}

// VerifyConnection returns a tls.Config.VerifyConnection-compatible check that
// rejects handshakes without a valid device cert (except ACME TLS-ALPN-01
// validation connections). The per-request check in ServeHTTP still applies.
func (h *Handler) VerifyConnection(cs tls.ConnectionState) error {
	if cs.NegotiatedProtocol == acme.ALPNProto {
		return nil
	}
	if _, err := h.Verifier.Verify(cs.PeerCertificates); err != nil {
		logReject(h.Log, "handshake rejected", err, slog.String("sni", cs.ServerName))
		return err
	}
	return nil
}
