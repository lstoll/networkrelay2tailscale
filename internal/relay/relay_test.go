package relay_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lds.li/networkrelay2tailscale/internal/deviceauth"
	"lds.li/networkrelay2tailscale/internal/relay"
	"lds.li/networkrelay2tailscale/internal/testpki"
)

// echo server standing in for a tailnet host.
func echoServer(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

type env struct {
	addr  string
	inter *testpki.CA
	pool  *x509.CertPool
	dials []string
	ids   []deviceauth.Identity
}

func setup(t *testing.T) *env {
	root := testpki.NewRoot(t, "device root")
	inter := root.Intermediate(t, "device intermediate")
	v, err := deviceauth.NewVerifier(inter.PEM(), deviceauth.Denylist{})
	if err != nil {
		t.Fatal(err)
	}
	echo := echoServer(t)
	e := &env{inter: inter}
	h := &relay.Handler{
		Verifier:        v,
		AllowedSuffixes: []string{"tailnet.test"},
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dial: func(ctx context.Context, id deviceauth.Identity, network, addr string) (net.Conn, error) {
			e.dials = append(e.dials, addr)
			e.ids = append(e.ids, id)
			if addr != "echo.tailnet.test:7" {
				return nil, &net.OpError{Op: "dial", Err: io.EOF}
			}
			return (&net.Dialer{}).DialContext(ctx, network, echo)
		},
	}
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.TLS = h.TLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e.addr = srv.Listener.Addr().String()
	e.pool = x509.NewCertPool()
	e.pool.AddCert(srv.Certificate())
	return e
}

func (e *env) client(certs ...tls.Certificate) *http.Transport {
	var p http.Protocols
	p.SetHTTP2(true)
	return &http.Transport{Protocols: &p, TLSClientConfig: &tls.Config{RootCAs: e.pool, Certificates: certs}}
}

func connect(t *testing.T, tr *http.Transport, e *env, target string) (*http.Response, *io.PipeWriter, error) {
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodConnect, "https://"+e.addr, pr)
	req.Host = target
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	resp, err := tr.RoundTrip(req.WithContext(ctx))
	return resp, pw, err
}

func TestTunnel(t *testing.T) {
	e := setup(t)
	tr := e.client(e.inter.Leaf(t, testpki.LeafOpts{}))
	resp, pw, err := connect(t, tr, e, "ECHO.tailnet.test.:7")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	br := bufio.NewReader(resp.Body)
	for _, msg := range []string{"hello\n", "again\n"} {
		if _, err := pw.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		got, err := br.ReadString('\n')
		if err != nil || got != msg {
			t.Fatalf("echo = %q, %v", got, err)
		}
	}
	_ = pw.Close()
	if rest, _ := io.ReadAll(br); len(rest) != 0 {
		t.Fatalf("trailing data %q", rest)
	}
	if len(e.dials) != 1 || e.dials[0] != "echo.tailnet.test:7" {
		t.Fatalf("dials = %v (want normalised host)", e.dials)
	}
	if id := e.ids[0]; id.User != "alice" || id.DeviceID != "C02XYZ" {
		t.Fatalf("dial identity = %+v", id)
	}
}

// Current device certs carry Secure Enclave P-384 keys: the TLS handshake
// (CertificateVerify with ecdsa_secp384r1_sha384) must succeed, not just
// chain verification.
func TestTunnelP384Leaf(t *testing.T) {
	e := setup(t)
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, pw, err := connect(t, e.client(e.inter.Leaf(t, testpki.LeafOpts{Key: k})), e, "echo.tailnet.test:7")
	defer func() { _ = pw.Close() }()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := pw.Write([]byte("hi\n")); err != nil {
		t.Fatal(err)
	}
	if got, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || got != "hi\n" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestRejections(t *testing.T) {
	e := setup(t)
	good := e.inter.Leaf(t, testpki.LeafOpts{})
	for _, tc := range []struct {
		name       string
		certs      []tls.Certificate
		target     string
		wantStatus int // 0 = expect transport error (handshake rejected)
	}{
		{name: "no cert", target: "echo.tailnet.test:7"},
		{name: "expired cert", certs: []tls.Certificate{e.inter.Leaf(t, testpki.LeafOpts{NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})}, target: "echo.tailnet.test:7"},
		{name: "untrusted CA", certs: []tls.Certificate{testpki.NewRoot(t, "x").Intermediate(t, "y").Leaf(t, testpki.LeafOpts{})}, target: "echo.tailnet.test:7"},
		{name: "outside suffix", certs: []tls.Certificate{good}, target: "example.com:443", wantStatus: 403},
		{name: "suffix lookalike", certs: []tls.Certificate{good}, target: "eviltailnet.test:443", wantStatus: 403},
		{name: "ip literal", certs: []tls.Certificate{good}, target: "100.64.0.1:22", wantStatus: 403},
		{name: "dial failure", certs: []tls.Certificate{good}, target: "down.tailnet.test:7", wantStatus: 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, pw, err := connect(t, e.client(tc.certs...), e, tc.target)
			defer func() { _ = pw.Close() }()
			if tc.wantStatus == 0 {
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("expected handshake failure, got status %d", resp.StatusCode)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status %d, want %d", resp.StatusCode, tc.wantStatus)
			}
		})
	}
}

// TLS 1.2 would send the device cert (and so its identity) in the clear.
func TestTLS12Refused(t *testing.T) {
	e := setup(t)
	cert := e.inter.Leaf(t, testpki.LeafOpts{})
	_, err := tls.Dial("tcp", e.addr, &tls.Config{
		RootCAs: e.pool, Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
	})
	if err == nil {
		t.Fatal("TLS 1.2 handshake succeeded")
	}
	c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.pool, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if v := c.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Fatalf("negotiated %x, want TLS 1.3", v)
	}
}

func TestPvD(t *testing.T) {
	e := setup(t)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: e.pool, Certificates: []tls.Certificate{e.inter.Leaf(t, testpki.LeafOpts{})}, NextProtos: []string{"http/1.1"},
	}}}
	resp, err := cl.Get("https://" + e.addr + "/.well-known/pvd")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 || !strings.HasPrefix(resp.Proto, "HTTP/1.1") {
		t.Fatalf("got %s %d", resp.Proto, resp.StatusCode)
	}
}

// ACME TLS-ALPN-01 validation handshakes carry no client cert and must not be
// rejected, or the relay can never obtain its server certificate.
func TestACMEALPNHandshakeAllowed(t *testing.T) {
	root := testpki.NewRoot(t, "device root")
	v, err := deviceauth.NewVerifier(root.PEM(), deviceauth.Denylist{})
	if err != nil {
		t.Fatal(err)
	}
	h := &relay.Handler{Verifier: v, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = h.TLSConfig()
	srv.TLS.NextProtos = append(srv.TLS.NextProtos, "acme-tls/1")
	srv.StartTLS()
	defer srv.Close()

	for _, tc := range []struct {
		alpn   string
		wantOK bool
	}{{"acme-tls/1", true}, {"h2", false}} {
		c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{tc.alpn}})
		if err == nil {
			// TLS 1.3: client-cert rejection surfaces on first read.
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, err = c.Read(make([]byte, 1))
			// Timeout or EOF after a completed handshake is fine (the HTTP
			// server doesn't speak acme-tls/1); a TLS alert is a rejection.
			if ne, ok := err.(net.Error); (ok && ne.Timeout()) || err == io.EOF {
				err = nil
			}
			_ = c.Close()
		}
		if (err == nil) != tc.wantOK {
			t.Errorf("alpn %s: err = %v, wantOK %v", tc.alpn, err, tc.wantOK)
		}
	}
}
