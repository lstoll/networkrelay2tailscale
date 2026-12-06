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
	"path/filepath"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"lds.li/networkrelay2tailscale/internal/acmedns"
	"lds.li/networkrelay2tailscale/internal/awsstore"
	"lds.li/networkrelay2tailscale/internal/certmgr"
	"lds.li/networkrelay2tailscale/internal/deviceauth"
	"lds.li/networkrelay2tailscale/internal/flyoidc"
	"lds.li/networkrelay2tailscale/internal/sealed"
)

const accountKeyName = "acme-account.key"

// serverCerts configures how tlsCfg obtains the relay's server certificate:
//   - NR_TLS_CERT/NR_TLS_KEY: static files.
//   - NR_CERT_BUCKET: shared, encrypted in S3, issued via DNS-01 on Route 53
//     (stateless; any number of machines).
//   - otherwise: autocert with TLS-ALPN-01 and a cache in NR_STATE_DIR
//     (one machine with a volume).
func serverCerts(ctx context.Context, log *slog.Logger, tlsCfg *tls.Config, stateDir string) error {
	if certFile, keyFile := os.Getenv("NR_TLS_CERT"), os.Getenv("NR_TLS_KEY"); certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("load server cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
		return nil
	}
	host := os.Getenv("NR_HOSTNAME")
	if host == "" {
		return errors.New("NR_HOSTNAME (or NR_TLS_CERT/NR_TLS_KEY) is required")
	}
	if os.Getenv("NR_CERT_BUCKET") != "" {
		m, err := s3CertManager(ctx, log, host, os.Getenv("NR_CERT_PREFIX"), env("NR_ACME_DIRECTORY", acme.LetsEncryptURL))
		if err != nil {
			return err
		}
		tlsCfg.GetCertificate = m.GetCertificate
		go func() {
			// Blocks until a certificate is available; until then
			// handshakes fail. Listening early keeps health checks
			// passing during first issuance.
			if err := m.Start(ctx); err != nil && ctx.Err() == nil {
				log.Error("certificate manager stopped", slog.Any("err", err))
			}
		}()
		return nil
	}
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(host),
		Cache:      autocert.DirCache(filepath.Join(stateDir, "acme")),
		Email:      os.Getenv("NR_ACME_EMAIL"),
	}
	tlsCfg.GetCertificate = m.GetCertificate
	tlsCfg.NextProtos = append(tlsCfg.NextProtos, acme.ALPNProto)
	return nil
}

func s3CertManager(ctx context.Context, log *slog.Logger, host, prefix, directory string) (*certmgr.Manager, error) {
	var missing []string
	get := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			missing = append(missing, k)
		}
		return v
	}
	bucket, region := get("NR_CERT_BUCKET"), get("NR_CERT_BUCKET_REGION")
	roleARN, zoneID := get("NR_AWS_ROLE_ARN"), get("NR_ROUTE53_ZONE_ID")
	sealKey := get("NR_CERT_SEAL_KEY")
	if len(missing) > 0 {
		return nil, fmt.Errorf("NR_CERT_BUCKET set but missing %v", missing)
	}
	key, err := sealed.ParseKey(sealKey)
	if err != nil {
		return nil, fmt.Errorf("NR_CERT_SEAL_KEY: %w", err)
	}
	sealer, err := sealed.New(key)
	if err != nil {
		return nil, err
	}
	if prefix == "" {
		prefix = host
	}

	fly := &flyoidc.Client{}
	session := "networkrelay2tailscale-" + env("FLY_MACHINE_ID", "local")
	s3cfg := awsstore.Config(region, roleARN, session, fly.Token)
	r53cfg := s3cfg.Copy()
	r53cfg.Region = "us-east-1" // Route 53 is global
	blobs := &awsstore.S3{Client: s3.NewFromConfig(s3cfg), Bucket: bucket, Prefix: prefix}

	actx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	accountKey, err := certmgr.LoadOrCreateKey(actx, blobs, sealer, accountKeyName)
	if err != nil {
		return nil, fmt.Errorf("acme account key: %w", err)
	}
	log.Info("certificates from S3", slog.String("bucket", bucket), slog.String("prefix", prefix), slog.String("acme", directory))
	return &certmgr.Manager{
		Host:   host,
		Blobs:  blobs,
		Sealer: sealer,
		Log:    log,
		Issuer: &acmedns.Issuer{
			Client: &acme.Client{Key: accountKey, DirectoryURL: directory},
			Email:  os.Getenv("NR_ACME_EMAIL"),
			DNS:    &awsstore.Route53{Client: route53.NewFromConfig(r53cfg), ZoneID: zoneID},
			Log:    log,
		},
	}, nil
}

// acmeStagingTest exercises the whole S3/DNS-01 path against Let's Encrypt
// staging under a separate prefix, leaving the real certificate alone:
//
//	fly ssh console -C "networkrelay2tailscale acme-staging-test"
func acmeStagingTest(log *slog.Logger) error {
	host := os.Getenv("NR_HOSTNAME")
	if host == "" {
		return errors.New("NR_HOSTNAME is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	m, err := s3CertManager(ctx, log, host, "staging-test/"+host, "https://acme-staging-v02.api.letsencrypt.org/directory")
	if err != nil {
		return err
	}
	// Force a fresh issuance.
	if err := m.Blobs.Delete(ctx, "cert"); err != nil {
		return err
	}
	if err := m.Start(ctx); err != nil {
		return err
	}
	c := m.Current()
	fmt.Printf("OK: staging cert for %v, issuer %q, serial %x, key %T, not after %s\n",
		c.Leaf.DNSNames, c.Leaf.Issuer.CommonName, c.Leaf.SerialNumber, c.Leaf.PublicKey, c.Leaf.NotAfter.Format(time.RFC3339))
	return nil
}

// connLogger logs each device connection's lifetime: devices hold one
// long-lived connection, which decides whether a machine can idle.
type connLogger struct {
	log      *slog.Logger
	verifier *deviceauth.Verifier
	open     sync.Map // net.Conn -> time.Time
}

func (l *connLogger) ConnState(c net.Conn, s http.ConnState) {
	switch s {
	case http.StateNew:
		l.open.Store(c, time.Now())
	case http.StateClosed, http.StateHijacked:
		v, ok := l.open.LoadAndDelete(c)
		if !ok {
			return
		}
		attrs := []any{slog.Duration("dur", time.Since(v.(time.Time)).Round(time.Second))}
		tc, ok := c.(*tls.Conn)
		if !ok {
			return
		}
		cs := tc.ConnectionState()
		if !cs.HandshakeComplete || len(cs.PeerCertificates) == 0 {
			return
		}
		if id, err := l.verifier.Verify(cs.PeerCertificates); err == nil {
			attrs = append(attrs, slog.String("device", id.DeviceID), slog.String("user", id.User), slog.String("proto", cs.NegotiatedProtocol))
		} else {
			var ve *deviceauth.Error
			if errors.As(err, &ve) && ve.Identity != nil {
				attrs = append(attrs, slog.String("device", ve.Identity.DeviceID))
			}
		}
		l.log.Info("device connection closed", attrs...)
	}
}
