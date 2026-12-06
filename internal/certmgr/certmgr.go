// Package certmgr keeps the relay's server certificate in shared storage so
// any number of stateless machines can serve it.
//
// The certificate and its key are stored as one sealed (encrypted) blob.
// Machines load it at start and re-check periodically; when it nears expiry,
// whichever machine takes the storage lock renews it and writes it back.
package certmgr

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"sync/atomic"
	"time"

	"lds.li/networkrelay2tailscale/internal/sealed"
)

// ErrNotFound is returned by Blobs.Get for a missing object.
var ErrNotFound = errors.New("certmgr: not found")

// Blobs is the shared object store.
type Blobs interface {
	Get(ctx context.Context, name string) ([]byte, error)
	Put(ctx context.Context, name string, data []byte) error
	// PutIfAbsent writes only if name doesn't exist, reporting whether it
	// wrote.
	PutIfAbsent(ctx context.Context, name string, data []byte) (bool, error)
	Delete(ctx context.Context, name string) error
}

// Issuer obtains a certificate chain (leaf first, DER) for host and key.
type Issuer interface {
	Issue(ctx context.Context, host string, key crypto.Signer) ([][]byte, error)
}

const (
	certName = "cert"
	lockName = "renew.lock"
)

// Manager serves and renews the certificate for Host.
type Manager struct {
	Host   string
	Blobs  Blobs
	Sealer *sealed.Sealer
	Issuer Issuer
	Log    *slog.Logger

	// RenewBefore is how long before expiry to renew (default 30 days).
	RenewBefore time.Duration
	// CheckEvery is how often to re-read storage and check expiry
	// (default 6h, jittered).
	CheckEvery time.Duration
	// LockTTL is how long a renewal lock is honoured before another machine
	// may take it over (default 15m).
	LockTTL time.Duration
	// RetryEvery is how often to retry while no certificate is available
	// (default 30s).
	RetryEvery time.Duration

	now  func() time.Time
	cert atomic.Pointer[tls.Certificate]
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := m.cert.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("certmgr: no certificate yet")
}

// Current returns the certificate being served, or nil.
func (m *Manager) Current() *tls.Certificate { return m.cert.Load() }

// Start loads (or obtains) a certificate, blocking until one is available or
// ctx ends, then keeps it fresh in the background until ctx ends.
func (m *Manager) Start(ctx context.Context) error {
	for {
		m.check(ctx)
		if m.cert.Load() != nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.retryEvery()):
		}
	}
	go m.loop(ctx)
	return nil
}

func (m *Manager) loop(ctx context.Context) {
	for {
		every := m.CheckEvery
		if every == 0 {
			every = 6 * time.Hour
		}
		// Retry sooner if the cert we hold is already due (a renewal by us
		// or another machine hasn't landed yet).
		if m.due(m.cert.Load()) {
			every = min(every, m.retryEvery()*10)
		}
		jitter := time.Duration(mrand.Int64N(int64(every / 10)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(every + jitter):
		}
		m.check(ctx)
	}
}

// check refreshes from storage and renews if due. Errors are logged; the
// current certificate keeps being served.
func (m *Manager) check(ctx context.Context) {
	stored, err := m.load(ctx)
	switch {
	case errors.Is(err, ErrNotFound):
		m.log().Info("no stored certificate", slog.String("host", m.Host))
	case err != nil:
		m.log().Warn("loading stored certificate failed", slog.Any("err", err))
	default:
		m.set(stored, "loaded")
	}
	if !m.due(m.cert.Load()) {
		return
	}
	if err := m.renew(ctx); err != nil {
		m.log().Warn("certificate renewal failed", slog.Any("err", err))
	}
}

func (m *Manager) set(c *tls.Certificate, how string) {
	if cur := m.cert.Load(); cur != nil && cur.Leaf.NotAfter.Equal(c.Leaf.NotAfter) && cur.Leaf.SerialNumber.Cmp(c.Leaf.SerialNumber) == 0 {
		return
	}
	m.cert.Store(c)
	m.log().Info("certificate "+how, slog.String("host", m.Host),
		slog.String("serial", c.Leaf.SerialNumber.Text(16)), slog.Time("not_after", c.Leaf.NotAfter))
}

func (m *Manager) due(c *tls.Certificate) bool {
	if c == nil {
		return true
	}
	rb := m.RenewBefore
	if rb == 0 {
		rb = 30 * 24 * time.Hour
	}
	return m.clock().Add(rb).After(c.Leaf.NotAfter)
}

type lockInfo struct {
	Holder  string    `json:"holder"`
	Expires time.Time `json:"expires"`
}

func (m *Manager) renew(ctx context.Context) error {
	ok, err := m.lock(ctx)
	if err != nil {
		return err
	}
	if !ok {
		m.log().Info("another machine is renewing the certificate")
		return nil
	}
	defer func() {
		if err := m.Blobs.Delete(context.WithoutCancel(ctx), lockName); err != nil {
			m.log().Warn("releasing renewal lock failed", slog.Any("err", err))
		}
	}()
	// Re-read under the lock: another machine may have just renewed.
	if c, err := m.load(ctx); err == nil && !m.due(c) {
		m.set(c, "loaded")
		return nil
	}

	m.log().Info("requesting certificate", slog.String("host", m.Host))
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	chain, err := m.Issuer.Issue(ctx, m.Host, key)
	if err != nil {
		return fmt.Errorf("issue: %w", err)
	}
	c, err := m.build(chain, key)
	if err != nil {
		return err
	}
	data, err := encode(chain, key)
	if err != nil {
		return err
	}
	if err := m.Blobs.Put(ctx, certName, m.Sealer.Seal(certName, data)); err != nil {
		// Still serve it; the next check will retry storing via renewal
		// on another machine if needed.
		m.set(c, "issued (not stored)")
		return fmt.Errorf("store: %w", err)
	}
	m.set(c, "issued")
	return nil
}

func (m *Manager) lock(ctx context.Context) (bool, error) {
	host, _ := os.Hostname()
	ttl := m.LockTTL
	if ttl == 0 {
		ttl = 15 * time.Minute
	}
	info, _ := json.Marshal(lockInfo{Holder: host, Expires: m.clock().Add(ttl)})
	for attempt := 0; attempt < 2; attempt++ {
		ok, err := m.Blobs.PutIfAbsent(ctx, lockName, info)
		if err != nil || ok {
			return ok, err
		}
		b, err := m.Blobs.Get(ctx, lockName)
		if errors.Is(err, ErrNotFound) {
			continue // released meanwhile
		}
		if err != nil {
			return false, err
		}
		var cur lockInfo
		if json.Unmarshal(b, &cur) == nil && m.clock().Before(cur.Expires) {
			return false, nil
		}
		m.log().Warn("taking over stale renewal lock", slog.String("holder", cur.Holder), slog.Time("expired", cur.Expires))
		if err := m.Blobs.Delete(ctx, lockName); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (m *Manager) load(ctx context.Context) (*tls.Certificate, error) {
	blob, err := m.Blobs.Get(ctx, certName)
	if err != nil {
		return nil, err
	}
	data, err := m.Sealer.Open(certName, blob)
	if err != nil {
		return nil, err
	}
	chain, key, err := decode(data)
	if err != nil {
		return nil, err
	}
	return m.build(chain, key)
}

func (m *Manager) build(chain [][]byte, key crypto.Signer) (*tls.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("certmgr: empty chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(m.Host); err != nil {
		return nil, fmt.Errorf("certmgr: stored certificate: %w", err)
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return nil, errors.New("certmgr: certificate and key don't match")
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ak, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ak.Equal(b)
}

// encode stores the key and chain as PEM, key first.
func encode(chain [][]byte, key crypto.Signer) ([]byte, error) {
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	for _, c := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return out, nil
}

func decode(data []byte) ([][]byte, crypto.Signer, error) {
	var chain [][]byte
	var key crypto.Signer
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		switch b.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, nil, err
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, nil, errors.New("certmgr: key is not a signer")
			}
			key = s
		case "CERTIFICATE":
			chain = append(chain, b.Bytes)
		}
	}
	if key == nil || len(chain) == 0 {
		return nil, nil, errors.New("certmgr: stored blob missing key or certificate")
	}
	return chain, key, nil
}

// LoadOrCreateKey returns the sealed P-384 key stored under name, creating
// it if absent (race-safe across machines).
func LoadOrCreateKey(ctx context.Context, blobs Blobs, s *sealed.Sealer, name string) (crypto.Signer, error) {
	for attempt := 0; attempt < 2; attempt++ {
		blob, err := blobs.Get(ctx, name)
		if err == nil {
			data, err := s.Open(name, blob)
			if err != nil {
				return nil, err
			}
			k, err := x509.ParsePKCS8PrivateKey(data)
			if err != nil {
				return nil, err
			}
			signer, ok := k.(crypto.Signer)
			if !ok {
				return nil, errors.New("certmgr: stored key is not a signer")
			}
			return signer, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		ok, err := blobs.PutIfAbsent(ctx, name, s.Seal(name, der))
		if err != nil {
			return nil, err
		}
		if ok {
			return k, nil
		}
		// Lost the race: read the winner's key.
	}
	return nil, fmt.Errorf("certmgr: could not load or create %s", name)
}

func (m *Manager) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *Manager) retryEvery() time.Duration {
	if m.RetryEvery != 0 {
		return m.RetryEvery
	}
	return 30 * time.Second
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}
