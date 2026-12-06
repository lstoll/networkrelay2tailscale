package certmgr

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lds.li/networkrelay2tailscale/internal/sealed"
)

type memBlobs struct {
	mu   sync.Mutex
	m    map[string][]byte
	puts atomic.Int32
}

func (b *memBlobs) Get(_ context.Context, n string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.m[n]
	if !ok {
		return nil, ErrNotFound
	}
	return bytes.Clone(d), nil
}

func (b *memBlobs) Put(_ context.Context, n string, d []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string][]byte{}
	}
	b.m[n] = bytes.Clone(d)
	b.puts.Add(1)
	return nil
}

func (b *memBlobs) PutIfAbsent(_ context.Context, n string, d []byte) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string][]byte{}
	}
	if _, ok := b.m[n]; ok {
		return false, nil
	}
	b.m[n] = bytes.Clone(d)
	return true, nil
}

func (b *memBlobs) Delete(_ context.Context, n string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, n)
	return nil
}

// fakeIssuer signs leaves with a throwaway CA.
type fakeIssuer struct {
	t        *testing.T
	ca       *x509.Certificate
	caKey    crypto.Signer
	validFor time.Duration
	issued   atomic.Int32
	keyCurve atomic.Value
	gate     chan struct{}
	fail     error
}

func newIssuer(t *testing.T) *fakeIssuer {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	ca, _ := x509.ParseCertificate(der)
	return &fakeIssuer{t: t, ca: ca, caKey: k, validFor: 90 * 24 * time.Hour}
}

func (f *fakeIssuer) Issue(ctx context.Context, host string, key crypto.Signer) ([][]byte, error) {
	if f.gate != nil {
		<-f.gate
	}
	if f.fail != nil {
		return nil, f.fail
	}
	f.issued.Add(1)
	if pk, ok := key.Public().(*ecdsa.PublicKey); ok {
		f.keyCurve.Store(pk.Curve.Params().Name)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(f.validFor),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.ca, key.Public(), f.caKey)
	if err != nil {
		return nil, err
	}
	return [][]byte{der, f.ca.Raw}, nil
}

func sealer(t *testing.T) *sealed.Sealer {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	s, err := sealed.New(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newMgr(b Blobs, s *sealed.Sealer, iss Issuer) *Manager {
	return &Manager{Host: "relay.example.com", Blobs: b, Sealer: s, Issuer: iss,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), RetryEvery: 10 * time.Millisecond}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestIssueStoreAndLoad(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	m := newMgr(b, s, iss)
	if _, err := m.GetCertificate(nil); err == nil {
		t.Fatal("certificate before Start")
	}
	if err := m.Start(ctx(t)); err != nil {
		t.Fatal(err)
	}
	c, err := m.GetCertificate(nil)
	if err != nil || c.Leaf.DNSNames[0] != "relay.example.com" {
		t.Fatalf("cert = %v, %v", c, err)
	}
	if got := iss.keyCurve.Load(); got != "P-384" {
		t.Fatalf("server key curve = %v, want P-384", got)
	}
	// Stored encrypted: no PEM in the blob.
	if blob, _ := b.Get(context.Background(), certName); bytes.Contains(blob, []byte("PRIVATE KEY")) || bytes.Contains(blob, []byte("CERTIFICATE")) {
		t.Fatal("stored blob is not encrypted")
	}
	if _, ok := b.m[lockName]; ok {
		t.Fatal("lock not released")
	}

	// A second machine loads it without issuing.
	m2 := newMgr(b, s, iss)
	if err := m2.Start(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if iss.issued.Load() != 1 {
		t.Fatalf("issued %d times, want 1", iss.issued.Load())
	}
	if m2.Current().Leaf.SerialNumber.Cmp(c.Leaf.SerialNumber) != 0 {
		t.Fatal("second machine serves a different cert")
	}
}

func TestRenewsWhenDue(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	iss.validFor = 10 * 24 * time.Hour // inside the 30-day renewal window
	m := newMgr(b, s, iss)
	if err := m.Start(ctx(t)); err != nil {
		t.Fatal(err)
	}
	first := m.Current()
	iss.validFor = 90 * 24 * time.Hour
	m.check(ctx(t))
	if iss.issued.Load() != 2 || m.Current() == first {
		t.Fatalf("issued %d, renewed = %v", iss.issued.Load(), m.Current() != first)
	}
	// Not due any more: no further issuance.
	m.check(ctx(t))
	if iss.issued.Load() != 2 {
		t.Fatalf("issued %d, want 2", iss.issued.Load())
	}
}

func TestConcurrentMachinesIssueOnce(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	iss.gate = make(chan struct{})
	var wg sync.WaitGroup
	ms := make([]*Manager, 4)
	for i := range ms {
		ms[i] = newMgr(b, s, iss)
		wg.Go(func() {
			if err := ms[i].Start(ctx(t)); err != nil {
				t.Error(err)
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	close(iss.gate)
	wg.Wait()
	if iss.issued.Load() != 1 {
		t.Fatalf("issued %d times across machines, want 1", iss.issued.Load())
	}
	for _, m := range ms {
		if m.Current() == nil {
			t.Fatal("machine without a cert")
		}
	}
}

func TestStaleLockTakenOver(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	stale, _ := json.Marshal(lockInfo{Holder: "dead-machine", Expires: time.Now().Add(-time.Minute)})
	_ = b.Put(context.Background(), lockName, stale)
	m := newMgr(b, s, iss)
	if err := m.Start(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if iss.issued.Load() != 1 {
		t.Fatal("stale lock blocked issuance")
	}
}

func TestLiveLockRespected(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	live, _ := json.Marshal(lockInfo{Holder: "other", Expires: time.Now().Add(time.Hour)})
	_ = b.Put(context.Background(), lockName, live)
	m := newMgr(b, s, iss)
	m.check(ctx(t))
	if iss.issued.Load() != 0 || m.Current() != nil {
		t.Fatal("issued despite another machine's live lock")
	}
}

func TestBadStoredBlobs(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	m := newMgr(b, s, iss)
	if err := m.Start(ctx(t)); err != nil {
		t.Fatal(err)
	}
	// Wrong key: a machine with a different sealing key can't use it.
	other := newMgr(b, sealer(t), iss)
	if _, err := other.load(ctx(t)); err == nil {
		t.Fatal("loaded with the wrong sealing key")
	}
	// Cert for another host is refused.
	wrongHost := newMgr(b, s, iss)
	wrongHost.Host = "evil.example.com"
	if _, err := wrongHost.load(ctx(t)); err == nil {
		t.Fatal("loaded a cert for a different host")
	}
}

func TestIssueFailureKeepsServing(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	iss.validFor = 10 * 24 * time.Hour
	m := newMgr(b, s, iss)
	if err := m.Start(ctx(t)); err != nil {
		t.Fatal(err)
	}
	cur := m.Current()
	iss.fail = errors.New("acme down")
	m.check(ctx(t))
	if m.Current() != cur {
		t.Fatal("lost the current cert after a failed renewal")
	}
	if _, ok := b.m[lockName]; ok {
		t.Fatal("lock not released after failure")
	}
}

func TestStartWaitsForCert(t *testing.T) {
	b, s, iss := &memBlobs{}, sealer(t), newIssuer(t)
	iss.fail = errors.New("not yet")
	m := newMgr(b, s, iss)
	c, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := m.Start(c); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Start = %v, want deadline", err)
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	b, s := &memBlobs{}, sealer(t)
	k1, err := LoadOrCreateKey(ctx(t), b, s, "acme-account")
	if err != nil {
		t.Fatal(err)
	}
	if k1.Public().(*ecdsa.PublicKey).Curve != elliptic.P384() {
		t.Fatal("account key not P-384")
	}
	k2, err := LoadOrCreateKey(ctx(t), b, s, "acme-account")
	if err != nil {
		t.Fatal(err)
	}
	if !k1.Public().(*ecdsa.PublicKey).Equal(k2.Public()) {
		t.Fatal("second load returned a different key")
	}
	if _, err := LoadOrCreateKey(ctx(t), b, sealer(t), "acme-account"); err == nil {
		t.Fatal("loaded with the wrong sealing key")
	}
}
