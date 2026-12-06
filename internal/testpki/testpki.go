// Package testpki builds throwaway CAs and device certificates for tests.
package testpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

// CA is a test certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// PEM returns the CA cert as PEM.
func (c *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Cert.Raw})
}

var serial int64 = 1

func nextSerial() *big.Int { serial++; return big.NewInt(serial) }

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// NewRoot creates a self-signed P-256 CA.
func NewRoot(t testing.TB, cn string) *CA {
	return NewRootWithKey(t, cn, newKey(t))
}

// NewRootWithKey creates a self-signed CA with the given key.
func NewRootWithKey(t testing.TB, cn string, k crypto.Signer) *CA {
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: k}
}

// Intermediate creates a CA signed by c.
func (c *CA) Intermediate(t testing.TB, cn string) *CA {
	k := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, k.Public(), c.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &CA{Cert: cert, Key: k}
}

// LeafOpts customises a device leaf. Zero value = a valid device cert.
type LeafOpts struct {
	URIs      []string // default: urn:lds.li:device:v1:alice:C02XYZ
	NotBefore time.Time
	NotAfter  time.Time
	EKU       []x509.ExtKeyUsage // default clientAuth
	KeyUsage  x509.KeyUsage      // default digitalSignature
	Key       crypto.Signer      // default P-384 (the device-cert contract)
}

// Leaf issues a device cert and returns it as a tls.Certificate (leaf + c).
func (c *CA) Leaf(t testing.TB, o LeafOpts) tls.Certificate {
	if o.URIs == nil {
		o.URIs = []string{"urn:lds.li:device:v1:alice:C02XYZ"}
	}
	if o.NotBefore.IsZero() {
		o.NotBefore = time.Now().Add(-time.Hour)
	}
	if o.NotAfter.IsZero() {
		o.NotAfter = time.Now().Add(time.Hour)
	}
	if o.EKU == nil {
		o.EKU = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if o.KeyUsage == 0 {
		o.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if o.Key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		o.Key = k
	}
	var uris []*url.URL
	for _, s := range o.URIs {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{CommonName: "test device", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "alice"},
		}},
		NotBefore:   o.NotBefore,
		NotAfter:    o.NotAfter,
		ExtKeyUsage: o.EKU,
		KeyUsage:    o.KeyUsage,
		URIs:        uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, o.Key.Public(), c.Key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der, c.Cert.Raw}, PrivateKey: o.Key, Leaf: leaf}
}

// Chain parses a tls.Certificate's chain.
func Chain(t testing.TB, c tls.Certificate) []*x509.Certificate {
	var out []*x509.Certificate
	for _, d := range c.Certificate {
		x, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}
