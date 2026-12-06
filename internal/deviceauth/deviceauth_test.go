package deviceauth_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"lds.li/networkrelay2tailscale/internal/deviceauth"
	"lds.li/networkrelay2tailscale/internal/testpki"
)

func TestVerify(t *testing.T) {
	root := testpki.NewRoot(t, "device root")
	inter := root.Intermediate(t, "device intermediate")
	otherRoot := testpki.NewRoot(t, "other root")
	otherInter := otherRoot.Intermediate(t, "other intermediate")

	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	// Matches the production device CA: self-signed P-384, leaves issued
	// directly, device presents [leaf, CA].
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	deviceCA := testpki.NewRootWithKey(t, "lds.li Device CA", caKey)
	denied := inter.Leaf(t, testpki.LeafOpts{})
	deniedKey := hex.EncodeToString(denied.Leaf.AuthorityKeyId) + ":" + hex.EncodeToString(denied.Leaf.SerialNumber.Bytes())

	for _, tc := range []struct {
		name     string
		trust    []byte
		chain    []*x509.Certificate
		wantErr  string
		wantUser string // default alice
	}{
		{name: "valid, trust root", trust: root.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{}))},
		{name: "valid, trust intermediate", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{}))},
		{name: "valid, multi-CA bundle", trust: append(otherInter.PEM(), inter.PEM()...), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{}))},
		{name: "valid, leaf signed directly by self-signed CA", trust: append(otherRoot.PEM(), root.PEM()...), chain: testpki.Chain(t, root.Leaf(t, testpki.LeafOpts{}))[:1]},
		{name: "valid, P-256 leaf under self-signed P-384 CA (pre-switch enrollments)", trust: append(otherRoot.PEM(), deviceCA.PEM()...), chain: testpki.Chain(t, deviceCA.Leaf(t, testpki.LeafOpts{}))},
		{name: "valid, production shape [P-384 leaf, self-signed P-384 CA]", trust: append(otherRoot.PEM(), deviceCA.PEM()...), chain: testpki.Chain(t, deviceCA.Leaf(t, testpki.LeafOpts{Key: p384}))},
		{name: "valid, P-384 leaf under intermediate", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{Key: p384}))},
		{name: "no cert", trust: inter.PEM(), wantErr: "no client certificate"},
		{name: "wrong CA", trust: inter.PEM(), chain: testpki.Chain(t, otherInter.Leaf(t, testpki.LeafOpts{})), wantErr: "chain verification"},
		{name: "sibling intermediate not trusted", trust: inter.PEM(), chain: testpki.Chain(t, root.Intermediate(t, "sibling").Leaf(t, testpki.LeafOpts{})), wantErr: "chain verification"},
		{name: "expired", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})), wantErr: "expired"},
		{name: "not yet valid", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(2 * time.Hour)})), wantErr: "not yet valid"},
		{name: "serverAuth EKU", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})), wantErr: "chain verification"},
		{name: "no digitalSignature", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{KeyUsage: x509.KeyUsageKeyEncipherment})), wantErr: "digitalSignature"},
		{name: "P-521 key", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{Key: p521})), wantErr: "P-256 or P-384"},
		{name: "Ed25519 key", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{Key: ed})), wantErr: "P-256 or P-384"},
		{name: "no URI SAN", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{}})), wantErr: "no device URI SAN"},
		{name: "unrelated URI SAN ignored", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{"https://example.com", "urn:lds.li:device:v1:alice:C02XYZ"}}))},
		{name: "two URI SANs", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{"urn:lds.li:device:v1:alice:A", "urn:lds.li:device:v1:alice:B"}})), wantErr: "want exactly 1"},
		{name: "too many fields", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{"urn:lds.li:device:v1:alice:C02:X"}})), wantErr: "want 6"},
		{name: "bad version", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{"urn:lds.li:device:v2:alice:C02XYZ"}})), wantErr: "unsupported version"},
		{name: "uppercase user", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{"urn:lds.li:device:v1:Alice:C02XYZ"}})), wantErr: "malformed"},
		{name: "uuid user (passidp sub)", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{"urn:lds.li:device:v1:3f2a9c1e-7b4d-4e8a-9f10-2c3d4e5f6a7b:C02XYZ"}})), wantUser: "3f2a9c1e-7b4d-4e8a-9f10-2c3d4e5f6a7b"},
		{name: "denylisted device", trust: inter.PEM(), chain: testpki.Chain(t, inter.Leaf(t, testpki.LeafOpts{URIs: []string{"urn:lds.li:device:v1:bob:BADDEV"}})), wantErr: "device denylisted"},
		{name: "denylisted cert", trust: inter.PEM(), chain: testpki.Chain(t, denied), wantErr: "certificate denylisted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := deviceauth.NewVerifier(tc.trust, deviceauth.Denylist{
				Devices: map[string]bool{"BADDEV": true},
				Certs:   map[string]bool{deniedKey: true},
			})
			if err != nil {
				t.Fatal(err)
			}
			id, err := v.Verify(tc.chain)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				want := tc.wantUser
				if want == "" {
					want = "alice"
				}
				if id.User != want || id.DeviceID != "C02XYZ" || id.Username != "alice" || id.DisplayName != "test device" {
					t.Fatalf("identity = %+v", id)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestNewVerifierRejectsBadBundles(t *testing.T) {
	if _, err := deviceauth.NewVerifier([]byte("nope"), deviceauth.Denylist{}); err == nil {
		t.Fatal("expected error for empty bundle")
	}
	root := testpki.NewRoot(t, "r")
	leaf := root.Intermediate(t, "i").Leaf(t, testpki.LeafOpts{})
	leafPEM := "-----BEGIN CERTIFICATE-----\n" + b64(leaf.Certificate[0]) + "\n-----END CERTIFICATE-----\n"
	if _, err := deviceauth.NewVerifier([]byte(leafPEM), deviceauth.Denylist{}); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("err = %v, want not a CA", err)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
