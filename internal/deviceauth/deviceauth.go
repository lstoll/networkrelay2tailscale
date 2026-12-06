// Package deviceauth verifies device client certificates presented to the
// relay and extracts the device identity from them.
//
// Certificate contract (shared with the enrollment/CA service):
//
//   - chains to one of the configured trust anchors (a device-only CA bundle)
//   - EKU clientAuth, KeyUsage digitalSignature, ECDSA P-256 or P-384 key
//   - currently within its validity window (devices never renew on their own
//     and keep presenting expired certificates)
//   - exactly one URI SAN of the form
//     urn:lds.li:device:v1:<user>:<device-id>
package deviceauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// URIPrefix identifies device identity URI SANs.
const URIPrefix = "urn:lds.li:device:"

// oidUID is the LDAP userid attribute (0.9.2342.19200300.100.1.1).
var oidUID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}

var (
	userRE   = regexp.MustCompile(`^[a-z0-9._-]+$`)
	deviceRE = regexp.MustCompile(`^[A-Z0-9]+$`)
)

// Identity is the verified identity of a device.
type Identity struct {
	User     string
	DeviceID string
	URI      string

	Serial   string // leaf serial, hex
	AKI      string // leaf authority key identifier, hex
	NotAfter time.Time
	Subject  string

	// Display-only, from the subject (CN = device name, UID = username).
	// Never use these for authorization.
	DisplayName string
	Username    string
}

// Denylist blocks devices (by device-id, which also blocks future
// re-enrollments) or individual certificates (by issuer AKI + serial).
type Denylist struct {
	Devices map[string]bool // device-id
	Certs   map[string]bool // "<aki hex>:<serial hex>", lowercase
}

// Verifier checks device certificates.
type Verifier struct {
	roots *x509.CertPool
	deny  Denylist
	now   func() time.Time
}

// NewVerifier builds a verifier trusting every certificate in caPEM.
func NewVerifier(caPEM []byte, deny Denylist) (*Verifier, error) {
	pool := x509.NewCertPool()
	n := 0
	for rest := caPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA certificate: %w", err)
		}
		if !c.IsCA {
			return nil, fmt.Errorf("CA bundle entry %q is not a CA", c.Subject)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, errors.New("CA bundle contains no certificates")
	}
	return &Verifier{roots: pool, deny: deny, now: time.Now}, nil
}

// Error is a verification failure. Identity is populated as far as it could
// be parsed (unverified), for logging only.
type Error struct {
	Reason   string
	Identity *Identity
}

func (e *Error) Error() string { return e.Reason }

// Verify checks the presented chain (leaf first) and returns the identity.
func (v *Verifier) Verify(chain []*x509.Certificate) (*Identity, error) {
	if len(chain) == 0 {
		return nil, &Error{Reason: "no client certificate"}
	}
	leaf := chain[0]
	id, idErr := parseIdentity(leaf)
	fail := func(format string, a ...any) error {
		return &Error{Reason: fmt.Sprintf(format, a...), Identity: id}
	}

	now := v.now()
	if now.Before(leaf.NotBefore) {
		return nil, fail("certificate not yet valid (notBefore %s)", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return nil, fail("certificate expired (notAfter %s)", leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fail("chain verification: %v", err)
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fail("missing digitalSignature key usage")
	}
	pk, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	// P-384 is current issuance; P-256 remains for devices enrolled before
	// the switch until their certs expire.
	if !ok || (pk.Curve != elliptic.P256() && pk.Curve != elliptic.P384()) {
		return nil, fail("key is not ECDSA P-256 or P-384")
	}
	if idErr != nil {
		return nil, fail("identity: %v", idErr)
	}
	if v.deny.Devices[id.DeviceID] {
		return nil, fail("device denylisted")
	}
	if v.deny.Certs[id.AKI+":"+id.Serial] {
		return nil, fail("certificate denylisted")
	}
	return id, nil
}

func parseIdentity(leaf *x509.Certificate) (*Identity, error) {
	id := &Identity{
		Serial:   hex.EncodeToString(leaf.SerialNumber.Bytes()),
		AKI:      hex.EncodeToString(leaf.AuthorityKeyId),
		NotAfter: leaf.NotAfter,
		Subject:  leaf.Subject.String(),

		DisplayName: leaf.Subject.CommonName,
	}
	for _, n := range leaf.Subject.Names {
		if n.Type.Equal(oidUID) {
			if v, ok := n.Value.(string); ok {
				id.Username = v
			}
		}
	}
	var matches []string
	for _, u := range leaf.URIs {
		if s := u.String(); strings.HasPrefix(s, URIPrefix) {
			matches = append(matches, s)
		}
	}
	switch len(matches) {
	case 0:
		return id, errors.New("no device URI SAN")
	case 1:
	default:
		return id, fmt.Errorf("%d device URI SANs, want exactly 1", len(matches))
	}
	id.URI = matches[0]
	f := strings.Split(id.URI, ":")
	if len(f) != 6 {
		return id, fmt.Errorf("device URI %q: %d fields, want 6", id.URI, len(f))
	}
	if f[3] != "v1" {
		return id, fmt.Errorf("device URI %q: unsupported version %q", id.URI, f[3])
	}
	if !userRE.MatchString(f[4]) || !deviceRE.MatchString(f[5]) {
		return id, fmt.Errorf("device URI %q: malformed user or device-id", id.URI)
	}
	id.User, id.DeviceID = f[4], f[5]
	return id, nil
}
