package sealed

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func key(t *testing.T) []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRoundTripAndBinding(t *testing.T) {
	s, err := New(key(t))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("-----BEGIN EC PRIVATE KEY-----")
	blob := s.Seal("cert", msg)
	if bytes.Contains(blob, msg) {
		t.Fatal("plaintext visible in blob")
	}
	got, err := s.Open("cert", blob)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if bytes.Equal(blob, s.Seal("cert", msg)) {
		t.Fatal("nonce reused")
	}
	if _, err := s.Open("acme-account", blob); err == nil {
		t.Fatal("opened under a different name")
	}
	tampered := bytes.Clone(blob)
	tampered[len(tampered)-1] ^= 1
	if _, err := s.Open("cert", tampered); err == nil {
		t.Fatal("opened tampered blob")
	}
	other, _ := New(key(t))
	if _, err := other.Open("cert", blob); err == nil {
		t.Fatal("opened with another key")
	}
	for _, b := range [][]byte{nil, {1}, append([]byte{2}, blob[1:]...)} {
		if _, err := s.Open("cert", b); err == nil {
			t.Fatalf("opened malformed blob %x", b)
		}
	}
}

func TestKeys(t *testing.T) {
	if _, err := New(make([]byte, 16)); err == nil {
		t.Fatal("accepted 16-byte key")
	}
	k := key(t)
	for _, s := range []string{
		base64.StdEncoding.EncodeToString(k),
		base64.RawURLEncoding.EncodeToString(k) + "\n",
	} {
		got, err := ParseKey(s)
		if err != nil || !bytes.Equal(got, k) {
			t.Fatalf("ParseKey(%q) = %x, %v", s, got, err)
		}
	}
	if _, err := ParseKey(base64.StdEncoding.EncodeToString(k[:16])); err == nil {
		t.Fatal("accepted short key")
	}
	if _, err := ParseKey("not base64!"); err == nil {
		t.Fatal("accepted garbage")
	}
}
