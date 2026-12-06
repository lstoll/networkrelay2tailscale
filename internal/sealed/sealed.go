// Package sealed encrypts blobs at rest with AES-256-GCM.
//
// Each blob is bound to its storage name via the AEAD additional data, so a
// sealed blob can't be swapped in under a different name (e.g. the ACME
// account key served as the TLS key).
//
// Format: version (1 byte, 0x01) || nonce (12 bytes) || ciphertext+tag.
package sealed

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const version = 1

// Sealer seals and opens blobs with one key.
type Sealer struct {
	aead cipher.AEAD
}

// New returns a Sealer for a 32-byte key.
func New(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("sealed: key must be 32 bytes, got %d", len(key))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// ParseKey decodes a base64 (standard or URL, padded or not) 32-byte key.
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil {
			if len(k) != 32 {
				return nil, fmt.Errorf("sealed: key must decode to 32 bytes, got %d", len(k))
			}
			return k, nil
		}
	}
	return nil, errors.New("sealed: key is not valid base64")
}

func aad(name string) []byte { return []byte("networkrelay2tailscale/sealed/v1/" + name) }

// Seal encrypts plaintext for storage under name.
func (s *Sealer) Seal(name string, plaintext []byte) []byte {
	out := make([]byte, 1+s.aead.NonceSize(), 1+s.aead.NonceSize()+len(plaintext)+s.aead.Overhead())
	out[0] = version
	if _, err := rand.Read(out[1:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return s.aead.Seal(out, out[1:], plaintext, aad(name))
}

// Open decrypts a blob stored under name.
func (s *Sealer) Open(name string, blob []byte) ([]byte, error) {
	ns := s.aead.NonceSize()
	if len(blob) < 1+ns+s.aead.Overhead() || blob[0] != version {
		return nil, errors.New("sealed: malformed blob")
	}
	pt, err := s.aead.Open(nil, blob[1:1+ns], blob[1+ns:], aad(name))
	if err != nil {
		return nil, errors.New("sealed: decryption failed (wrong key, wrong name, or tampered)")
	}
	return pt, nil
}
