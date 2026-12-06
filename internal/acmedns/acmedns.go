// Package acmedns obtains certificates from an ACME CA using the DNS-01
// challenge, so issuance doesn't depend on which machine behind an anycast
// address receives the CA's validation connection.
package acmedns

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// DNS publishes and removes TXT records.
type DNS interface {
	// SetTXT creates or replaces the TXT record at fqdn and returns once
	// the change is live on the authoritative servers.
	SetTXT(ctx context.Context, fqdn, value string) error
	DeleteTXT(ctx context.Context, fqdn, value string) error
}

// Issuer implements certmgr.Issuer.
type Issuer struct {
	Client *acme.Client // Key and DirectoryURL set
	Email  string
	DNS    DNS
	Log    *slog.Logger

	regOnce sync.Mutex
	reg     bool
}

func (i *Issuer) register(ctx context.Context) error {
	i.regOnce.Lock()
	defer i.regOnce.Unlock()
	if i.reg {
		return nil
	}
	acct := &acme.Account{}
	if i.Email != "" {
		acct.Contact = []string{"mailto:" + i.Email}
	}
	if _, err := i.Client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("register: %w", err)
	}
	i.reg = true
	return nil
}

// Issue obtains a certificate chain for host bound to key.
func (i *Issuer) Issue(ctx context.Context, host string, key crypto.Signer) ([][]byte, error) {
	if err := i.register(ctx); err != nil {
		return nil, err
	}
	order, err := i.Client.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := i.authorize(ctx, u); err != nil {
			return nil, err
		}
	}
	if _, err := i.Client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("wait order: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: host},
		DNSNames: []string{host},
	}, key)
	if err != nil {
		return nil, err
	}
	der, _, err := i.Client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("finalize: %w", err)
	}
	return der, nil
}

func (i *Issuer) authorize(ctx context.Context, url string) error {
	az, err := i.Client.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}
	if az.Status == acme.StatusValid {
		return nil
	}
	var chal *acme.Challenge
	for _, c := range az.Challenges {
		if c.Type == "dns-01" {
			chal = c
			break
		}
	}
	if chal == nil {
		return fmt.Errorf("no dns-01 challenge offered for %s", az.Identifier.Value)
	}
	val, err := i.Client.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return err
	}
	fqdn := "_acme-challenge." + az.Identifier.Value
	t0 := time.Now()
	if err := i.DNS.SetTXT(ctx, fqdn, val); err != nil {
		return fmt.Errorf("publish %s: %w", fqdn, err)
	}
	i.log().Info("dns-01 record published", slog.String("name", fqdn), slog.Duration("took", time.Since(t0).Round(time.Millisecond)))
	defer func() {
		if err := i.DNS.DeleteTXT(context.WithoutCancel(ctx), fqdn, val); err != nil {
			i.log().Warn("removing dns-01 record failed", slog.String("name", fqdn), slog.Any("err", err))
		}
	}()
	if _, err := i.Client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	if _, err := i.Client.WaitAuthorization(ctx, az.URI); err != nil {
		return fmt.Errorf("validation: %w", err)
	}
	return nil
}

func (i *Issuer) log() *slog.Logger {
	if i.Log != nil {
		return i.Log
	}
	return slog.Default()
}
