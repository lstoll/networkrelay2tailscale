// Package awsstore provides the AWS pieces of stateless certificate
// management: credentials from the Fly machine's OIDC token, an S3 object
// store and Route 53 TXT records for ACME DNS-01.
package awsstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"lds.li/networkrelay2tailscale/internal/certmgr"
)

// TokenFunc returns an OIDC ID token for the given audience.
type TokenFunc func(ctx context.Context, aud string) (string, error)

// Config returns an aws.Config whose credentials come from assuming roleARN
// with a web identity token (audience sts.amazonaws.com) from token.
// Credentials are cached and refreshed before they expire.
func Config(region, roleARN, sessionName string, token TokenFunc) aws.Config {
	stsClient := sts.New(sts.Options{Region: region})
	provider := stscreds.NewWebIdentityRoleProvider(stsClient, roleARN, tokenRetriever(token), func(o *stscreds.WebIdentityRoleOptions) {
		o.RoleSessionName = sessionName
	})
	return aws.Config{Region: region, Credentials: aws.NewCredentialsCache(provider)}
}

type tokenRetriever TokenFunc

func (t tokenRetriever) GetIdentityToken() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tok, err := t(ctx, "sts.amazonaws.com")
	return []byte(tok), err
}

// S3 implements certmgr.Blobs on a bucket prefix.
type S3 struct {
	Client *s3.Client
	Bucket string
	Prefix string
}

func (s *S3) key(name string) string { return path.Join(s.Prefix, name) }

func (s *S3) Get(ctx context.Context, name string) ([]byte, error) {
	out, err := s.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.Bucket, Key: aws.String(s.key(name))})
	if err != nil {
		var nsk *s3types.NoSuchKey
		if errors.As(err, &nsk) {
			return nil, certmgr.ErrNotFound
		}
		return nil, fmt.Errorf("s3 get %s: %w", name, err)
	}
	defer func() { _ = out.Body.Close() }()
	return io.ReadAll(io.LimitReader(out.Body, 1<<20))
}

func (s *S3) Put(ctx context.Context, name string, data []byte) error {
	_, err := s.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: &s.Bucket, Key: aws.String(s.key(name)), Body: bytes.NewReader(data)})
	if err != nil {
		return fmt.Errorf("s3 put %s: %w", name, err)
	}
	return nil
}

func (s *S3) PutIfAbsent(ctx context.Context, name string, data []byte) (bool, error) {
	_, err := s.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.Bucket, Key: aws.String(s.key(name)), Body: bytes.NewReader(data),
		IfNoneMatch: aws.String("*"),
	})
	if err == nil {
		return true, nil
	}
	var re interface{ HTTPStatusCode() int }
	if errors.As(err, &re) && (re.HTTPStatusCode() == http.StatusPreconditionFailed || re.HTTPStatusCode() == http.StatusConflict) {
		return false, nil
	}
	return false, fmt.Errorf("s3 conditional put %s: %w", name, err)
}

func (s *S3) Delete(ctx context.Context, name string) error {
	_, err := s.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.Bucket, Key: aws.String(s.key(name))})
	if err != nil {
		return fmt.Errorf("s3 delete %s: %w", name, err)
	}
	return nil
}

// Route53 implements acmedns.DNS for one hosted zone.
type Route53 struct {
	Client *route53.Client
	ZoneID string
	// Poll is the GetChange polling interval (default 5s).
	Poll time.Duration
}

func (r *Route53) change(ctx context.Context, action r53types.ChangeAction, fqdn, value string) (*string, error) {
	out, err := r.Client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: &r.ZoneID,
		ChangeBatch: &r53types.ChangeBatch{Changes: []r53types.Change{{
			Action: action,
			ResourceRecordSet: &r53types.ResourceRecordSet{
				Name:            aws.String(strings.TrimSuffix(fqdn, ".") + "."),
				Type:            r53types.RRTypeTxt,
				TTL:             aws.Int64(60),
				ResourceRecords: []r53types.ResourceRecord{{Value: aws.String(strconv.Quote(value))}},
			},
		}}},
	})
	if err != nil {
		return nil, err
	}
	return out.ChangeInfo.Id, nil
}

func (r *Route53) SetTXT(ctx context.Context, fqdn, value string) error {
	id, err := r.change(ctx, r53types.ChangeActionUpsert, fqdn, value)
	if err != nil {
		return fmt.Errorf("route53 upsert: %w", err)
	}
	poll := r.Poll
	if poll == 0 {
		poll = 5 * time.Second
	}
	for {
		out, err := r.Client.GetChange(ctx, &route53.GetChangeInput{Id: id})
		if err != nil {
			return fmt.Errorf("route53 get change: %w", err)
		}
		if out.ChangeInfo.Status == r53types.ChangeStatusInsync {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

func (r *Route53) DeleteTXT(ctx context.Context, fqdn, value string) error {
	_, err := r.change(ctx, r53types.ChangeActionDelete, fqdn, value)
	var ae smithy.APIError
	if errors.As(err, &ae) && ae.ErrorCode() == "InvalidChangeBatch" {
		return nil // already gone
	}
	if err != nil {
		return fmt.Errorf("route53 delete: %w", err)
	}
	return nil
}
