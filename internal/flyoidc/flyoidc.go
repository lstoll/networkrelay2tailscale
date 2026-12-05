// Package flyoidc fetches OIDC ID tokens for the current Fly.io machine from
// the machine API socket.
package flyoidc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// DefaultSocket is the Fly machine API socket.
const DefaultSocket = "/.fly/api"

// Client requests tokens. The zero value uses DefaultSocket.
type Client struct {
	Socket string
}

// Token returns a signed ID token with the given audience.
func (c *Client) Token(ctx context.Context, aud string) (string, error) {
	sock := c.Socket
	if sock == "" {
		sock = DefaultSocket
	}
	hc := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
	}
	defer hc.CloseIdleConnections()
	body, _ := json.Marshal(map[string]string{"aud": aud})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://flyapi/v1/tokens/oidc", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("flyoidc: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("flyoidc: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("flyoidc: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	tok := strings.TrimSpace(string(b))
	if strings.Count(tok, ".") != 2 {
		return "", fmt.Errorf("flyoidc: response is not a JWT")
	}
	return tok, nil
}

// Claims decodes (without verifying) a JWT's iss, sub and aud, for logging.
func Claims(tok string) (iss, sub string, aud any) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", nil
	}
	var c struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud any    `json:"aud"`
	}
	_ = json.Unmarshal(b, &c)
	return c.Iss, c.Sub, c.Aud
}
