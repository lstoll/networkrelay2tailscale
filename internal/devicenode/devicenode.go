// Package devicenode runs one tailnet node per relayed device, so tailnet
// services see (and ACLs/WhoIs can tell apart) each device rather than a
// single shared relay node.
//
// Nodes are started on a device's first dial, shared by its concurrent
// tunnels, and closed after they have been idle for a while.
package devicenode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"lds.li/networkrelay2tailscale/internal/deviceauth"
)

// HostnamePrefix starts every per-device node name.
const HostnamePrefix = "rd-"

var hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// Hostname returns the tailnet node name for a device:
// "rd-<user>-<lowercased device-id>". The device-id never contains '-', so
// the name splits unambiguously on its last '-'. Identities that don't fit a
// DNS label (63 chars of [a-z0-9-]) are rejected.
func Hostname(id deviceauth.Identity) (string, error) {
	if id.User == "" || id.DeviceID == "" || strings.Contains(id.DeviceID, "-") {
		return "", fmt.Errorf("devicenode: incomplete identity")
	}
	h := HostnamePrefix + id.User + "-" + strings.ToLower(id.DeviceID)
	if len(h) > 63 || !hostnameRE.MatchString(h) {
		return "", fmt.Errorf("devicenode: identity %q/%q is not representable as a node name", id.User, id.DeviceID)
	}
	return h, nil
}

// Node is a running tailnet node.
type Node interface {
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	// Close removes the node from the tailnet and releases its resources.
	Close() error
}

// StartFunc brings up a node with the given hostname, returning once it can
// dial.
type StartFunc func(ctx context.Context, hostname string) (Node, error)

// ErrTooManyNodes is returned when starting another node would exceed Max.
var ErrTooManyNodes = errors.New("devicenode: too many device nodes")

// Manager owns the per-device nodes.
type Manager struct {
	Start StartFunc
	// Idle is how long a node with no open tunnels is kept (default 10m).
	// Devices open a tunnel per destination, so this keeps the node warm
	// between requests.
	Idle time.Duration
	// Max bounds concurrently running nodes (default 32).
	Max int
	// StartTimeout bounds node startup (default 2m).
	StartTimeout time.Duration
	// RetryAfter is how long a failed start is remembered before the next
	// attempt (default 30s), so a broken setup isn't retried per request.
	RetryAfter time.Duration
	Log        *slog.Logger

	mu     sync.Mutex
	nodes  map[string]*entry
	failed map[string]failure
	closed bool
	wg     sync.WaitGroup
}

type failure struct {
	err   error
	until time.Time
}

type entry struct {
	host  string
	ready chan struct{} // closed once node/err are set
	node  Node
	err   error
	refs  int
	timer *time.Timer
}

// Dial dials addr through the device's node, starting it if needed. The
// node is kept alive until the returned conn is closed (plus Idle).
func (m *Manager) Dial(ctx context.Context, id deviceauth.Identity, network, addr string) (net.Conn, error) {
	host, err := Hostname(id)
	if err != nil {
		return nil, err
	}
	e, err := m.acquire(host)
	if err != nil {
		return nil, err
	}
	select {
	case <-e.ready:
	case <-ctx.Done():
		m.release(e)
		return nil, ctx.Err()
	}
	if e.err != nil {
		m.release(e)
		return nil, e.err
	}
	c, err := e.node.Dial(ctx, network, addr)
	if err != nil {
		m.release(e)
		return nil, err
	}
	return &conn{Conn: c, release: sync.OnceFunc(func() { m.release(e) })}, nil
}

func (m *Manager) acquire(host string) (*entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, net.ErrClosed
	}
	if m.nodes == nil {
		m.nodes = map[string]*entry{}
	}
	if f, ok := m.failed[host]; ok {
		if time.Now().Before(f.until) {
			return nil, f.err
		}
		delete(m.failed, host)
	}
	if e := m.nodes[host]; e != nil {
		e.refs++
		if e.timer != nil {
			e.timer.Stop()
			e.timer = nil
		}
		return e, nil
	}
	maxNodes := m.Max
	if maxNodes == 0 {
		maxNodes = 32
	}
	if len(m.nodes) >= maxNodes {
		return nil, ErrTooManyNodes
	}
	e := &entry{host: host, ready: make(chan struct{}), refs: 1}
	m.nodes[host] = e
	m.wg.Go(func() { m.start(e) })
	return e, nil
}

func (m *Manager) start(e *entry) {
	timeout := m.StartTimeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	t0 := time.Now()
	node, err := m.Start(ctx, e.host)

	m.mu.Lock()
	e.node, e.err = node, err
	closeNow := false
	switch {
	case err != nil:
		m.log().Warn("device node start failed", slog.String("node", e.host), slog.Any("err", err))
		if m.nodes[e.host] == e {
			delete(m.nodes, e.host)
		}
		retry := m.RetryAfter
		if retry == 0 {
			retry = 30 * time.Second
		}
		if m.failed == nil {
			m.failed = map[string]failure{}
		}
		m.failed[e.host] = failure{err: err, until: time.Now().Add(retry)}
	case m.closed:
		closeNow = true
	default:
		m.log().Info("device node up", slog.String("node", e.host), slog.Duration("took", time.Since(t0).Round(time.Millisecond)))
		if e.refs == 0 {
			m.armLocked(e)
		}
	}
	close(e.ready)
	m.mu.Unlock()
	if closeNow {
		m.closeNode(e)
	}
}

func (m *Manager) release(e *entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.refs--
	select {
	case <-e.ready:
	default:
		return // start() arms the timer if nobody is waiting by then
	}
	if e.refs == 0 && e.err == nil && m.nodes[e.host] == e {
		m.armLocked(e)
	}
}

func (m *Manager) armLocked(e *entry) {
	idle := m.Idle
	if idle == 0 {
		idle = 10 * time.Minute
	}
	e.timer = time.AfterFunc(idle, func() {
		m.mu.Lock()
		if m.nodes[e.host] != e || e.refs != 0 {
			m.mu.Unlock()
			return
		}
		delete(m.nodes, e.host)
		m.mu.Unlock()
		m.log().Info("device node idle, closing", slog.String("node", e.host))
		m.closeNode(e)
	})
}

func (m *Manager) closeNode(e *entry) {
	if err := e.node.Close(); err != nil {
		m.log().Warn("device node close failed", slog.String("node", e.host), slog.Any("err", err))
		return
	}
	m.log().Info("device node closed", slog.String("node", e.host))
}

// Close shuts down all nodes. Open tunnels through them are cut.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	var ready []*entry
	for _, e := range m.nodes {
		if e.timer != nil {
			e.timer.Stop()
		}
		select {
		case <-e.ready:
			if e.err == nil {
				ready = append(ready, e)
			}
		default: // start() closes it when it finishes
		}
	}
	m.nodes = nil
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, e := range ready {
		wg.Go(func() { m.closeNode(e) })
	}
	wg.Wait()
	m.wg.Wait()
	return nil
}

// Len reports the number of running or starting nodes.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.nodes)
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// CloseWrite half-closes the underlying conn if it supports it.
func (c *conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
