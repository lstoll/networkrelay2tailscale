package devicenode

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lds.li/networkrelay2tailscale/internal/deviceauth"
)

func TestHostname(t *testing.T) {
	for _, tc := range []struct {
		user, dev, want string
	}{
		{"01965028-e3d9-7023-ba57-7320ef6e4891", "P2WD92XWFX", "rd-01965028-e3d9-7023-ba57-7320ef6e4891-p2wd92xwfx"},
		{"alice", "C02XYZ", "rd-alice-c02xyz"},
		{"a.b", "X", ""},                        // '.' not allowed in a DNS label
		{"a_b", "X", ""},                        // nor '_'
		{"alice-", "X", "rd-alice--x"},          // still parses: device-id has no '-'
		{"", "X", ""},                           // incomplete
		{"alice", "", ""},                       // incomplete
		{strings.Repeat("a", 54), "C02XYZ", ""}, // 64 chars
	} {
		got, err := Hostname(deviceauth.Identity{User: tc.user, DeviceID: tc.dev})
		if tc.want == "" {
			if err == nil {
				t.Errorf("Hostname(%q,%q) = %q, want error", tc.user, tc.dev, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("Hostname(%q,%q) = %q, %v; want %q", tc.user, tc.dev, got, err, tc.want)
		}
		// The documented parse: strip prefix, split on the last '-'.
		rest := strings.TrimPrefix(got, HostnamePrefix)
		i := strings.LastIndex(rest, "-")
		if rest[:i] != tc.user || rest[i+1:] != strings.ToLower(tc.dev) {
			t.Errorf("parse(%q) = %q,%q", got, rest[:i], rest[i+1:])
		}
	}
}

type fakeNode struct {
	host   string
	closed atomic.Bool
}

func (n *fakeNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.closed.Load() {
		return nil, errors.New("dial on closed node")
	}
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, b); _ = b.Close() }()
	return a, nil
}

func (n *fakeNode) Close() error { n.closed.Store(true); return nil }

type fakeStarter struct {
	mu     sync.Mutex
	nodes  []*fakeNode
	fail   error
	gate   chan struct{} // if non-nil, Start blocks until closed
	starts atomic.Int32
}

func (f *fakeStarter) start(ctx context.Context, host string) (Node, error) {
	f.starts.Add(1)
	if f.gate != nil {
		<-f.gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	n := &fakeNode{host: host}
	f.nodes = append(f.nodes, n)
	return n, nil
}

func newManager(f *fakeStarter, idle time.Duration) *Manager {
	return &Manager{Start: f.start, Idle: idle, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

var (
	alice = deviceauth.Identity{User: "alice", DeviceID: "AAA"}
	bob   = deviceauth.Identity{User: "bob", DeviceID: "BBB"}
)

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for range 200 {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestSharedPerDeviceAndIdleClose(t *testing.T) {
	f := &fakeStarter{}
	m := newManager(f, 50*time.Millisecond)
	defer func() { _ = m.Close() }()
	ctx := context.Background()

	c1, err := m.Dial(ctx, alice, "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := m.Dial(ctx, alice, "tcp", "y:2")
	if err != nil {
		t.Fatal(err)
	}
	c3, err := m.Dial(ctx, bob, "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	if f.starts.Load() != 2 || m.Len() != 2 {
		t.Fatalf("starts = %d, nodes = %d; want one node per device", f.starts.Load(), m.Len())
	}
	if f.nodes[0].host != "rd-alice-aaa" {
		t.Fatalf("host = %q", f.nodes[0].host)
	}

	// Alice still has a tunnel open: closing one keeps the node.
	_ = c1.Close()
	_ = c1.Close() // double close must not double-release
	time.Sleep(100 * time.Millisecond)
	if f.nodes[0].closed.Load() {
		t.Fatal("node closed while a tunnel was open")
	}
	_ = c2.Close()
	_ = c3.Close()
	waitFor(t, func() bool { return m.Len() == 0 })
	for _, n := range f.nodes {
		waitFor(t, n.closed.Load) // closed just after leaving the map
	}
}

func TestReuseWithinIdle(t *testing.T) {
	f := &fakeStarter{}
	m := newManager(f, time.Hour)
	defer func() { _ = m.Close() }()
	for range 3 {
		c, err := m.Dial(context.Background(), alice, "tcp", "x:1")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	if f.starts.Load() != 1 {
		t.Fatalf("starts = %d, want 1 (node kept warm)", f.starts.Load())
	}
}

func TestConcurrentFirstDialsStartOnce(t *testing.T) {
	f := &fakeStarter{gate: make(chan struct{})}
	m := newManager(f, time.Hour)
	defer func() { _ = m.Close() }()
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Go(func() {
			c, err := m.Dial(context.Background(), alice, "tcp", "x:1")
			if err == nil {
				_ = c.Close()
			}
			errs <- err
		})
	}
	waitFor(t, func() bool { return f.starts.Load() == 1 })
	close(f.gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if f.starts.Load() != 1 {
		t.Fatalf("starts = %d", f.starts.Load())
	}
}

func TestStartFailureRetries(t *testing.T) {
	f := &fakeStarter{fail: errors.New("boom")}
	m := newManager(f, time.Hour)
	m.RetryAfter = 50 * time.Millisecond
	defer func() { _ = m.Close() }()
	if _, err := m.Dial(context.Background(), alice, "tcp", "x:1"); err == nil {
		t.Fatal("expected error")
	}
	if m.Len() != 0 {
		t.Fatal("failed node kept")
	}
	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	// Within RetryAfter the cached failure is returned without a new start.
	if _, err := m.Dial(context.Background(), alice, "tcp", "x:1"); err == nil || f.starts.Load() != 1 {
		t.Fatalf("err = %v, starts = %d; want cached failure", err, f.starts.Load())
	}
	// Other devices are unaffected.
	if c, err := m.Dial(context.Background(), bob, "tcp", "x:1"); err != nil {
		t.Fatal(err)
	} else {
		_ = c.Close()
	}
	time.Sleep(60 * time.Millisecond)
	c, err := m.Dial(context.Background(), alice, "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

func TestWaiterGivesUpThenNodeIdlesOut(t *testing.T) {
	f := &fakeStarter{gate: make(chan struct{})}
	m := newManager(f, 20*time.Millisecond)
	defer func() { _ = m.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := m.Dial(ctx, alice, "tcp", "x:1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	close(f.gate) // start completes with nobody waiting
	waitFor(t, func() bool { return m.Len() == 0 })
	waitFor(t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.nodes) == 1 && f.nodes[0].closed.Load() })
}

func TestMax(t *testing.T) {
	f := &fakeStarter{}
	m := newManager(f, time.Hour)
	m.Max = 1
	defer func() { _ = m.Close() }()
	c, err := m.Dial(context.Background(), alice, "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := m.Dial(context.Background(), bob, "tcp", "x:1"); !errors.Is(err, ErrTooManyNodes) {
		t.Fatalf("err = %v", err)
	}
	if _, err := m.Dial(context.Background(), alice, "tcp", "y:1"); err != nil {
		t.Fatalf("existing device refused: %v", err)
	}
}

func TestCloseClosesAll(t *testing.T) {
	f := &fakeStarter{}
	m := newManager(f, time.Hour)
	c, err := m.Dial(context.Background(), alice, "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Close()
	if !f.nodes[0].closed.Load() {
		t.Fatal("node not closed")
	}
	_ = c.Close() // release after Close must not panic or re-arm
	if _, err := m.Dial(context.Background(), alice, "tcp", "x:1"); err == nil {
		t.Fatal("dial after Close succeeded")
	}
}

func TestCloseDuringStart(t *testing.T) {
	f := &fakeStarter{gate: make(chan struct{})}
	m := newManager(f, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _, _ = m.Dial(ctx, alice, "tcp", "x:1") }()
	waitFor(t, func() bool { return f.starts.Load() == 1 })
	done := make(chan struct{})
	go func() { _ = m.Close(); close(done) }()
	time.Sleep(10 * time.Millisecond)
	close(f.gate)
	<-done
	cancel()
	if !f.nodes[0].closed.Load() {
		t.Fatal("node started during Close was not closed")
	}
}
