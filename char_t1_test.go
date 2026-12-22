package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const t1Patience = 5 * time.Second

type t1Logger struct {
	mu    sync.Mutex
	lines []string
}

func (l *t1Logger) record(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
}

func (l *t1Logger) Info(msg string, args ...interface{}) {
	l.record("INFO " + fmt.Sprintf(msg, args...))
}

func (l *t1Logger) Error(msg string, args ...interface{}) {
	l.record("ERROR " + fmt.Sprintf(msg, args...))
}

func (l *t1Logger) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

type t1Listener struct {
	*scriptedListener
	conn net.Conn
}

func (l *t1Listener) Accept() (net.Conn, error) {
	if _, err := l.scriptedListener.Accept(); err != nil {
		return nil, err
	}
	return l.conn, nil
}

type t1Conn struct {
	net.Conn
	onClose func()
}

func (c *t1Conn) Close() error {
	c.onClose()
	return c.Conn.Close()
}

type t1Clock struct {
	*ManualClock
	onNextNow atomic.Pointer[func()]
}

func (c *t1Clock) Now() time.Time {
	if hook := c.onNextNow.Swap(nil); hook != nil {
		(*hook)()
	}
	return c.ManualClock.Now()
}

type t1Rig struct {
	*testProxy
	logger    *t1Logger
	upstreams chan net.Conn
}

func t1NewRig(t *testing.T) *t1Rig {
	t.Helper()
	rig := &t1Rig{testProxy: newTestProxy(t, nil), logger: &t1Logger{}, upstreams: make(chan net.Conn, 4)}
	rig.svc.logger = rig.logger
	rig.machine.IsHealthy = true
	rig.machine.LastCheck = rig.clock.Now()
	rig.machine.LastActivity = rig.clock.Now().Add(-time.Hour)
	rig.route = &Route{
		Name:        ":2222",
		Machine:     rig.machine,
		ListenPort:  2222,
		Destination: t1AcceptInto(t, rig.upstreams),
		IsReady:     true,
		LastCheck:   rig.clock.Now(),
	}
	return rig
}

func t1AcceptInto(t *testing.T, conns chan<- net.Conn) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conns <- conn
		}
	}()
	return listener.Addr().String()
}

func t1TCPPair(t *testing.T) (dialled, accepted net.Conn) {
	t.Helper()
	conns := make(chan net.Conn, 1)
	dialled, err := net.Dial("tcp", t1AcceptInto(t, conns))
	if err != nil {
		t.Fatal(err)
	}
	accepted = t1Receive(t, conns, "the accepted end of the pair")
	t.Cleanup(func() {
		dialled.Close()
		accepted.Close()
	})
	return dialled, accepted
}

func t1Receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(t1Patience):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func t1Carry(from, to net.Conn, text string) error {
	if _, err := io.WriteString(from, text); err != nil {
		return fmt.Errorf("sending %q: %w", text, err)
	}
	to.SetReadDeadline(time.Now().Add(t1Patience))
	got := make([]byte, len(text))
	if _, err := io.ReadFull(to, got); err != nil {
		return fmt.Errorf("receiving %q: %w", text, err)
	}
	if string(got) != text {
		return fmt.Errorf("received %q, want %q", got, text)
	}
	return nil
}

func t1ReadEnd(conn net.Conn) error {
	conn.SetReadDeadline(time.Now().Add(t1Patience))
	rest, err := io.ReadAll(conn)
	if err != nil {
		return fmt.Errorf("the connection did not end: %w", err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("the connection carried %q before it ended", rest)
	}
	return nil
}

func t1Check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func t1CancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func (r *t1Rig) serve(ctx context.Context, listener net.Listener) <-chan error {
	result := make(chan error, 1)
	go func() { result <- r.svc.serveTCPRoute(ctx, listener, r.route) }()
	return result
}

func (r *t1Rig) forward(ctx context.Context, client net.Conn) <-chan struct{} {
	returned := make(chan struct{})
	go func() {
		r.svc.forwardTCPConn(ctx, client, r.route)
		close(returned)
	}()
	return returned
}

func (r *t1Rig) nextUpstream(t *testing.T) net.Conn {
	t.Helper()
	conn := t1Receive(t, r.upstreams, "the destination to be dialled")
	t.Cleanup(func() { conn.Close() })
	return conn
}

func (r *t1Rig) mustNotHaveDialled(t *testing.T) {
	t.Helper()
	probe, err := net.Dial("tcp", r.route.Destination)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	first := r.nextUpstream(t)
	if first.RemoteAddr().String() != probe.LocalAddr().String() {
		t.Error("the destination was dialled")
	}
}

func (r *t1Rig) mustLogExactly(t *testing.T, want ...string) {
	t.Helper()
	if got := r.logger.all(); !slices.Equal(got, want) {
		t.Errorf("log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func (r *t1Rig) mustHaveActivity(t *testing.T, open int, last time.Time) {
	t.Helper()
	if got := r.machine.openConnections(); got != open {
		t.Errorf("open connections = %d, want %d", got, open)
	}
	r.machine.mu.RLock()
	defer r.machine.mu.RUnlock()
	if !r.machine.LastActivity.Equal(last) {
		t.Errorf("LastActivity = %v, want %v", r.machine.LastActivity, last)
	}
}

func (r *t1Rig) waitUntilRegistered(t *testing.T, timersAndTickers int) {
	t.Helper()
	waitFor(t, t1Patience, fmt.Sprintf("%d timers and tickers", timersAndTickers), func() bool {
		r.clock.mu.Lock()
		defer r.clock.mu.Unlock()
		return r.clock.registered == timersAndTickers
	})
}

func (r *t1Rig) mustBackOff(t *testing.T, round int, want string) time.Duration {
	t.Helper()
	r.waitUntilRegistered(t, round)
	r.clock.mu.Lock()
	defer r.clock.mu.Unlock()
	if len(r.clock.timers) != 1 {
		t.Fatalf("pending timers = %d, want 1", len(r.clock.timers))
	}
	delay := r.clock.timers[0].fireAt.Sub(r.clock.now)
	if delay.String() != want {
		t.Errorf("back-off %d waits %v, want %s", round, delay, want)
	}
	return delay
}

func t1RetryLine(err error, delay string) string {
	return fmt.Sprintf("ERROR Accept on 127.0.0.1:2222 failed (%v), retrying in %s", err, delay)
}

const t1ListeningLine = "INFO Listening on 127.0.0.1:2222 for machine server -> "

func TestChar_T1_BackoffDoublesToOneSecondAndRestartsAfterAGoodAccept(t *testing.T) {
	rig := t1NewRig(t)
	client, accepted := t1TCPPair(t)
	delays := []string{"5ms", "10ms", "20ms", "40ms", "80ms", "160ms", "320ms", "640ms", "1s", "1s"}
	script := append(slices.Repeat([]error{syscall.ECONNABORTED}, len(delays)), nil, syscall.EMFILE)
	listener := &t1Listener{newScriptedListener(script...), accepted}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := rig.serve(ctx, listener)
	want := []string{t1ListeningLine + rig.route.Destination}
	for i, delay := range delays {
		rig.clock.Advance(rig.mustBackOff(t, i+1, delay))
		want = append(want, t1RetryLine(syscall.ECONNABORTED, delay))
	}
	rig.mustBackOff(t, len(delays)+1, "5ms")

	rig.mustLogExactly(t, append(want, t1RetryLine(syscall.EMFILE, "5ms"))...)
	t1Check(t, t1Carry(client, rig.nextUpstream(t), "accepted between 2 failures"))
	cancel()
	t1Check(t, t1Receive(t, result, "serveTCPRoute to return"))
	t1Check(t, t1ReadEnd(client))
}

func TestChar_T1_CancelDuringBackoffStopsServing(t *testing.T) {
	rig := t1NewRig(t)
	listener := newScriptedListener(syscall.ECONNABORTED)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := rig.serve(ctx, listener)
	rig.mustBackOff(t, 1, "5ms")
	cancel()

	t1Check(t, t1Receive(t, result, "serveTCPRoute to return"))
	if got := listener.acceptCalls(); got != 1 {
		t.Errorf("Accept calls = %d, want 1", got)
	}
}

func TestChar_T1_CancelClosesTheListener(t *testing.T) {
	rig := t1NewRig(t)
	listener := newScriptedListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := rig.serve(ctx, listener)
	waitFor(t, t1Patience, "the first Accept", func() bool { return listener.acceptCalls() == 1 })
	cancel()

	t1Receive(t, listener.closed, "the listener to be closed")
	t1Check(t, t1Receive(t, result, "serveTCPRoute to return"))
	rig.mustLogExactly(t, t1ListeningLine+rig.route.Destination)
}

func TestChar_T1_AcceptErrorAfterCancelIsNotReported(t *testing.T) {
	for _, acceptErr := range []error{syscall.ECONNABORTED, errors.New("broken")} {
		t.Run(acceptErr.Error(), func(t *testing.T) {
			rig := t1NewRig(t)
			result := rig.serve(t1CancelledContext(), newScriptedListener(acceptErr))

			t1Check(t, t1Receive(t, result, "serveTCPRoute to return"))
			rig.mustLogExactly(t, t1ListeningLine+rig.route.Destination)
		})
	}
}

func TestChar_T1_PermanentAcceptErrorNamesTheAddress(t *testing.T) {
	rig := t1NewRig(t)
	broken := errors.New("broken")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := t1Receive(t, rig.serve(ctx, newScriptedListener(broken)), "serveTCPRoute to return")

	if !errors.Is(err, broken) {
		t.Fatalf("error %v does not wrap the accept error", err)
	}
	if want := "accept on 127.0.0.1:2222 failed: broken"; err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}
	rig.mustLogExactly(t, t1ListeningLine+rig.route.Destination)
}

func TestChar_T1_FailedDialClosesTheClient(t *testing.T) {
	cases := []struct {
		reason  string
		ctx     context.Context
		prepare func(*t1Rig)
	}{
		{"connect: connection refused", context.Background(), func(r *t1Rig) {
			r.route.Destination = fmt.Sprintf("127.0.0.1:%d", freePort(t))
		}},
		{"i/o timeout", context.Background(), func(r *t1Rig) { r.svc.config.Timeout = time.Nanosecond }},
		{"operation was canceled", t1CancelledContext(), func(*t1Rig) {}},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			rig := t1NewRig(t)
			tc.prepare(rig)
			client, accepted := t1TCPPair(t)
			idleSince := rig.machine.LastActivity

			t1Receive(t, rig.forward(tc.ctx, accepted), "forwardTCPConn to return")

			t1Check(t, t1ReadEnd(client))
			destination := rig.route.Destination
			rig.mustLogExactly(t, fmt.Sprintf("ERROR Could not reach %s for route :2222: dial tcp %s: %s",
				destination, destination, tc.reason))
			rig.mustHaveActivity(t, 0, idleSince)
		})
	}
}

func TestChar_T1_RouteThatNeverBecomesReadyIsNotDialled(t *testing.T) {
	rig := t1NewRig(t)
	rig.route.IsReady = false
	rig.route.LastCheck = time.Time{}
	client, accepted := t1TCPPair(t)
	idleSince := rig.machine.LastActivity

	returned := rig.forward(context.Background(), accepted)
	rig.waitUntilRegistered(t, 2)
	rig.clock.Advance(rig.svc.config.Timeout)
	t1Receive(t, returned, "forwardTCPConn to return")

	t1Check(t, t1ReadEnd(client))
	rig.mustNotHaveDialled(t)
	rig.mustLogExactly(t,
		"INFO Route :2222 not ready (no prior readiness check), waiting before forwarding",
		"ERROR Route :2222 did not become ready: timeout waiting for route :2222 to become ready after 5s")
	rig.mustHaveActivity(t, 0, idleSince)
}

func TestChar_T1_CancelStopsTheReadinessWait(t *testing.T) {
	rig := t1NewRig(t)
	rig.route.IsReady = false
	client, accepted := t1TCPPair(t)

	t1Receive(t, rig.forward(t1CancelledContext(), accepted), "forwardTCPConn to return")

	t1Check(t, t1ReadEnd(client))
	rig.mustLogExactly(t,
		"INFO Route :2222 not ready (marked unready (last check 0s ago)), waiting before forwarding",
		"ERROR Route :2222 did not become ready: context canceled")
}

func TestChar_T1_RouteThatBecomesReadyIsForwarded(t *testing.T) {
	rig := t1NewRig(t)
	rig.route.IsReady = false
	rig.health.setResult(true)
	client, accepted := t1TCPPair(t)

	returned := rig.forward(context.Background(), accepted)
	upstream := rig.nextUpstream(t)
	t1Check(t, t1Carry(client, upstream, "ready after all"))
	client.Close()
	upstream.Close()
	t1Receive(t, returned, "forwardTCPConn to return")

	rig.mustLogExactly(t,
		"INFO Route :2222 not ready (marked unready (last check 0s ago)), waiting before forwarding")
}

func TestChar_T1_FailedWakeIsNotForwarded(t *testing.T) {
	rig := t1NewRig(t)
	rig.machine.IsHealthy = false
	rig.machine.LastCheck = time.Time{}
	rig.route.IsReady = false
	client, accepted := t1TCPPair(t)

	t1Receive(t, rig.forward(t1CancelledContext(), accepted), "forwardTCPConn to return")

	t1Check(t, t1ReadEnd(client))
	lines := rig.logger.all()
	logged := strings.Join(lines, "\n")
	down := slices.Index(lines, "INFO Machine server appears down (no prior health check), waking for :2222")
	failed := slices.Index(lines, "ERROR Failed to wake machine server for :2222: context canceled")
	if down < 0 || failed < down {
		t.Errorf("the failed wake was not reported:\n%s", logged)
	}
	if strings.Contains(logged, "Could not reach") || strings.Contains(logged, "Route :2222") {
		t.Errorf("the connection went past the failed wake:\n%s", logged)
	}
}

func TestChar_T1_ConnectionIsCountedAndStampedAtBothEnds(t *testing.T) {
	rig := t1NewRig(t)
	client, accepted := t1TCPPair(t)
	connectedAt := rig.clock.Now()

	returned := rig.forward(context.Background(), accepted)
	upstream := rig.nextUpstream(t)
	t1Check(t, t1Carry(client, upstream, "request"))
	t1Check(t, t1Carry(upstream, client, "response"))
	rig.clock.Advance(time.Hour)
	rig.mustHaveActivity(t, 1, connectedAt)

	client.Close()
	t1Check(t, t1ReadEnd(upstream))
	upstream.Close()
	t1Receive(t, returned, "forwardTCPConn to return")
	rig.mustHaveActivity(t, 0, connectedAt.Add(time.Hour))
	rig.mustLogExactly(t)
}

func TestChar_T1_UpstreamHalfCloseStillDrainsTheRequest(t *testing.T) {
	rig := t1NewRig(t)
	client, accepted := t1TCPPair(t)

	returned := rig.forward(context.Background(), accepted)
	upstream := rig.nextUpstream(t)
	t1Check(t, upstream.(*net.TCPConn).CloseWrite())
	t1Check(t, t1ReadEnd(client))
	t1Check(t, t1Carry(client, upstream, "rest of the request"))
	rig.mustHaveActivity(t, 1, rig.clock.Now())

	client.Close()
	t1Check(t, t1ReadEnd(upstream))
	t1Receive(t, returned, "forwardTCPConn to return")
}

func TestChar_T1_ClientWithoutHalfCloseIsForwarded(t *testing.T) {
	rig := t1NewRig(t)
	client, accepted := net.Pipe()
	defer client.Close()

	returned := rig.forward(context.Background(), accepted)
	upstream := rig.nextUpstream(t)
	t1Check(t, t1Carry(upstream, client, "banner"))
	t1Check(t, upstream.(*net.TCPConn).CloseWrite())
	t1Check(t, t1Carry(client, upstream, "rest of the request"))
	client.Close()
	t1Check(t, t1ReadEnd(upstream))
	t1Receive(t, returned, "forwardTCPConn to return")
}

func TestChar_T1_CancelReleasesThenClosesUpstreamThenClient(t *testing.T) {
	rig := t1NewRig(t)
	clock := &t1Clock{ManualClock: rig.clock}
	rig.svc.clock = clock
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, accepted := t1TCPPair(t)
	closing := make(chan struct{})
	resume := make(chan struct{})
	returned := rig.forward(ctx, &t1Conn{accepted, func() {
		close(closing)
		<-resume
	}})
	upstream := rig.nextUpstream(t)
	t1Check(t, t1Carry(client, upstream, "request"))

	atRelease := make(chan error, 1)
	onRelease := func() { atRelease <- t1Carry(upstream, client, "still open at release") }
	clock.onNextNow.Store(&onRelease)
	cancel()

	t1Check(t, t1Receive(t, atRelease, "the connection to be released"))
	t1Receive(t, closing, "the client to be closed")
	rig.mustHaveActivity(t, 0, rig.clock.Now())
	t1Check(t, t1ReadEnd(upstream))
	close(resume)
	t1Receive(t, returned, "forwardTCPConn to return")
	t1Check(t, t1ReadEnd(client))
}
