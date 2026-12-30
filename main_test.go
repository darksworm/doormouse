package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// ManualClock — controllable clock for tests
// ---------------------------------------------------------------------------

type ManualClock struct {
	mu      sync.Mutex
	cond    *sync.Cond
	now     time.Time
	tickers []*manualTicker
	timers  []*manualTimer
	// Counts every ticker and timer ever created. Advance prunes fired timers,
	// so a live count would let BlockUntil's target move backwards.
	registered int
}

type manualTicker struct {
	mu      sync.Mutex
	d       time.Duration
	nextAt  time.Time
	ch      chan time.Time
	stopped bool
}

func (t *manualTicker) C() <-chan time.Time { return t.ch }
func (t *manualTicker) Stop() {
	t.mu.Lock()
	t.stopped = true
	t.mu.Unlock()
}

type manualTimer struct {
	fireAt time.Time
	ch     chan time.Time
	fired  bool
}

func newManualClock(start time.Time) *ManualClock {
	c := &ManualClock{now: start}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *ManualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *ManualClock) NewTicker(d time.Duration) Ticker {
	c.mu.Lock()
	t := &manualTicker{
		d:      d,
		nextAt: c.now.Add(d),
		ch:     make(chan time.Time, 1),
	}
	c.tickers = append(c.tickers, t)
	c.registered++
	c.cond.Broadcast()
	c.mu.Unlock()
	return t
}

func (c *ManualClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	timer := &manualTimer{
		fireAt: c.now.Add(d),
		ch:     make(chan time.Time, 1),
	}
	c.timers = append(c.timers, timer)
	c.registered++
	c.cond.Broadcast()
	c.mu.Unlock()
	return timer.ch
}

// BlockUntil blocks until at least n tickers+timers have been registered.
// Always call this before Advance to avoid racing ahead of goroutines registering their time objects.
func (c *ManualClock) BlockUntil(n int) {
	c.mu.Lock()
	for c.registered < n {
		c.cond.Wait()
	}
	c.mu.Unlock()
}

// registeredCount reports how many tickers+timers have ever been registered.
// A joiner that parks on an in-flight wake must not add any.
func (c *ManualClock) registeredCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.registered
}

// Advance moves the clock forward and fires all due tickers/timers.
// Channel sends happen outside the lock to avoid deadlock with receivers that call BlockUntil.
func (c *ManualClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now

	// Collect channels to send on.
	var sends []chan time.Time

	for _, t := range c.tickers {
		t.mu.Lock()
		if !t.stopped && !t.nextAt.After(now) {
			sends = append(sends, t.ch)
			// Advance nextAt by d intervals to keep period correct.
			for !t.nextAt.After(now) {
				t.nextAt = t.nextAt.Add(t.d)
			}
		}
		t.mu.Unlock()
	}

	remaining := c.timers[:0]
	for _, tm := range c.timers {
		if !tm.fired && !tm.fireAt.After(now) {
			sends = append(sends, tm.ch)
			tm.fired = true
		} else {
			remaining = append(remaining, tm)
		}
	}
	c.timers = remaining

	c.mu.Unlock()

	for _, ch := range sends {
		select {
		case ch <- now:
		default:
		}
	}
}

func TestManualClock_BlockUntilCountSurvivesFiredTimers(t *testing.T) {
	// Advance prunes fired timers, so BlockUntil must count registrations rather
	// than live objects — otherwise a cumulative wait blocks forever.
	c := newManualClock(time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC))
	c.After(time.Second)
	c.NewTicker(time.Second)
	c.Advance(2 * time.Second)

	done := make(chan struct{})
	go func() {
		c.BlockUntil(2)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("BlockUntil(2) blocked after a timer fired: the registration count went backwards")
	}
}

// ---------------------------------------------------------------------------
// Mock implementations
// ---------------------------------------------------------------------------

type mockHealthChecker struct {
	mu         sync.Mutex
	result     bool
	checkCount int
	hosts      []string // the host each check was asked to send
}

func (m *mockHealthChecker) setResult(v bool) {
	m.mu.Lock()
	m.result = v
	m.mu.Unlock()
}

func (m *mockHealthChecker) checks() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checkCount
}

func (m *mockHealthChecker) checkedHosts() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.hosts...)
}

func (m *mockHealthChecker) Check(_ context.Context, _, host, _ string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checkCount++
	m.hosts = append(m.hosts, host)
	return m.result
}

func (m *mockHealthChecker) StartBackgroundChecks(_ context.Context, _ map[string]*Machine, _ []*Route, _ time.Duration) {
}
func (m *mockHealthChecker) WaitForInitialChecks(_ context.Context) error { return nil }
func (m *mockHealthChecker) CloseIdleConnections()                        {}

type wolCall struct {
	mac, ip string
	port    int
}

type mockWOLSender struct {
	mu     sync.Mutex
	calls  []wolCall
	err    error
	errFor map[string]error // per-MAC failures, for a machine with several interfaces
	signal chan struct{}    // receives on each call, for synchronisation
}

func newMockWOLSender() *mockWOLSender {
	return &mockWOLSender{signal: make(chan struct{}, 100)}
}

func (m *mockWOLSender) SendWOL(_ context.Context, mac, ip string, port int) error {
	m.mu.Lock()
	m.calls = append(m.calls, wolCall{mac, ip, port})
	err := m.err
	if macErr, ok := m.errFor[mac]; ok {
		err = macErr
	}
	m.mu.Unlock()
	select {
	case m.signal <- struct{}{}:
	default:
	}
	return err
}

func (m *mockWOLSender) sentCalls() []wolCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]wolCall(nil), m.calls...)
}

func (m *mockWOLSender) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

// waitFor polls cond until it holds, for synchronising on mock side effects that
// have no dedicated signal. Uses real time: this is harness scheduling, not logic under test.
func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

// waitForCalls blocks until at least n WOL calls have been recorded, or timeout elapses.
func (m *mockWOLSender) waitForCalls(t *testing.T, n int, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		if m.callCount() >= n {
			return
		}
		select {
		case <-m.signal:
		case <-deadline:
			t.Fatalf("timed out waiting for %d WOL calls, got %d", n, m.callCount())
		}
	}
}

type mockSSHExecutor struct {
	mu       sync.Mutex
	done     chan struct{}
	err      error
	once     sync.Once
	executed int
}

func newMockSSHExecutor() *mockSSHExecutor {
	return &mockSSHExecutor{done: make(chan struct{})}
}

func (m *mockSSHExecutor) ExecuteCommand(_, _, _, _ string) error {
	m.once.Do(func() { close(m.done) })
	m.mu.Lock()
	defer m.mu.Unlock()
	m.executed++
	return m.err
}

func (m *mockSSHExecutor) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.executed
}

type recordingLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *recordingLogger) Info(msg string, args ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(msg, args...))
}

func (l *recordingLogger) Error(msg string, args ...interface{}) { l.Info(msg, args...) }

func (l *recordingLogger) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// joinSignalLogger watches the log line a caller writes when it joins an
// in-flight wake, so tests can synchronise on the joiner without sleeping.
type joinSignalLogger struct {
	recordingLogger
	joined chan struct{}
	once   sync.Once
}

func newJoinSignalLogger() *joinSignalLogger {
	return &joinSignalLogger{joined: make(chan struct{})}
}

func (l *joinSignalLogger) Info(msg string, args ...interface{}) {
	line := fmt.Sprintf(msg, args...)
	l.recordingLogger.Info(msg, args...)
	if strings.Contains(line, "joining existing wait") {
		l.once.Do(func() { close(l.joined) })
	}
}

// awaitJoin blocks until a caller has joined the in-flight wake, or fails the
// test after a generous timeout.
func (l *joinSignalLogger) awaitJoin(t *testing.T) {
	t.Helper()
	select {
	case <-l.joined:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a caller to join the in-flight wake")
	}
}

type noopLogger struct{}

func (noopLogger) Info(_ string, _ ...interface{})  {}
func (noopLogger) Error(_ string, _ ...interface{}) {}

type startupLogger struct {
	info  []string
	error []string
}

func (l *startupLogger) Info(msg string, args ...interface{}) {
	l.info = append(l.info, fmt.Sprintf(msg, args...))
}

func (l *startupLogger) Error(msg string, args ...interface{}) {
	l.error = append(l.error, fmt.Sprintf(msg, args...))
}

func TestLogStartup_LogsDoormouseVersionAtInfoLevel(t *testing.T) {
	logger := &startupLogger{}

	logStartup(logger, "2.1.0")

	if len(logger.info) != 1 || logger.info[0] != "Starting doormouse version `2.1.0`" {
		t.Fatalf("info logs = %q, want one startup version line", logger.info)
	}
	if len(logger.error) != 0 {
		t.Fatalf("error logs = %q, want none", logger.error)
	}
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

type testProxy struct {
	svc     *ProxyService
	clock   *ManualClock
	health  *mockHealthChecker
	wol     *mockWOLSender
	ssh     *mockSSHExecutor
	machine *Machine
	route   *Route
	backend *httptest.Server
}

const testHostname = "server.local"
const testMachineName = "server"

// newTestProxy builds a ProxyService with one machine and one route pointing at
// it, all mocks, and optionally a real httptest backend. Pass backendHandler=nil
// for tests that don't proxy.
func newTestProxy(t *testing.T, backendHandler http.Handler) *testProxy {
	t.Helper()

	clock := newManualClock(time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC))
	health := &mockHealthChecker{}
	wol := newMockWOLSender()
	ssh := newMockSSHExecutor()

	var backendURL string
	var backend *httptest.Server
	if backendHandler != nil {
		backend = httptest.NewServer(backendHandler)
		t.Cleanup(backend.Close)
		backendURL = backend.URL
	} else {
		backendURL = "http://127.0.0.1:19999" // unused port
	}

	machineState := &Machine{
		Name: testMachineName,
		Config: &MachineConfig{
			HealthCheck:     backendURL + "/health",
			Interfaces:      []WOLInterface{{MacAddress: "AA:BB:CC:DD:EE:FF", BroadcastIP: "255.255.255.255"}},
			WolPort:         9,
			SSHHost:         "server.local",
			SSHUser:         "admin",
			SSHKeyPath:      "/home/admin/.ssh/id_rsa",
			ShutdownCommand: "shutdown -h now",
		},
		LastActivity: clock.Now(),
	}

	route := &Route{
		Name:        testHostname,
		Machine:     machineState,
		Hostname:    testHostname,
		Destination: backendURL,
		HealthCheck: backendURL + "/health",
		IsReady:     true,
		LastCheck:   clock.Now(),
	}

	cfg := &ProxyConfig{
		Port:                ":0",
		Timeout:             5 * time.Second,
		StartupTime:         1 * time.Second,
		PollInterval:        1 * time.Second,
		HealthCheckInterval: 30 * time.Second,
		HealthCacheDuration: 10 * time.Second,
		Machines:            map[string]*Machine{testMachineName: machineState},
		Routes:              []*Route{route},
		RoutesByHostname:    map[string]*Route{testHostname: route},
	}

	svc := NewProxyService(cfg, health, wol, ssh, noopLogger{}, clock)

	return &testProxy{svc: svc, clock: clock, health: health, wol: wol, ssh: ssh, machine: machineState, route: route, backend: backend}
}

// ---------------------------------------------------------------------------
// Unit tests — pure logic
// ---------------------------------------------------------------------------

func TestRouteForRequest(t *testing.T) {
	tp := newTestProxy(t, nil)

	tests := []struct {
		host      string
		wantRoute bool
	}{
		{testHostname, true},
		{testHostname + ":8080", true},
		{"unknown.host", false},
		{"", false},
	}
	for _, tc := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = tc.host
		got := tp.svc.routeForRequest(r)
		if tc.wantRoute {
			if got != tp.route {
				t.Errorf("routeForRequest(%q) = %v, want the configured route", tc.host, got)
			}
			continue
		}
		if got != nil {
			t.Errorf("routeForRequest(%q) = %v, want no route", tc.host, got)
		}
	}
}

func TestHealthCacheStatus_HealthyFresh(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now().Add(-5 * time.Second) // 5s ago, cache=10s

	cached, reason := tp.svc.healthCacheStatus(tp.machine)
	if !cached {
		t.Errorf("expected cached=true, got false; reason: %s", reason)
	}
}

func TestHealthCacheStatus_HealthyExpired(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now().Add(-15 * time.Second) // 15s ago, cache=10s

	cached, _ := tp.svc.healthCacheStatus(tp.machine)
	if cached {
		t.Error("expected cached=false for expired cache")
	}
}

func TestHealthCacheStatus_Unhealthy(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.IsHealthy = false
	tp.machine.LastCheck = tp.clock.Now().Add(-2 * time.Second)

	cached, reason := tp.svc.healthCacheStatus(tp.machine)
	if cached {
		t.Errorf("expected cached=false for unhealthy target, reason: %s", reason)
	}
}

func TestHealthCacheStatus_NoCheck(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.IsHealthy = false
	// LastCheck is zero value

	cached, reason := tp.svc.healthCacheStatus(tp.machine)
	if cached {
		t.Error("expected cached=false when no prior health check")
	}
	if !strings.Contains(reason, "no prior") {
		t.Errorf("unexpected reason: %q", reason)
	}
}

func TestCheckInactiveTargets_InactiveHealthy_TriggersShutdown(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastActivity = tp.clock.Now().Add(-1 * time.Hour)
	tp.machine.mu.Unlock()

	tp.svc.checkInactiveMachines()

	select {
	case <-tp.ssh.done:
	default:
		t.Error("expected SSH shutdown to be called for inactive healthy target")
	}
}

func TestCheckInactiveTargets_InactiveUnhealthy_NoShutdown(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = false
	tp.machine.LastActivity = tp.clock.Now().Add(-1 * time.Hour)
	tp.machine.mu.Unlock()

	tp.svc.checkInactiveMachines()

	select {
	case <-tp.ssh.done:
		t.Error("shutdown must not be called for an unhealthy target")
	default:
	}
}

func TestCheckInactiveTargets_Active_NoShutdown(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastActivity = tp.clock.Now().Add(-5 * time.Minute) // well within threshold
	tp.machine.mu.Unlock()

	tp.svc.checkInactiveMachines()

	select {
	case <-tp.ssh.done:
		t.Error("shutdown must not be called for an active target")
	default:
	}
}

func TestCheckInactiveTargets_NoThreshold_NoShutdown(t *testing.T) {
	tp := newTestProxy(t, nil)
	// InactivityThreshold is unset by default in newTestProxy

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastActivity = tp.clock.Now().Add(-48 * time.Hour)
	tp.machine.mu.Unlock()

	tp.svc.checkInactiveMachines()

	select {
	case <-tp.ssh.done:
		t.Error("shutdown must not be called when no inactivity threshold is set")
	default:
	}
}

func TestCheckInactiveMachines_TrafficOnOneRouteKeepsTheMachineAlive(t *testing.T) {
	// Two routes to one box used to mean two targets with the same MAC, each with
	// its own inactivity clock. The quiet clock would suspend the machine while the
	// busy one was still serving.
	tp := newTestProxy(t, nil)
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	quiet := &Route{
		Name:        "quiet.local",
		Machine:     tp.machine,
		Hostname:    "quiet.local",
		Destination: tp.route.Destination,
	}
	tp.svc.config.Routes = append(tp.svc.config.Routes, quiet)
	tp.svc.config.RoutesByHostname["quiet.local"] = quiet

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.mu.Unlock()

	// An hour passes with traffic arriving only on the busy route.
	for i := 0; i < 4; i++ {
		tp.clock.Advance(15 * time.Minute)
		tp.machine.mu.Lock()
		tp.machine.LastActivity = tp.clock.Now()
		tp.machine.mu.Unlock()
		tp.svc.checkInactiveMachines()
	}

	if got := tp.ssh.calls(); got != 0 {
		t.Errorf("machine was shut down %d time(s) despite continuous traffic on one of its routes", got)
	}
}

func TestShutdownTarget_SSH(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.IsHealthy = true

	err := tp.svc.shutdownMachine(testMachineName)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	select {
	case <-tp.ssh.done:
	default:
		t.Error("expected SSH executor to be called")
	}

	tp.machine.mu.RLock()
	healthy := tp.machine.IsHealthy
	tp.machine.mu.RUnlock()
	if healthy {
		t.Error("expected IsHealthy=false after shutdown")
	}
}

func TestShutdownTarget_SSH_Error(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.ssh.err = fmt.Errorf("connection refused")
	tp.machine.IsHealthy = true

	err := tp.svc.shutdownMachine(testMachineName)
	if err == nil {
		t.Fatal("expected error from SSH executor, got nil")
	}
}

func TestShutdownTarget_HTTP_Success(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer backend.Close()

	tp := newTestProxy(t, nil)
	tp.machine.Config.SSHHost = "" // clear SSH config
	tp.machine.Config.SSHUser = ""
	tp.machine.Config.SSHKeyPath = ""
	tp.machine.Config.ShutdownCommand = ""
	tp.machine.Config.ShutdownHTTPUrl = backend.URL + "/shutdown"
	tp.machine.IsHealthy = true

	err := tp.svc.shutdownMachine(testMachineName)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	tp.machine.mu.RLock()
	healthy := tp.machine.IsHealthy
	tp.machine.mu.RUnlock()
	if healthy {
		t.Error("expected IsHealthy=false after HTTP shutdown")
	}
}

func TestShutdownTarget_HTTP_NonSuccess(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer backend.Close()

	tp := newTestProxy(t, nil)
	tp.machine.Config.SSHHost = ""
	tp.machine.Config.SSHUser = ""
	tp.machine.Config.SSHKeyPath = ""
	tp.machine.Config.ShutdownCommand = ""
	tp.machine.Config.ShutdownHTTPUrl = backend.URL + "/shutdown"

	err := tp.svc.shutdownMachine(testMachineName)
	if err == nil {
		t.Fatal("expected error for 500 response, got nil")
	}
}

func TestShutdownTarget_HTTP_CustomOKStatus(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(202)
	}))
	defer backend.Close()

	tp := newTestProxy(t, nil)
	tp.machine.Config.SSHHost = ""
	tp.machine.Config.SSHUser = ""
	tp.machine.Config.SSHKeyPath = ""
	tp.machine.Config.ShutdownCommand = ""
	tp.machine.Config.ShutdownHTTPUrl = backend.URL + "/shutdown"
	tp.machine.Config.ShutdownHTTPOKStatus = 202

	err := tp.svc.shutdownMachine(testMachineName)
	if err != nil {
		t.Fatalf("expected success for 202 with custom ok_status=202, got: %v", err)
	}
}

func TestShutdownTarget_HTTP_CustomOKStatus_Mismatch(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer backend.Close()

	tp := newTestProxy(t, nil)
	tp.machine.Config.SSHHost = ""
	tp.machine.Config.SSHUser = ""
	tp.machine.Config.SSHKeyPath = ""
	tp.machine.Config.ShutdownCommand = ""
	tp.machine.Config.ShutdownHTTPUrl = backend.URL + "/shutdown"
	tp.machine.Config.ShutdownHTTPOKStatus = 202 // expects 202, gets 200

	err := tp.svc.shutdownMachine(testMachineName)
	if err == nil {
		t.Fatal("expected error when status doesn't match custom ok_status")
	}
}

func TestShutdownTarget_NoConfig(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.Config.SSHHost = ""
	tp.machine.Config.SSHUser = ""
	tp.machine.Config.SSHKeyPath = ""
	tp.machine.Config.ShutdownCommand = ""
	tp.machine.Config.ShutdownHTTPUrl = ""

	err := tp.svc.shutdownMachine(testMachineName)
	if err == nil {
		t.Fatal("expected error when no shutdown config, got nil")
	}
}

// ---------------------------------------------------------------------------
// LoadConfig tests
// ---------------------------------------------------------------------------

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "doormouse-test.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const validConfig = `
port = "8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[targets]]
name = "server"
hostname = "server.local"
destination = "http://192.168.1.10:80"
health_endpoint = "http://192.168.1.10:80/health"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "255.255.255.255"
wol_port = 9
`

// mustContain fails unless err is non-nil and mentions each fragment. Config errors
// are read by an operator at startup, so what they say is the feature.
func mustContain(t *testing.T, err error, fragments ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected a config error, got nil")
	}
	for _, fragment := range fragments {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("error %q does not mention %q", err, fragment)
		}
	}
}

const machineAndRouteHeader = `
port = "8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"
`

func TestLoadConfig_MachineNeedsAHealthCheck(t *testing.T) {
	// Without it every Check hits checkHTTP with an empty endpoint, fails with
	// `unsupported protocol scheme ""`, and leaves the machine permanently unhealthy:
	// every request then wakes it, spraying WOL for the whole timeout before a 503.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
mac_address = "AA:BB:CC:DD:EE:FF"

[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local"
`), RealClock{})

	mustContain(t, err, "nas", "health_check")
}

func TestLoadConfig_TCPRouteDestinationMustCarryAPort(t *testing.T) {
	// An explicit health_check skipped the only code path that validated destination,
	// so this used to load and then fail per connection — after the client had been
	// accepted and the machine woken.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_check = "tcp://nas.local:22"

[[routes]]
machine = "nas"
listen_port = 2222
destination = "nas.local"
health_check = "tcp://nas.local:22"
`), RealClock{})

	mustContain(t, err, "nas.local", "host:port")
}

func TestLoadConfig_HTTPRouteDestinationMustBeAnHTTPURL(t *testing.T) {
	// url.Parse accepts "nas.local:2342" happily — as scheme "nas.local" with opaque
	// body "2342", since dots are legal in scheme names. The reverse proxy is then
	// built on nonsense and 502s every request with nothing explaining why.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_check = "tcp://nas.local:22"

[[routes]]
machine = "nas"
hostname = "photos.home.com"
destination = "nas.local:2342"
health_check = "tcp://nas.local:2342"
`), RealClock{})

	mustContain(t, err, "nas.local:2342", "http")
}

func TestLoadConfig_RejectsUnknownKeys(t *testing.T) {
	// BurntSushi reports unmatched keys through MetaData.Undecoded, which LoadConfig
	// used to discard. A misspelling therefore decoded silently into a zero value,
	// which is how an empty health_check gets into a config in the first place.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_chek = "tcp://nas.local:22"

[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local"
`), RealClock{})

	mustContain(t, err, "health_chek")
}

func TestLoadConfig_MachineKeyBelowAnInterfaceBlockExplainsTheOrdering(t *testing.T) {
	// TOML hands health_check to the interface above it. Reported as a bare
	// unknown key, that reads like a typo in a key that is spelled correctly.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
broadcast_ip = "192.168.1.255"

[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE:01"

health_check = "tcp://nas.local:22"
`+interfacesRoute), RealClock{})

	mustContain(t, err, "machines.interfaces.health_check", "above")
}

func TestLoadConfig_UnknownMachineKeyGetsNoInterfaceHint(t *testing.T) {
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_chek = "tcp://nas.local:22"
`+interfacesRoute), RealClock{})

	mustContain(t, err, "health_chek")
	if strings.Contains(err.Error(), "interface") {
		t.Errorf("a typo outside an interface block should not mention interfaces, got: %v", err)
	}
}

func TestLoadConfig_MachineHealthCheckMustCarryAUsableScheme(t *testing.T) {
	// Requiring the key to be non-empty is not enough: Check routes tcp:// to a dialer
	// and everything else to an HTTP client, so a bare "nas.local:22" is parsed as a
	// URL with scheme "nas.local" and fails every single check. That is the same
	// permanently-unhealthy machine as an empty value, reached a different way.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_check = "nas.local:22"

[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local"
`), RealClock{})

	mustContain(t, err, "nas.local:22", "tcp://")
}

func TestLoadConfig_RouteHealthCheckMustCarryAUsableScheme(t *testing.T) {
	// A derived route check is always tcp://host:port, so only an explicit one can be
	// malformed — and an explicit one is exactly what skips the derivation path.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_check = "tcp://nas.local:22"

[[routes]]
machine = "nas"
hostname = "photos.home.com"
destination = "http://nas.local:2342"
health_check = "nas.local:2342/ping"
`), RealClock{})

	mustContain(t, err, "nas.local:2342/ping")
}

func TestLoadConfig_TCPHealthCheckMustCarryAPort(t *testing.T) {
	// tcp:// goes straight to SplitHostPort at dial time; catch a missing port here.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_check = "tcp://nas.local"

[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local"
`), RealClock{})

	mustContain(t, err, "tcp://nas.local", "host:port")
}

func TestLoadConfig_AcceptsEveryUsableHealthCheckScheme(t *testing.T) {
	// The three forms the checker actually understands must keep loading.
	for _, check := range []string{
		"tcp://nas.local:22",
		"http://nas.local/ping",
		"https://nas.local:8007/api2/json/ping",
	} {
		if _, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[machines]]
name = "nas"
health_check = "`+check+`"

[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local"
`), RealClock{}); err != nil {
			t.Errorf("health_check %q should load, got %v", check, err)
		}
	}
}

func TestLoadConfig_AcceptsTheShippedExampleConfig(t *testing.T) {
	// The documented example must survive every rule added here, or the rules are
	// wrong. Guards the strict unknown-key check against the config we ship.
	if _, err := LoadConfig("config.toml", RealClock{}); err != nil {
		t.Fatalf("the shipped config.toml no longer loads: %v", err)
	}
}

func TestMigrateConfigFile_OutputLoadsUnderTheSameRules(t *testing.T) {
	// The sidecar is offered to operators as a drop-in replacement, so it has to pass
	// the validation the loader now applies. A migration that emits a config the
	// loader rejects is worse than no migration at all.
	path := writeTempConfig(t, validConfig)
	MigrateConfigFile(path, &recordingLogger{})

	migrated := strings.TrimSuffix(path, ".toml") + ".migrated.toml"
	if _, err := os.Stat(migrated); err != nil {
		t.Fatalf("migration wrote no sidecar: %v", err)
	}

	if _, err := LoadConfig(migrated, RealClock{}); err != nil {
		t.Fatalf("the migrated config does not load: %v", err)
	}
}

func TestLoadConfig_LegacyTargetWithoutHealthEndpointIsRejected(t *testing.T) {
	// A legacy target with no health_endpoint migrates to a machine with no
	// health_check, which is exactly the permanently-unhealthy case above. It should
	// fail at load, and the message should name the key the operator actually wrote.
	_, err := LoadConfig(writeTempConfig(t, machineAndRouteHeader+`
[[targets]]
name = "server"
hostname = "server.local"
destination = "http://192.168.1.10:80"
mac_address = "AA:BB:CC:DD:EE:FF"
`), RealClock{})

	mustContain(t, err, "server", "health_endpoint")
}

func TestLoadConfig_Valid(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, validConfig), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Port != ":8080" {
		t.Errorf("Port = %q, want :8080", cfg.Port)
	}
	if cfg.Timeout != time.Minute {
		t.Errorf("Timeout = %v, want 1m", cfg.Timeout)
	}
	if _, ok := cfg.Machines["server"]; !ok {
		t.Error("expected machine 'server' in map")
	}
	route, ok := cfg.RoutesByHostname["server.local"]
	if !ok {
		t.Fatal("expected a route for hostname server.local")
	}
	if route.Machine != cfg.Machines["server"] {
		t.Error("route server.local should point at machine 'server'")
	}
}

const twoTargetConfig = `
port = "8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[targets]]
name = "alpha"
hostname = "alpha.local"
destination = "http://192.168.1.10:80"
health_endpoint = "http://192.168.1.10:80/health"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "255.255.255.255"
wol_port = 9

[[targets]]
name = "beta"
hostname = "beta.local"
destination = "http://192.168.1.11:80"
health_endpoint = "http://192.168.1.11:80/health"
mac_address = "11:22:33:44:55:66"
broadcast_ip = "255.255.255.255"
wol_port = 9
`

const machinesRoutesConfig = `
port = "8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[machines]]
name = "nas"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "255.255.255.255"
wol_port = 9
health_check = "tcp://nas.local:22"
inactivity_threshold = "1h"
ssh_host = "nas.local:22"
ssh_user = "doormouse"
ssh_key_path = "/app/private_key"
shutdown_command = "sudo systemctl suspend"

[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local"
`

func TestLoadConfig_MachinesAndRoutes(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, machinesRoutesConfig), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	machine, ok := cfg.Machines["nas"]
	if !ok {
		t.Fatalf("expected machine 'nas', got %v", cfg.Machines)
	}
	wantInterfaces := []WOLInterface{{MacAddress: "AA:BB:CC:DD:EE:FF", BroadcastIP: "255.255.255.255"}}
	if !reflect.DeepEqual(machine.Config.Interfaces, wantInterfaces) {
		t.Errorf("Interfaces = %+v, want %+v", machine.Config.Interfaces, wantInterfaces)
	}
	if machine.Config.HealthCheck != "tcp://nas.local:22" {
		t.Errorf("HealthCheck = %q", machine.Config.HealthCheck)
	}
	if machine.Config.InactivityThreshold != time.Hour {
		t.Errorf("InactivityThreshold = %v, want 1h", machine.Config.InactivityThreshold)
	}
	if machine.Config.ShutdownCommand != "sudo systemctl suspend" {
		t.Errorf("ShutdownCommand = %q", machine.Config.ShutdownCommand)
	}

	route, ok := cfg.RoutesByHostname["files.home.com"]
	if !ok {
		t.Fatalf("expected a route for files.home.com, got %v", cfg.RoutesByHostname)
	}
	if route.Destination != "http://nas.local" {
		t.Errorf("Destination = %q", route.Destination)
	}
	if route.Machine != machine {
		t.Error("route should point at the 'nas' machine")
	}
}

func TestLoadConfig_ManyRoutesShareOneMachine(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[routes]]
machine = "nas"
hostname = "photos.home.com"
destination = "http://nas.local:2342"

[[routes]]
machine = "nas"
listen_port = 2222
destination = "nas.local:22"
`
	result, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Machines) != 1 {
		t.Errorf("Machines = %d, want 1", len(result.Machines))
	}
	if len(result.Routes) != 3 {
		t.Fatalf("Routes = %d, want 3", len(result.Routes))
	}

	machine := result.Machines["nas"]
	for _, route := range result.Routes {
		if route.Machine != machine {
			t.Errorf("route %s points at a different Machine value; all three must share one", route.Name)
		}
	}

	tcpRoutes := 0
	for _, route := range result.Routes {
		if route.IsTCP() {
			tcpRoutes++
			if route.ListenPort != 2222 {
				t.Errorf("TCP route ListenPort = %d, want 2222", route.ListenPort)
			}
			if route.Destination != "nas.local:22" {
				t.Errorf("TCP route Destination = %q", route.Destination)
			}
		}
	}
	if tcpRoutes != 1 {
		t.Errorf("TCP routes = %d, want 1", tcpRoutes)
	}
}

func TestLoadConfig_RouteReferencingUnknownMachine(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[routes]]
machine = "typo"
hostname = "other.home.com"
destination = "http://nas.local"
`
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected an error for a route referencing an undefined machine")
	}
	if !strings.Contains(err.Error(), "typo") {
		t.Errorf("error should name the unknown machine, got: %v", err)
	}
}

func TestLoadConfig_DuplicateMachineName(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[machines]]
name = "nas"
mac_address = "11:22:33:44:55:66"
health_check = "tcp://other.local:22"
`
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected an error for two machines sharing a name")
	}
	if !strings.Contains(err.Error(), "nas") {
		t.Errorf("error should name the duplicated machine, got: %v", err)
	}
}

func TestLoadConfig_MachineWithoutName(t *testing.T) {
	// No routes, so the only thing that can fail is the missing machine name.
	cfg := `
port = "8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[machines]]
mac_address = "AA:BB:CC:DD:EE:FF"
health_check = "tcp://nas.local:22"
`
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected an error for a machine with no name")
	}
	if !strings.Contains(err.Error(), "name") {
		t.Errorf("error should point at the missing name, got: %v", err)
	}
}

func TestLoadConfig_DuplicateHostnameAcrossRoutes(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local:9999"
`
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected an error for two routes sharing a hostname")
	}
	if !strings.Contains(err.Error(), "files.home.com") {
		t.Errorf("error should name the duplicated hostname, got: %v", err)
	}
}

func TestLoadConfig_DuplicateListenPortAcrossRoutes(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[routes]]
machine = "nas"
listen_port = 2222
destination = "nas.local:22"

[[routes]]
machine = "nas"
listen_port = 2222
destination = "nas.local:23"
`
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected an error for two routes sharing a listen port")
	}
	if !strings.Contains(err.Error(), "2222") {
		t.Errorf("error should name the duplicated port, got: %v", err)
	}
}

func TestLoadConfig_RouteMustHaveExactlyOneOfHostnameOrListenPort(t *testing.T) {
	tests := []struct {
		name  string
		route string
	}{
		{"neither", `
[[routes]]
machine = "nas"
destination = "http://nas.local"
`},
		{"both", `
[[routes]]
machine = "nas"
hostname = "both.home.com"
listen_port = 3333
destination = "http://nas.local"
`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfig(writeTempConfig(t, machinesRoutesConfig+tc.route), RealClock{})
			if err == nil {
				t.Fatal("expected an error: a route is reached by hostname or by listen port, never neither or both")
			}
		})
	}
}

func TestLoadConfig_LegacyAndNewFormatTogether(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[targets]]
name = "old"
hostname = "old.home.com"
destination = "http://old.local"
health_endpoint = "http://old.local/ping"
mac_address = "99:88:77:66:55:44"
`
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected an error when a config mixes [[targets]] with [[machines]]")
	}
}

func TestLoadConfig_MachineShutdownValidation(t *testing.T) {
	tests := []struct {
		name  string
		extra string
	}{
		{"both ssh and http shutdown", `shutdown_command = "sudo systemctl suspend"
shutdown_http_url = "http://nas.local/api/shutdown"`},
		{"http method without url", `shutdown_http_method = "PUT"`},
		{"http ok status without url", `shutdown_http_ok_status = 202`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := strings.Replace(machinesRoutesConfig,
				`shutdown_command = "sudo systemctl suspend"`, tc.extra, 1)
			_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
			if err == nil {
				t.Fatal("expected a validation error")
			}
			if !strings.Contains(err.Error(), "nas") {
				t.Errorf("error should name the machine, got: %v", err)
			}
		})
	}
}

func TestLoadConfig_RouteHealthCheckExplicitOrDerived(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[routes]]
machine = "nas"
hostname = "photos.home.com"
destination = "http://nas.local:2342"
health_check = "http://nas.local:2342/ping"

[[routes]]
machine = "nas"
listen_port = 2222
destination = "nas.local:22"
`
	result, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	explicit := result.RoutesByHostname["photos.home.com"]
	if explicit.HealthCheck != "http://nas.local:2342/ping" {
		t.Errorf("an explicit health_check should win, got %q", explicit.HealthCheck)
	}

	derived := result.RoutesByHostname["files.home.com"]
	if derived.HealthCheck != "tcp://nas.local:80" {
		t.Errorf("HTTP route without health_check should dial its destination, got %q", derived.HealthCheck)
	}

	tcpRoute := result.RoutesByListenPort[2222]
	if tcpRoute.HealthCheck != "tcp://nas.local:22" {
		t.Errorf("TCP route without health_check should dial its destination, got %q", tcpRoute.HealthCheck)
	}
}

func TestLoadConfig_PreserveHostIsOptInPerRoute(t *testing.T) {
	cfg := machinesRoutesConfig + `
[[routes]]
machine = "nas"
hostname = "photos.home.com"
destination = "http://nas.local"
preserve_host = true
`
	result, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.RoutesByHostname["photos.home.com"].PreserveHost {
		t.Error("route with preserve_host = true should preserve the Host header")
	}
	if result.RoutesByHostname["files.home.com"].PreserveHost {
		t.Error("route without preserve_host should rewrite the Host header, as before")
	}
}

func TestLoadConfig_PreserveHostOnTCPRouteIsRejected(t *testing.T) {
	// A TCP route forwards raw bytes and never reads a Host header, so the
	// setting could only mislead.
	_, err := LoadConfig(writeTempConfig(t, machinesRoutesConfig+`
[[routes]]
machine = "nas"
listen_port = 2222
destination = "nas.local:22"
preserve_host = true
`), RealClock{})

	mustContain(t, err, ":2222", "preserve_host")
}

const interfacesMachineHeader = machineAndRouteHeader + `
[[machines]]
name = "nas"
health_check = "tcp://nas.local:22"
`

const interfacesRoute = `
[[routes]]
machine = "nas"
hostname = "files.home.com"
destination = "http://nas.local"
`

func TestLoadConfig_MachineWithSeveralInterfaces(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, interfacesMachineHeader+`
broadcast_ip = "192.168.1.255"

[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE:01"

[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE:02"
broadcast_ip = "192.168.20.255"
`+interfacesRoute), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The machine's broadcast_ip is the default; an interface on another subnet
	// overrides it.
	want := []WOLInterface{
		{MacAddress: "AA:BB:CC:DD:EE:01", BroadcastIP: "192.168.1.255"},
		{MacAddress: "AA:BB:CC:DD:EE:02", BroadcastIP: "192.168.20.255"},
	}
	if got := cfg.Machines["nas"].Config.Interfaces; !reflect.DeepEqual(got, want) {
		t.Errorf("Interfaces = %+v, want %+v", got, want)
	}
}

func TestLoadConfig_InterfaceErrors(t *testing.T) {
	tests := []struct {
		name      string
		machine   string
		fragments []string
	}{
		{
			name: "mac_address and interfaces together",
			machine: `
mac_address = "AA:BB:CC:DD:EE:01"
broadcast_ip = "192.168.1.255"

[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE:02"
`,
			fragments: []string{"nas", "mac_address", "interfaces"},
		},
		{
			name: "interface without a mac_address",
			machine: `
broadcast_ip = "192.168.1.255"

[[machines.interfaces]]
broadcast_ip = "192.168.20.255"
`,
			fragments: []string{"nas", "interface 1", "needs a mac_address"},
		},
		{
			name: "interface with a mistyped mac_address",
			machine: `
broadcast_ip = "192.168.1.255"

[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE:01"

[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE"
`,
			fragments: []string{"nas", "interface 2", "AA:BB:CC:DD:EE"},
		},
		{
			name: "interface with no broadcast_ip to fall back on",
			machine: `
[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE:01"
`,
			fragments: []string{"nas", "AA:BB:CC:DD:EE:01", "broadcast_ip"},
		},
		{
			name: "same interface listed twice",
			machine: `
broadcast_ip = "192.168.1.255"

[[machines.interfaces]]
mac_address = "AA:BB:CC:DD:EE:01"

[[machines.interfaces]]
mac_address = "aa-bb-cc-dd-ee-01"
`,
			fragments: []string{"nas", "twice"},
		},
		{
			name: "mistyped top-level mac_address",
			machine: `
mac_address = "not-a-mac"
broadcast_ip = "192.168.1.255"
`,
			fragments: []string{"nas", "mac_address", "not-a-mac"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfig(writeTempConfig(t, interfacesMachineHeader+tc.machine+interfacesRoute), RealClock{})
			mustContain(t, err, tc.fragments...)
		})
	}
}

func TestLoadConfig_RouteWithUndialableDestination(t *testing.T) {
	cfg := strings.Replace(machinesRoutesConfig,
		`destination = "http://nas.local"`, `destination = "nas.local"`, 1)
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected an error for a destination that is neither a URL nor host:port")
	}
}

func TestLoadConfig_EachLegacyTargetBecomesItsOwnMachineAndRoute(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, twoTargetConfig), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(cfg.Machines) != 2 {
		t.Errorf("Machines = %d, want 2", len(cfg.Machines))
	}
	if len(cfg.Routes) != 2 {
		t.Errorf("Routes = %d, want 2", len(cfg.Routes))
	}

	for hostname, wantMachine := range map[string]string{"alpha.local": "alpha", "beta.local": "beta"} {
		route, ok := cfg.RoutesByHostname[hostname]
		if !ok {
			t.Fatalf("no route for hostname %s", hostname)
		}
		if route.Machine.Name != wantMachine {
			t.Errorf("route %s points at machine %q, want %q", hostname, route.Machine.Name, wantMachine)
		}
		if route.Machine != cfg.Machines[wantMachine] {
			t.Errorf("route %s does not share the Machine held in cfg.Machines[%q]", hostname, wantMachine)
		}
	}

	if reflect.DeepEqual(cfg.Machines["alpha"].Config.Interfaces, cfg.Machines["beta"].Config.Interfaces) {
		t.Error("machines should keep their own MAC addresses")
	}
}

func TestLoadConfig_DefaultPort(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, strings.ReplaceAll(validConfig, `port = "8080"`, "")), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Port != ":8080" {
		t.Errorf("Port = %q, want :8080 (default)", cfg.Port)
	}
}

func TestLoadConfig_MissingHostname(t *testing.T) {
	cfg := strings.ReplaceAll(validConfig, `hostname = "server.local"`, "")
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected error for missing hostname")
	}
}

func TestLoadConfig_DuplicateHostname(t *testing.T) {
	extra := `
[[targets]]
name = "server2"
hostname = "server.local"
destination = "http://192.168.1.11:80"
health_endpoint = "http://192.168.1.11:80/health"
mac_address = "11:22:33:44:55:66"
`
	_, err := LoadConfig(writeTempConfig(t, validConfig+extra), RealClock{})
	if err == nil {
		t.Fatal("expected error for duplicate hostname")
	}
}

func TestLoadConfig_BothShutdownMethods(t *testing.T) {
	extra := `
shutdown_command = "shutdown -h now"
shutdown_http_url = "http://server.local/shutdown"
`
	cfg := strings.Replace(validConfig, "wol_port = 9", "wol_port = 9\n"+extra, 1)
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected error when both shutdown_command and shutdown_http_url are set")
	}
}

func TestLoadConfig_HTTPMethodWithoutURL(t *testing.T) {
	extra := `shutdown_http_method = "DELETE"`
	cfg := strings.Replace(validConfig, "wol_port = 9", "wol_port = 9\n"+extra, 1)
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected error when shutdown_http_method set without shutdown_http_url")
	}
}

func TestLoadConfig_BadDuration(t *testing.T) {
	cfg := strings.ReplaceAll(validConfig, `timeout = "1m"`, `timeout = "notaduration"`)
	_, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err == nil {
		t.Fatal("expected error for bad timeout duration")
	}
}

func TestLoadConfig_InactivityThreshold(t *testing.T) {
	extra := `inactivity_threshold = "2h"`
	cfg := strings.Replace(validConfig, "wol_port = 9", "wol_port = 9\n"+extra, 1)
	result, err := LoadConfig(writeTempConfig(t, cfg), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := result.Machines["server"].Config.InactivityThreshold; got != 2*time.Hour {
		t.Errorf("machine server InactivityThreshold = %v, want 2h", got)
	}
}

// writeSelfSignedCert writes a throwaway cert/key pair for 127.0.0.1 and returns
// their paths, so the TLS branch is exercised through LoadX509KeyPair as configured.
func writeSelfSignedCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestServeHTTP_ServesTLSWhenCertificatesAreConfigured(t *testing.T) {
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tp.svc.config.SSLCertificate, tp.svc.config.SSLCertificateKey = writeSelfSignedCert(t)

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	served := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", tp.svc.handleRequest)
	go func() { served <- tp.svc.serveHTTP(ctx, &http.Server{Handler: mux}, listener) }()

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	url := "https://" + listener.Addr().String() + "/"

	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest("GET", url, nil)
		req.Host = testHostname
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if resp.TLS == nil {
		t.Error("expected the connection to be TLS")
	}

	// A cancelled context must shut the server down cleanly, not surface an error.
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("serveHTTP returned %v on shutdown, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveHTTP did not return after the context was cancelled")
	}
}

func TestServeHTTP_MissingCertificateIsReported(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.svc.config.SSLCertificate = filepath.Join(t.TempDir(), "absent.pem")
	tp.svc.config.SSLCertificateKey = filepath.Join(t.TempDir(), "absent.key")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	err = tp.svc.serveHTTP(context.Background(), &http.Server{}, listener)
	if err == nil {
		t.Fatal("expected an error when the configured certificate cannot be loaded")
	}
}

// ---------------------------------------------------------------------------
// TCP routes
// ---------------------------------------------------------------------------

// startEchoBackend returns the address of a TCP server that echoes what it reads.
func startEchoBackend(t *testing.T) string {
	t.Helper()
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })

	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(conn, conn)
				conn.Close()
			}()
		}
	}()
	return backend.Addr().String()
}

// newTCPTestProxy wires a TCP route on the shared test machine and starts serving
// it on an ephemeral port. Pass destination="" for an echo backend. It returns the
// proxy and the address to dial. The route must be fully configured before serving
// starts, so callers that need their own upstream pass it here.
func newTCPTestProxy(t *testing.T, destination string) (*testProxy, *Route, string) {
	t.Helper()
	tp := newTestProxy(t, nil)
	backendAddr := destination
	if backendAddr == "" {
		backendAddr = startEchoBackend(t)
	}

	route := &Route{
		Name:        ":0",
		Machine:     tp.machine,
		ListenPort:  1,
		Destination: backendAddr,
		HealthCheck: tcpScheme + backendAddr,
		IsReady:     true,
		LastCheck:   tp.clock.Now(),
	}
	tp.svc.config.Routes = []*Route{route}
	tp.svc.config.RoutesByHostname = map[string]*Route{}
	tp.svc.config.RoutesByListenPort = map[int]*Route{1: route}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go tp.svc.serveTCPRoute(ctx, listener, route)

	return tp, route, listener.Addr().String()
}

func TestTCPRoute_LiveMachineButUnreadyRoute_DoesNotDialUpstream(t *testing.T) {
	// Liveness says the box is up (sshd answers); this route's service has not
	// started yet. Dialing now would hand the client a closed connection.
	var dialed int32
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&dialed, 1)
			conn.Close()
		}
	}()

	tp, route, proxyAddr := newTCPTestProxy(t, upstream.Addr().String())

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	route.mu.Lock()
	route.IsReady = false
	route.LastCheck = time.Time{}
	route.mu.Unlock()

	tp.health.setResult(false)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Drive the readiness poll past its timeout.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tp.clock.Advance(tp.svc.config.Timeout + time.Second)
		time.Sleep(5 * time.Millisecond)
		if atomic.LoadInt32(&dialed) > 0 {
			break
		}
	}

	if got := atomic.LoadInt32(&dialed); got != 0 {
		t.Errorf("upstream was dialled %d time(s); an unready route must not be forwarded to", got)
	}
}

func TestTCPRoute_ClientHalfCloseStillReceivesTheFullResponse(t *testing.T) {
	// `ssh host 'cat bigfile' > out` and scp both half-close the client write side
	// once the request is sent. Tearing the pair down when that direction ends would
	// truncate the response still streaming back.
	const payload = 256 * 1024

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(io.Discard, conn) // drain until the client half-closes
				time.Sleep(50 * time.Millisecond)
				conn.Write(bytes.Repeat([]byte("y"), payload))
			}()
		}
	}()

	tp, _, proxyAddr := newTCPTestProxy(t, upstream.Addr().String())
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("give me the file\n")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("reading the response failed: %v", err)
	}
	if len(got) != payload {
		t.Errorf("received %d bytes, want %d; the response was cut short when the client half-closed", len(got), payload)
	}
}

func TestTCPRoute_ForwardsBytesBothWays(t *testing.T) {
	tp, _, proxyAddr := newTCPTestProxy(t, "")

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.LastActivity = tp.clock.Now().Add(-time.Hour)
	tp.machine.mu.Unlock()

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("could not connect to the TCP route: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello sshd\n")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if got != "hello sshd\n" {
		t.Errorf("got %q, want the echoed payload", got)
	}

	tp.machine.mu.RLock()
	lastActivity := tp.machine.LastActivity
	tp.machine.mu.RUnlock()
	if !lastActivity.Equal(tp.clock.Now()) {
		t.Errorf("LastActivity = %v, want it bumped to %v by the TCP connection", lastActivity, tp.clock.Now())
	}

	if tp.wol.callCount() != 0 {
		t.Error("a live machine should not be sent WOL packets")
	}
}

// TestTCPRoute_WakesMachineBeforeForwarding checks that a TCP connection to an
// asleep machine is not forwarded until the wake path has actually sent magic
// packets, and is forwarded once the machine answers.
func TestTCPRoute_WakesMachineBeforeForwarding(t *testing.T) {
	tp, _, proxyAddr := newTCPTestProxy(t, "")

	// The box is asleep: the health checker keeps saying so until a magic packet
	// has actually gone out, which is what proves the wake path ran.
	tp.health.setResult(false)

	connErr := make(chan error, 1)
	payload := make(chan string, 1)
	go func() {
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			connErr <- err
			return
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("wake me\n")); err != nil {
			connErr <- err
			return
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			connErr <- err
			return
		}
		payload <- line
	}()

	tp.wol.waitForCalls(t, 1, 5*time.Second)
	tp.health.setResult(true) // the wake landed; the box now answers

	// Let the wake poll fire.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tp.clock.Advance(tp.svc.config.PollInterval)
		select {
		case line := <-payload:
			if line != "wake me\n" {
				t.Errorf("got %q, want the echoed payload", line)
			}
			return
		case err := <-connErr:
			t.Fatalf("connection failed: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatal("connection was never forwarded after the machine woke")
}

func TestCheckInactiveMachines_OpenConnectionBlocksShutdown(t *testing.T) {
	// An SSH session is idle by nature: hours can pass with no bytes moving. Timing
	// out on LastActivity alone would suspend the box under a logged-in user.
	tp, _, proxyAddr := newTCPTestProxy(t, "")
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hi\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 5*time.Second, "the forwarded connection to be counted", func() bool {
		return tp.machine.openConnections() == 1
	})

	// Go quiet for well past the threshold while the connection stays open.
	tp.clock.Advance(2 * time.Hour)
	tp.svc.checkInactiveMachines()

	if got := tp.ssh.calls(); got != 0 {
		t.Errorf("machine was shut down %d time(s) with a connection still open", got)
	}

	conn.Close()
	waitFor(t, 5*time.Second, "the closed connection to be released", func() bool {
		return tp.machine.openConnections() == 0
	})

	tp.clock.Advance(2 * time.Hour)
	tp.svc.checkInactiveMachines()
	if got := tp.ssh.calls(); got != 1 {
		t.Errorf("shutdowns after the connection closed = %d, want 1", got)
	}
}

func TestCheckInactiveMachines_InactivityCountdownRestartsOnDisconnect(t *testing.T) {
	// A long-lived TCP session — an ssh login left open past the inactivity threshold
	// is the motivating case — must not carry a stale LastActivity from when it began.
	// Without a refresh on release, the very next inactivity tick after logout would
	// see (now - session start) > threshold and shut the machine down instantly.
	tp, _, proxyAddr := newTCPTestProxy(t, "")
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("hi\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the forwarded connection to be counted", func() bool {
		return tp.machine.openConnections() == 1
	})

	// Hold the session open well past the threshold, then disconnect.
	tp.clock.Advance(2 * time.Hour)
	conn.Close()
	waitFor(t, 5*time.Second, "the closed connection to be released", func() bool {
		return tp.machine.openConnections() == 0
	})

	// Immediately after logout the box must stay up: the countdown just restarted.
	tp.svc.checkInactiveMachines()
	if got := tp.ssh.calls(); got != 0 {
		t.Errorf("machine was shut down %d time(s) right after disconnect; countdown must restart on release", got)
	}

	// Stay quiet past the threshold: now the shutdown should fire.
	tp.clock.Advance(31 * time.Minute)
	tp.svc.checkInactiveMachines()
	if got := tp.ssh.calls(); got != 1 {
		t.Errorf("shutdowns after threshold elapsed post-disconnect = %d, want 1", got)
	}
}

func TestCheckInactiveMachines_InFlightHTTPRequestBlocksShutdown(t *testing.T) {
	// A slow upload can outlast the inactivity threshold. LastActivity is stamped when
	// the request starts, so without holding the connection the box would suspend
	// mid-transfer.
	release := make(chan struct{})
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	r := httptest.NewRequest("GET", "/", nil)
	r.Host = testHostname
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		tp.svc.handleRequest(w, r)
		close(done)
	}()

	waitFor(t, 5*time.Second, "the in-flight request to be counted", func() bool {
		return tp.machine.openConnections() == 1
	})

	tp.clock.Advance(2 * time.Hour)
	tp.svc.checkInactiveMachines()
	if got := tp.ssh.calls(); got != 0 {
		t.Errorf("machine was shut down %d time(s) during an in-flight request", got)
	}

	close(release)
	<-done
	waitFor(t, 5*time.Second, "the finished request to be released", func() bool {
		return tp.machine.openConnections() == 0
	})
}

func TestCheckInactiveMachines_HTTPInactivityCountdownRestartsOnRequestEnd(t *testing.T) {
	// Same shape as the TCP disconnect test, on the HTTP path. A slow upload or
	// long download that outlasts the inactivity threshold must not trigger a
	// shutdown the moment the response finishes: the countdown restarts at the
	// end of the request, not at its start.
	release := make(chan struct{})
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	r := httptest.NewRequest("GET", "/", nil)
	r.Host = testHostname
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		tp.svc.handleRequest(w, r)
		close(done)
	}()
	waitFor(t, 5*time.Second, "the in-flight request to be counted", func() bool {
		return tp.machine.openConnections() == 1
	})

	// Hold the request open well past the threshold, then finish it.
	tp.clock.Advance(2 * time.Hour)
	close(release)
	<-done
	waitFor(t, 5*time.Second, "the finished request to be released", func() bool {
		return tp.machine.openConnections() == 0
	})

	// Immediately after the response the box must stay up: the countdown restarted.
	tp.svc.checkInactiveMachines()
	if got := tp.ssh.calls(); got != 0 {
		t.Errorf("machine was shut down %d time(s) right after the request finished; countdown must restart on release", got)
	}

	// Stay quiet past the threshold: now the shutdown should fire.
	tp.clock.Advance(31 * time.Minute)
	tp.svc.checkInactiveMachines()
	if got := tp.ssh.calls(); got != 1 {
		t.Errorf("shutdowns after threshold elapsed post-response = %d, want 1", got)
	}
}

func TestServeHTTP_WaitsForInFlightRequestsBeforeReturning(t *testing.T) {
	// server.Shutdown() closes the listener first, which unblocks server.Serve() with
	// http.ErrServerClosed while Shutdown is still draining active handlers. If
	// serveHTTP returns on that signal, Start returns, main logs a clean shutdown and
	// exits — killing every in-flight response mid-write. The docstring on serveHTTP
	// promises the opposite; this test pins it.
	tp := newTestProxy(t, nil)

	release := make(chan struct{})
	handlerStarted := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		close(handlerStarted)
		<-release
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("drained"))
	})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()

	server := &http.Server{Handler: mux}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	served := make(chan error, 1)
	go func() { served <- tp.svc.serveHTTP(ctx, server, listener) }()

	// Fire the in-flight request against the real listener.
	responded := make(chan *http.Response, 1)
	reqErr := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/")
		if err != nil {
			reqErr <- err
			return
		}
		responded <- resp
	}()

	select {
	case <-handlerStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("handler never received the request")
	}

	// Ask the server to shut down while the handler is still blocked.
	cancel()

	// serveHTTP must not return while a handler is still running.
	select {
	case err := <-served:
		t.Fatalf("serveHTTP returned before the in-flight request drained: err=%v", err)
	case <-time.After(200 * time.Millisecond):
	}

	// Release the handler; the response must reach the client.
	close(release)

	select {
	case resp := <-responded:
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "drained" {
			t.Errorf("body = %q, want %q — in-flight response was cut off", body, "drained")
		}
	case err := <-reqErr:
		t.Fatalf("in-flight request was dropped by the shutdown: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("request never completed after the handler was released")
	}

	select {
	case err := <-served:
		if err != nil {
			t.Errorf("serveHTTP returned %v after graceful shutdown, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveHTTP did not return after the handler finished")
	}
}

// freePort reserves an ephemeral port and releases it, so a server can bind it by
// number. Inherently racy, but the window is tiny and it is the only way to know a
// port before Start binds it.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func TestStart_WaitsForHTTPDrainWhenTCPRoutesAreConfigured(t *testing.T) {
	// Start returns the first value sent on errs. A TCP route's serve goroutine
	// returns nil within microseconds of cancellation — long before serveHTTP has
	// finished draining — so whenever any TCP route exists that nil is what Start
	// returns, main logs a clean shutdown and exits mid-response. The drain added to
	// serveHTTP is correct on its own and completely bypassed here.
	release := make(chan struct{})
	handlerStarted := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }

	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(handlerStarted)
		<-release
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("drained"))
	}))
	// Registered after newTestProxy so it runs before that helper's backend.Close,
	// which would otherwise block forever on a still-parked handler when this test
	// fails early.
	t.Cleanup(releaseHandler)

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	httpPort := freePort(t)
	tcpPort := freePort(t)

	tcpRoute := &Route{
		Name:        fmt.Sprintf(":%d", tcpPort),
		Machine:     tp.machine,
		ListenPort:  tcpPort,
		Destination: "127.0.0.1:1",
		HealthCheck: "tcp://127.0.0.1:1",
	}
	tp.svc.config.Routes = []*Route{tp.route, tcpRoute}
	tp.svc.config.RoutesByListenPort = map[int]*Route{tcpPort: tcpRoute}
	tp.svc.config.Port = fmt.Sprintf("127.0.0.1:%d", httpPort)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan error, 1)
	go func() { started <- tp.svc.Start(ctx) }()

	// Wait for the HTTP listener to come up, then send a request that blocks.
	waitFor(t, 5*time.Second, "the HTTP listener to accept", func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
		if err != nil {
			return false
		}
		c.Close()
		return true
	})

	responded := make(chan string, 1)
	reqErr := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", httpPort), nil)
		req.Host = testHostname
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			reqErr <- err
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		responded <- string(body)
	}()

	select {
	case <-handlerStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("backend never received the request")
	}

	cancel()

	// Start must not return while an HTTP handler is still running, however fast the
	// TCP route's goroutine unwinds.
	select {
	case err := <-started:
		t.Fatalf("Start returned before the in-flight request drained: err=%v", err)
	case <-time.After(300 * time.Millisecond):
	}

	releaseHandler()

	select {
	case body := <-responded:
		if body != "drained" {
			t.Errorf("body = %q, want %q — the response was cut off by shutdown", body, "drained")
		}
	case err := <-reqErr:
		t.Fatalf("in-flight request was dropped by the shutdown: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("request never completed")
	}

	select {
	case err := <-started:
		if err != nil {
			t.Errorf("Start returned %v on a cancelled context, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after the handler finished")
	}
}

func TestStart_CancelledContextShutsDownWithoutError(t *testing.T) {
	// main() treats a non-nil return as fatal, so a clean shutdown must return nil.
	tp := newTestProxy(t, nil)

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()

	route := &Route{
		Name:        fmt.Sprintf(":%d", port),
		Machine:     tp.machine,
		ListenPort:  port,
		Destination: "127.0.0.1:1",
		HealthCheck: "tcp://127.0.0.1:1",
	}
	tp.svc.config.Routes = []*Route{route}
	tp.svc.config.RoutesByHostname = map[string]*Route{}
	tp.svc.config.RoutesByListenPort = map[int]*Route{port: route}
	tp.svc.config.Port = "127.0.0.1:0"

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- tp.svc.Start(ctx) }()

	// Give the listeners a moment to come up, then ask for shutdown.
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-result:
		if err != nil {
			t.Errorf("Start returned %v on a cancelled context, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after the context was cancelled")
	}

	// The TCP port must be released, or a restart would fail to bind.
	reclaimed, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Errorf("TCP route port %d was not released on shutdown: %v", port, err)
	} else {
		reclaimed.Close()
	}
}

func TestStart_ReportsWhichTCPPortCouldNotBeBound(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port

	tp := newTestProxy(t, nil)
	route := &Route{
		Name:        fmt.Sprintf(":%d", port),
		Machine:     tp.machine,
		ListenPort:  port,
		Destination: "127.0.0.1:1",
		HealthCheck: "tcp://127.0.0.1:1",
	}
	tp.svc.config.Routes = []*Route{route}
	tp.svc.config.RoutesByHostname = map[string]*Route{}
	tp.svc.config.RoutesByListenPort = map[int]*Route{port: route}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := make(chan error, 1)
	go func() { result <- tp.svc.Start(ctx) }()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("expected Start to fail when a TCP route's port is already in use")
		}
		if !strings.Contains(err.Error(), fmt.Sprint(port)) {
			t.Errorf("error should name the port that could not be bound, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not report the unbindable TCP port; it kept running instead")
	}
}

// ---------------------------------------------------------------------------
// Legacy config migration
// ---------------------------------------------------------------------------

func TestMigrateLegacyTargets_CarriesMachineAndRouteFields(t *testing.T) {
	targets := []Target{{
		Name:                 "server",
		Hostname:             "server.local",
		Destination:          "http://192.168.1.10:80",
		HealthEndpoint:       "http://192.168.1.10:80/health",
		MacAddress:           "AA:BB:CC:DD:EE:FF",
		BroadcastIP:          "255.255.255.255",
		WolPort:              9,
		SSHHost:              "server.local:22",
		SSHUser:              "admin",
		SSHKeyPath:           "/key",
		ShutdownCommand:      "suspend",
		ShutdownHTTPMethod:   "",
		ShutdownHTTPOKStatus: 0,
		InactivityThreshold:  "1h",
	}}

	machines, routes := migrateLegacyTargets(targets)

	if len(machines) != 1 || len(routes) != 1 {
		t.Fatalf("got %d machines and %d routes, want 1 and 1", len(machines), len(routes))
	}

	m := machines[0]
	if m.Name != "server" {
		t.Errorf("machine Name = %q", m.Name)
	}
	if m.MacAddress != "AA:BB:CC:DD:EE:FF" || m.BroadcastIP != "255.255.255.255" || m.WolPort != 9 {
		t.Errorf("WOL fields not carried: %+v", m)
	}
	if m.SSHHost != "server.local:22" || m.SSHUser != "admin" || m.SSHKeyPath != "/key" || m.ShutdownCommand != "suspend" {
		t.Errorf("shutdown fields not carried: %+v", m)
	}
	if m.InactivityThreshold != "1h" {
		t.Errorf("InactivityThreshold = %q, want 1h", m.InactivityThreshold)
	}
	if m.HealthCheck != "http://192.168.1.10:80/health" {
		t.Errorf("machine HealthCheck should come from health_endpoint, got %q", m.HealthCheck)
	}

	r := routes[0]
	if r.Machine != "server" {
		t.Errorf("route Machine = %q, want server", r.Machine)
	}
	if r.Hostname != "server.local" {
		t.Errorf("route Hostname = %q", r.Hostname)
	}
	if r.Destination != "http://192.168.1.10:80" {
		t.Errorf("route Destination = %q", r.Destination)
	}
	if r.ListenPort != 0 {
		t.Errorf("a migrated legacy target is an HTTP route, got ListenPort %d", r.ListenPort)
	}
}

func TestMigrateLegacyTargets_HealthEndpointGatesBothLivenessAndReadiness(t *testing.T) {
	// A legacy health_endpoint did double duty: it decided whether the box was up
	// and whether the proxy could forward. Migration must preserve both, or a
	// migrated config starts forwarding to a service that has not finished booting.
	machines, routes := migrateLegacyTargets([]Target{{
		Name:           "server",
		Hostname:       "server.local",
		Destination:    "http://192.168.1.10:80",
		HealthEndpoint: "http://192.168.1.10:80/health",
	}})

	if machines[0].HealthCheck != "http://192.168.1.10:80/health" {
		t.Errorf("machine liveness = %q, want the legacy health_endpoint", machines[0].HealthCheck)
	}
	if routes[0].HealthCheck != "http://192.168.1.10:80/health" {
		t.Errorf("route readiness = %q, want the legacy health_endpoint", routes[0].HealthCheck)
	}
}

func TestMigrateConfigFile_WritesAdoptableSidecar(t *testing.T) {
	path := writeTempConfig(t, validConfig)
	logger := &recordingLogger{}

	MigrateConfigFile(path, logger)

	sidecar := filepath.Join(filepath.Dir(path), "doormouse-test.migrated.toml")
	written, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatalf("expected a migrated config beside the original: %v", err)
	}
	if !strings.Contains(string(written), "[[machines]]") || !strings.Contains(string(written), "[[routes]]") {
		t.Errorf("sidecar should be in the new format, got:\n%s", written)
	}
	if strings.Contains(string(written), "[[targets]]") {
		t.Errorf("sidecar should not carry the legacy format, got:\n%s", written)
	}
	// An adoptable config carries only keys the operator actually set.
	for _, unset := range []string{"= 0", `= ""`, "listen_port"} {
		if strings.Contains(string(written), unset) {
			t.Errorf("sidecar should omit unset keys but contains %q:\n%s", unset, written)
		}
	}
	if !strings.Contains(logger.all(), sidecar) {
		t.Errorf("operator should be told where the migrated config went, got: %s", logger.all())
	}

	// The whole point: the sidecar loads to the same model as the legacy original.
	fromLegacy, err := LoadConfig(path, RealClock{})
	if err != nil {
		t.Fatalf("legacy config failed to load: %v", err)
	}
	fromSidecar, err := LoadConfig(sidecar, RealClock{})
	if err != nil {
		t.Fatalf("migrated config failed to load: %v", err)
	}
	if len(fromSidecar.Machines) != len(fromLegacy.Machines) || len(fromSidecar.Routes) != len(fromLegacy.Routes) {
		t.Fatalf("migrated model differs: %d machines/%d routes vs %d/%d",
			len(fromSidecar.Machines), len(fromSidecar.Routes), len(fromLegacy.Machines), len(fromLegacy.Routes))
	}
	legacyRoute := fromLegacy.RoutesByHostname["server.local"]
	sidecarRoute := fromSidecar.RoutesByHostname["server.local"]
	if sidecarRoute == nil {
		t.Fatal("migrated config lost the server.local route")
	}
	if sidecarRoute.Destination != legacyRoute.Destination {
		t.Errorf("Destination %q != %q", sidecarRoute.Destination, legacyRoute.Destination)
	}
	if sidecarRoute.Machine.Config.HealthCheck != legacyRoute.Machine.Config.HealthCheck {
		t.Errorf("HealthCheck %q != %q", sidecarRoute.Machine.Config.HealthCheck, legacyRoute.Machine.Config.HealthCheck)
	}
	if !reflect.DeepEqual(sidecarRoute.Machine.Config.Interfaces, legacyRoute.Machine.Config.Interfaces) {
		t.Errorf("Interfaces %+v != %+v", sidecarRoute.Machine.Config.Interfaces, legacyRoute.Machine.Config.Interfaces)
	}
}

func TestMigrateConfigFile_LeavesNewFormatAlone(t *testing.T) {
	path := writeTempConfig(t, machinesRoutesConfig)

	MigrateConfigFile(path, &recordingLogger{})

	sidecar := filepath.Join(filepath.Dir(path), "doormouse-test.migrated.toml")
	if _, err := os.Stat(sidecar); !os.IsNotExist(err) {
		t.Errorf("no sidecar should be written for a config already in the new format (stat err: %v)", err)
	}
}

func TestMigrateConfigFile_UnwritableDirectoryLogsTheConfigInstead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(validConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })

	// A root process ignores the directory mode, so there would be nothing to fall
	// back from.
	if probe := filepath.Join(dir, ".probe"); os.WriteFile(probe, []byte("x"), 0o600) == nil {
		os.Remove(probe)
		t.Skip("this user can write to a read-only directory; the fallback path is unreachable here")
	}

	logger := &recordingLogger{}
	MigrateConfigFile(path, logger)

	logged := logger.all()
	if !strings.Contains(logged, "[[machines]]") {
		t.Errorf("when the sidecar cannot be written the migrated config should be logged, got: %s", logged)
	}
}

func TestWarnUnreadableSSHKeys_WarnsWhenTheKeyCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "ssh_key")
	if err := os.WriteFile(key, []byte("not-a-real-key"), 0o000); err != nil {
		t.Fatal(err)
	}

	// A root process ignores the file mode, so there would be nothing to warn about.
	if _, err := os.ReadFile(key); err == nil {
		t.Skip("this user can read a 0000 file; the warning is unreachable here")
	}

	logger := &recordingLogger{}
	warnUnreadableSSHKeys(sshKeyConfig(key), logger)

	if !strings.Contains(logger.all(), "cannot read ssh_key_path") {
		t.Errorf("an unreadable key should be reported at startup, got: %s", logger.all())
	}
}

func TestWarnUnreadableSSHKeys_SaysNothingWhenTheKeyIsReadable(t *testing.T) {
	key := filepath.Join(t.TempDir(), "ssh_key")
	if err := os.WriteFile(key, []byte("not-a-real-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	logger := &recordingLogger{}
	warnUnreadableSSHKeys(sshKeyConfig(key), logger)

	if logged := logger.all(); logged != "" {
		t.Errorf("a readable key should log nothing, got: %s", logged)
	}
}

func TestWarnUnreadableSSHKeys_SkipsMachinesWithoutAKey(t *testing.T) {
	logger := &recordingLogger{}
	warnUnreadableSSHKeys(sshKeyConfig(""), logger)

	if logged := logger.all(); logged != "" {
		t.Errorf("a machine that shuts down over HTTP has no key to check, got: %s", logged)
	}
}

func TestWarnUnreadableSSHKeys_ReportsMissingFilesAndDirectories(t *testing.T) {
	for _, path := range []string{filepath.Join(t.TempDir(), "missing"), t.TempDir()} {
		logger := &recordingLogger{}
		warnUnreadableSSHKeys(sshKeyConfig(path), logger)
		if logged := logger.all(); !strings.Contains(logged, "cannot read ssh_key_path "+path) {
			t.Errorf("invalid key path should be reported, got: %s", logged)
		}
	}
}

func TestWarnUnreadableSSHKeys_DoesNotBlockOnFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_key")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	logger := &recordingLogger{}
	done := make(chan struct{})
	go func() {
		warnUnreadableSSHKeys(sshKeyConfig(path), logger)
		close(done)
	}()
	select {
	case <-done:
		if !strings.Contains(logger.all(), "not a regular file") {
			t.Errorf("a FIFO should be reported, got: %s", logger.all())
		}
	case <-time.After(time.Second):
		// Release a blocked open before failing, so the regression does not
		// leave a goroutine behind or hang the rest of the suite.
		file, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		<-done
		t.Fatal("checking a FIFO blocked startup")
	}
}

func TestWarnUnreadableSSHKeys_AllowsSymlinksToRegularFiles(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("not-a-real-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	logger := &recordingLogger{}
	warnUnreadableSSHKeys(sshKeyConfig(link), logger)
	if logged := logger.all(); logged != "" {
		t.Errorf("a readable symlink should log nothing, got: %s", logged)
	}
}

func TestWarnUnreadableSSHKeys_SkipsHTTPShutdown(t *testing.T) {
	config := sshKeyConfig(filepath.Join(t.TempDir(), "unused-key"))
	config.Machines["nas"].Config.ShutdownHTTPUrl = "http://nas.local/shutdown"
	logger := &recordingLogger{}
	warnUnreadableSSHKeys(config, logger)
	if logged := logger.all(); logged != "" {
		t.Errorf("HTTP shutdown does not use the SSH key, got: %s", logged)
	}
}

func sshKeyConfig(keyPath string) *ProxyConfig {
	return &ProxyConfig{Machines: map[string]*Machine{
		"nas": {Name: "nas", Config: &MachineConfig{SSHKeyPath: keyPath}},
	}}
}

// ---------------------------------------------------------------------------
// HTTPHealthChecker tests
// ---------------------------------------------------------------------------

func TestEndpointHealthChecker_Check_Healthy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer backend.Close()

	hc := NewEndpointHealthChecker(noopLogger{}, RealClock{})
	result := hc.Check(context.Background(), backend.URL+"/health", "", "test")
	if !result {
		t.Error("expected Check to return true for 200 response")
	}
}

func TestEndpointHealthChecker_Check_Unhealthy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer backend.Close()

	hc := NewEndpointHealthChecker(noopLogger{}, RealClock{})
	result := hc.Check(context.Background(), backend.URL+"/health", "", "test")
	if result {
		t.Error("expected Check to return false for 500 response")
	}
}

func TestEndpointHealthChecker_Check_SendsTheGivenHost(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "models.home.com" {
			w.WriteHeader(404)
		}
	}))
	defer backend.Close()

	hc := NewEndpointHealthChecker(noopLogger{}, RealClock{})
	if !hc.Check(context.Background(), backend.URL+"/health", "models.home.com", "test") {
		t.Error("expected the check to reach the backend as models.home.com")
	}
	if hc.Check(context.Background(), backend.URL+"/health", "", "test") {
		t.Error("an empty host should leave the URL's own host in place")
	}
}

func TestEndpointHealthChecker_Check_ConnectionRefused(t *testing.T) {
	hc := NewEndpointHealthChecker(noopLogger{}, RealClock{})
	result := hc.Check(context.Background(), "http://127.0.0.1:19998/health", "", "test")
	if result {
		t.Error("expected Check to return false for refused connection")
	}
}

// TestEndpointHealthChecker_WakeFailuresAreNotLogged pins the quiet-wake-log
// contract on the checker side: a failed check during a wake stays out of the
// log - the wake reports its totals once, when it ends - while the same
// failure from any other source is still reported.
func TestEndpointHealthChecker_WakeFailuresAreNotLogged(t *testing.T) {
	logger := &recordingLogger{}
	hc := NewEndpointHealthChecker(logger, RealClock{})

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer backend.Close()

	if hc.Check(context.Background(), backend.URL+"/health", "", "wake") {
		t.Error("expected the check to fail against a 500 backend")
	}
	if got := logger.all(); got != "" {
		t.Errorf("a failed wake check logged %q, want silence", got)
	}

	if hc.Check(context.Background(), backend.URL+"/health", "", "background") {
		t.Error("expected the check to fail against a 500 backend")
	}
	if got := logger.all(); !strings.Contains(got, "Health check (background) failed") {
		t.Errorf("a failed background check should still be logged, got: %q", got)
	}

	// The TCP path gates the same way.
	if hc.Check(context.Background(), "tcp://127.0.0.1:19998", "", "wake") {
		t.Error("expected the TCP check to fail against a closed port")
	}
	if got := logger.all(); strings.Contains(got, "127.0.0.1:19998") {
		t.Errorf("a failed wake TCP check logged, want silence: %q", got)
	}
}

// ---------------------------------------------------------------------------
// Goroutine-driven unit tests (ManualClock + BlockUntil)
// ---------------------------------------------------------------------------

func TestHealthChecker_Check_TCPScheme(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	t.Cleanup(func() { listener.Close() })

	hc := NewEndpointHealthChecker(noopLogger{}, RealClock{})

	if !hc.Check(context.Background(), "tcp://"+listener.Addr().String(), "", "test") {
		t.Error("expected a listening socket to be reported healthy")
	}

	listener.Close()
	if hc.Check(context.Background(), "tcp://"+listener.Addr().String(), "", "test") {
		t.Error("expected a closed socket to be reported unhealthy")
	}
}

func TestHealthChecker_Check_TCPSchemeRejectsGarbageAddress(t *testing.T) {
	hc := NewEndpointHealthChecker(noopLogger{}, RealClock{})
	if hc.Check(context.Background(), "tcp://", "", "test") {
		t.Error("expected an empty tcp address to be unhealthy")
	}
}

func TestDefaultHealthCheckForDestination(t *testing.T) {
	tests := []struct {
		destination string
		want        string
	}{
		{"http://nas.local", "tcp://nas.local:80"},
		{"https://nas.local", "tcp://nas.local:443"},
		{"http://nas.local:2342", "tcp://nas.local:2342"},
		{"https://nas.local:8443/base", "tcp://nas.local:8443"},
		{"nas.local:22", "tcp://nas.local:22"},
	}
	for _, tc := range tests {
		got, err := defaultHealthCheckForDestination(tc.destination)
		if err != nil {
			t.Errorf("defaultHealthCheckForDestination(%q) errored: %v", tc.destination, err)
			continue
		}
		if got != tc.want {
			t.Errorf("defaultHealthCheckForDestination(%q) = %q, want %q", tc.destination, got, tc.want)
		}
	}
}

func TestDefaultHealthCheckForDestination_RejectsHostWithoutPort(t *testing.T) {
	if _, err := defaultHealthCheckForDestination("nas.local"); err == nil {
		t.Error("a non-URL destination must carry a port; expected an error")
	}
}

// TestWaitForWake_ContextCancel checks that an already cancelled context stops
// the wake before a single packet goes out: the send path checks cancellation
// first, so a wake nobody is waiting for sends nothing at all.
func TestWaitForWake_ContextCancel(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled

	err := tp.svc.waitForWake(ctx, tp.machine)
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled from a cancelled context, got: %v", err)
	}
	if got := tp.wol.callCount(); got != 0 {
		t.Errorf("cancelled wake sent %d packets, want 0", got)
	}
}

// TestWaitForWake_Success checks the happy path of the burst model: a burst
// goes out, the first check after startup_time fails, and a later check that
// succeeds ends the wake and marks the machine healthy.
func TestWaitForWake_Success(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)

	result := make(chan error, 1)
	go func() {
		result <- tp.svc.waitForWake(context.Background(), tp.machine)
	}()

	// The burst sends its first packet, then registers a 500ms timer before
	// the next one. Step through the burst so the wait timer gets registered.
	tp.clock.BlockUntil(2) // wake timeout + first burst interval
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4) // startup-time wait timer

	// The first health check lands after startup_time.
	tp.health.setResult(true)
	tp.clock.Advance(tp.svc.config.StartupTime)

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("expected nil error on wake success, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("test timed out waiting for waitForWake to return")
	}

	// One initial packet is not enough: every cycle sends a burst.
	if tp.wol.callCount() < 3 {
		t.Errorf("expected a burst of at least 3 WOL calls, got %d", tp.wol.callCount())
	}

	tp.machine.mu.RLock()
	defer tp.machine.mu.RUnlock()
	if !tp.machine.IsHealthy {
		t.Error("expected target marked healthy after wake")
	}
	if !tp.machine.LastCheck.Equal(tp.clock.Now()) {
		t.Errorf("expected LastCheck primed to %v, got %v", tp.clock.Now(), tp.machine.LastCheck)
	}
}

// TestWaitForWake_LogsOneSummaryLine pins the quiet-wake-log contract: a
// successful wake logs exactly one line about itself - the duration and the
// totals - and no line per packet sent and no line per failed check.
func TestWaitForWake_LogsOneSummaryLine(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	logger := &recordingLogger{}
	tp.svc.logger = logger

	result := make(chan error, 1)
	go func() {
		result <- tp.svc.waitForWake(context.Background(), tp.machine)
	}()

	// Same drive as TestWaitForWake_Success: one burst of three, the startup
	// wait, then the machine answers the next check.
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4)
	tp.health.setResult(true)
	tp.clock.Advance(tp.svc.config.StartupTime)

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("expected nil error on wake success, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("test timed out waiting for waitForWake to return")
	}

	logged := logger.all()
	// One pre-wake check and the confirming one; three packets in the burst.
	if !strings.Contains(logged, "woke up after") ||
		!strings.Contains(logged, "(2 health checks, 3 WOL packets)") {
		t.Errorf("wake did not log its one summary line with the totals:\n%s", logged)
	}
	if strings.Contains(logged, "Sent WOL burst packet") || strings.Contains(logged, "WOL packet sent") {
		t.Errorf("wake logged per-packet lines, want only the summary:\n%s", logged)
	}
}

// waitForWake must not spend magic packets - or the startup quiet period - on a
// machine that answers a health check before anything is sent. A stale health
// cache is not evidence the machine is down.
func TestWaitForWake_HealthyMachineSkipsBursts(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(true)
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = false
	tp.machine.LastCheck = tp.clock.Now().Add(-time.Minute) // long stale
	tp.machine.mu.Unlock()

	if err := tp.svc.waitForWake(context.Background(), tp.machine); err != nil {
		t.Fatalf("waitForWake = %v, want nil for a machine that answers the pre-wake check", err)
	}
	if n := tp.wol.callCount(); n != 0 {
		t.Errorf("expected no WOL packets, got %d", n)
	}
	if got := tp.health.checks(); got != 1 {
		t.Errorf("expected exactly one health check, got %d", got)
	}
	tp.machine.mu.RLock()
	defer tp.machine.mu.RUnlock()
	if !tp.machine.IsHealthy {
		t.Error("machine.IsHealthy must be set by the pre-wake check")
	}
	if !tp.machine.LastCheck.Equal(tp.clock.Now()) {
		t.Errorf("machine.LastCheck = %v, want it refreshed to %v", tp.machine.LastCheck, tp.clock.Now())
	}
}

// TestWaitForWake_Timeout checks that a machine which never answers ends the
// wake with a timeout error once the wake budget expires.
func TestWaitForWake_Timeout(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)

	result := make(chan error, 1)
	go func() {
		result <- tp.svc.waitForWake(context.Background(), tp.machine)
	}()

	tp.clock.BlockUntil(2)
	tp.clock.Advance(tp.svc.config.Timeout + time.Millisecond)

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("expected timeout error, got nil")
		}
		if !strings.Contains(err.Error(), "timeout") {
			t.Errorf("expected 'timeout' in error message, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("test timed out waiting for waitForWake to return")
	}
}

// giveSecondInterface adds a Wi-Fi interface on another subnet to the test machine.
func giveSecondInterface(tp *testProxy) {
	tp.machine.Config.Interfaces = append(tp.machine.Config.Interfaces,
		WOLInterface{MacAddress: "AA:BB:CC:DD:EE:02", BroadcastIP: "192.168.20.255"})
}

func TestSendWOL_ReachesEveryInterface(t *testing.T) {
	tp := newTestProxy(t, nil)
	giveSecondInterface(tp)

	if err := tp.svc.sendWOL(context.Background(), tp.machine); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []wolCall{
		{"AA:BB:CC:DD:EE:FF", "255.255.255.255", 9},
		{"AA:BB:CC:DD:EE:02", "192.168.20.255", 9},
	}
	if got := tp.wol.sentCalls(); !reflect.DeepEqual(got, want) {
		t.Errorf("WOL calls = %+v, want %+v", got, want)
	}
}

func TestSendWOL_OneFailingInterfaceDoesNotStopTheOthers(t *testing.T) {
	// The wired interface is unreachable; the Wi-Fi one may still wake the box.
	tp := newTestProxy(t, nil)
	giveSecondInterface(tp)
	tp.wol.errFor = map[string]error{"AA:BB:CC:DD:EE:FF": fmt.Errorf("network is unreachable")}

	if err := tp.svc.sendWOL(context.Background(), tp.machine); err != nil {
		t.Fatalf("one packet went out, so the wake should carry on, got: %v", err)
	}
	if got := tp.wol.callCount(); got != 2 {
		t.Errorf("WOL calls = %d, want 2: the second interface must still be tried", got)
	}
}

// unreachableInterfaceReports counts the log lines about the failing interface.
func unreachableInterfaceReports(logger *recordingLogger) int {
	return strings.Count(logger.all(), "AA:BB:CC:DD:EE:FF")
}

func TestSendWOL_UnreachableInterfaceIsLoggedOncePerWake(t *testing.T) {
	// Packets are resent every 500ms for the whole timeout. An interface that is
	// down would otherwise fill the log with the same line.
	tp := newTestProxy(t, nil)
	giveSecondInterface(tp)
	tp.wol.errFor = map[string]error{"AA:BB:CC:DD:EE:FF": fmt.Errorf("network is unreachable")}
	logger := &recordingLogger{}
	tp.svc.logger = logger

	for i := 0; i < 3; i++ {
		if err := tp.svc.sendWOL(context.Background(), tp.machine); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	if got := unreachableInterfaceReports(logger); got != 1 {
		t.Errorf("unreachable interface logged %d times over three sends, want 1:\n%s", got, logger.all())
	}
	if !strings.Contains(logger.all(), "network is unreachable") {
		t.Errorf("the log should say why the interface failed, got:\n%s", logger.all())
	}
}

func TestWakeAndWait_ReportsAnUnreachableInterfaceAgainOnTheNextWake(t *testing.T) {
	// "Once" is per wake: a later wake is a new event, and the interface may have
	// been fixed and broken again in between. The wake is detached from the
	// request, so each wake is run out with the fake clock instead of
	// being cut short by a client that leaves.
	tp := newTestProxy(t, nil)
	giveSecondInterface(tp)
	tp.health.setResult(false)
	tp.wol.errFor = map[string]error{"AA:BB:CC:DD:EE:FF": fmt.Errorf("network is unreachable")}
	logger := &recordingLogger{}
	tp.svc.logger = logger
	// A short wake timeout keeps each wake short. The wireless interface
	// still sends, so the first burst is not a fail-fast and the wake runs to
	// its timeout.
	tp.machine.Config.WakeTimeout = 2 * time.Second

	for i := 0; i < 2; i++ {
		done := make(chan error, 1)
		// Sample the packet count BEFORE the wake starts: the first round goes
		// out immediately, and sampling after the fact can end up waiting for
		// a second round that only the clock advance below can release.
		baseline := tp.wol.callCount()
		go func() { done <- tp.svc.wakeAndWait(context.Background(), tp.machine) }()

		// Round one of the burst goes out (the wired interface fails and is
		// logged once, the wireless one is sent), then the clock runs the wake
		// out to its timeout.
		tp.wol.waitForCalls(t, baseline+2, 5*time.Second)
		tp.clock.Advance(2*time.Second + time.Millisecond)

		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "timeout") {
				t.Errorf("wake %d: expected the wake timeout, got: %v", i+1, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("wake %d did not finish", i+1)
		}
	}

	if got := unreachableInterfaceReports(logger); got != 2 {
		t.Errorf("unreachable interface logged %d times over two wakes, want 2:\n%s", got, logger.all())
	}
}

func TestSendWOL_FailsWhenNoInterfaceCouldBeReached(t *testing.T) {
	tp := newTestProxy(t, nil)
	giveSecondInterface(tp)
	tp.wol.err = fmt.Errorf("network is unreachable")

	err := tp.svc.sendWOL(context.Background(), tp.machine)
	if err == nil {
		t.Fatal("expected an error when no packet went out")
	}
	for _, mac := range []string{"AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:02"} {
		if !strings.Contains(err.Error(), mac) {
			t.Errorf("error %q does not name the interface %s", err, mac)
		}
	}
}

func TestSendWOL_MachineWithoutInterfaces(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.Config.Interfaces = nil

	err := tp.svc.sendWOL(context.Background(), tp.machine)
	if err == nil || !strings.Contains(err.Error(), testMachineName) {
		t.Errorf("expected an error naming the machine, got: %v", err)
	}
}

func TestWakeAndWait_FailsWhenNoWOLPacketCouldBeSent(t *testing.T) {
	// Every send fails: the first burst is the fail-fast gate, so the wake
	// ends with the send failure instead of running out its timeout. The wake
	// is detached from the request, so it is run here with the fake clock.
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	tp.wol.err = fmt.Errorf("network is unreachable")

	done := make(chan error, 1)
	go func() { done <- tp.svc.wakeAndWait(context.Background(), tp.machine) }()

	// The burst is wol_burst_count packets 500ms apart: three rounds with two
	// interval waits between them.
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "network is unreachable") {
			t.Errorf("expected the send failure, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wake did not fail after the first burst sent nothing")
	}
}

func TestWaitForWake_RetransmitsToEveryInterface(t *testing.T) {
	tp := newTestProxy(t, nil)
	giveSecondInterface(tp)
	tp.health.setResult(false)

	result := make(chan error, 1)
	go func() {
		result <- tp.svc.waitForWake(context.Background(), tp.machine)
	}()

	// The wake registers its timeout and the first burst interval; the burst
	// then sends to every interface, half a second apart.
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.wol.waitForCalls(t, 4, 5*time.Second)

	calls := tp.wol.sentCalls()
	if calls[0].mac == calls[1].mac {
		t.Errorf("one round should reach both interfaces, got %+v", calls)
	}

	// Let the burst finish and the wake time out so the goroutine exits cleanly.
	tp.clock.BlockUntil(3)
	tp.clock.Advance(tp.svc.config.Timeout + time.Millisecond)
	<-result
}

// TestWaitForWake_WOLRetransmission checks that each cycle re-sends a full
// burst of wol_burst_count packets 500ms apart, so a lost packet does not cost
// the wake.
func TestWaitForWake_WOLRetransmission(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)

	result := make(chan error, 1)
	go func() {
		result <- tp.svc.waitForWake(context.Background(), tp.machine)
	}()

	// First burst: 3 packets, 500ms apart.
	tp.clock.BlockUntil(2)
	tp.wol.waitForCalls(t, 1, 5*time.Second)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4)
	tp.wol.waitForCalls(t, 3, 5*time.Second)

	// The first check fails (at startup_time); the next cycle re-sends the
	// burst. The wait halves, so the second burst starts after StartupTime.
	tp.clock.Advance(tp.svc.config.StartupTime)
	tp.wol.waitForCalls(t, 4, 5*time.Second)

	if tp.wol.callCount() < 4 {
		t.Errorf("expected at least 4 WOL calls for retransmission, got %d", tp.wol.callCount())
	}

	// Let it timeout so the goroutine exits cleanly.
	tp.clock.Advance(tp.svc.config.Timeout + time.Millisecond)
	<-result
}

// TestWaitForWake_BurstCountAtRuntime checks that a machine's wol_burst_count
// is honoured at runtime, not just accepted by config: one burst sends exactly
// that many packets, wolBurstInterval apart.
func TestWaitForWake_BurstCountAtRuntime(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	tp.machine.Config.WolBurstCount = 5

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	// The pre-wake check fails and the first packet goes out immediately;
	// every later packet needs one 500ms timer.
	waitFor(t, 5*time.Second, "the pre-wake health check", func() bool {
		return tp.health.checks() == 1
	})
	tp.clock.BlockUntil(2) // wake timeout + first burst-interval timer
	for want := 2; want <= 5; want++ {
		tp.clock.Advance(500 * time.Millisecond)
		tp.wol.waitForCalls(t, want, 5*time.Second)
		tp.clock.BlockUntil(want + 1) // next interval timer, or the wait after packet 5
	}
	if got := tp.wol.callCount(); got != 5 {
		t.Errorf("burst sent %d packets, want exactly 5", got)
	}

	// Let the wake run to its timeout so the goroutine exits cleanly.
	tp.clock.Advance(tp.svc.config.Timeout + time.Millisecond)
	if err := <-result; err == nil {
		t.Error("expected timeout error")
	}
}

// TestWaitForWake_LaterBurstFailureKeepsWakeGoing checks the fail-fast gate is
// first-burst only: once a burst has delivered packets, a later burst whose
// sends all fail is logged and the wake goes on - it still confirms a machine
// that comes up.
func TestWaitForWake_LaterBurstFailureKeepsWakeGoing(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	// The first burst is delivered.
	waitFor(t, 5*time.Second, "the pre-wake health check", func() bool {
		return tp.health.checks() == 1
	})
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4) // burst done; the startup wait
	tp.wol.waitForCalls(t, 3, 5*time.Second)

	// From here on every send fails.
	tp.wol.mu.Lock()
	tp.wol.errFor = map[string]error{"AA:BB:CC:DD:EE:FF": fmt.Errorf("network is unreachable")}
	tp.wol.mu.Unlock()

	// The first in-loop check fails and the second burst's sends all fail -
	// the wake must not end there.
	tp.clock.Advance(tp.svc.config.StartupTime)
	waitFor(t, 5*time.Second, "the first in-loop check", func() bool {
		return tp.health.checks() == 2
	})
	tp.clock.BlockUntil(5) // second burst's first interval timer
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(6)
	tp.clock.Advance(500 * time.Millisecond) // second burst fully failed

	select {
	case err := <-result:
		t.Fatalf("wake ended on a failed later burst: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	// The machine comes up and the wake still confirms it.
	tp.health.setResult(true)
	tp.clock.Advance(500 * time.Millisecond) // the halved wait after burst two
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("expected nil after the machine came up, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wake never confirmed the machine")
	}
}

// TestWaitForWake_CheckLandsRightAfterBurstWhenQuietPeriodDoesNotFit checks
// that a quiet period which would run past the deadline is cut short: the
// check lands right after the burst instead of after a wait that overshoots.
func TestWaitForWake_CheckLandsRightAfterBurstWhenQuietPeriodDoesNotFit(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	// 4.2s of quiet period fit the 5s budget on paper, but not once the
	// burst has taken its 1s.
	tp.svc.config.StartupTime = 4200 * time.Millisecond

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	waitFor(t, 5*time.Second, "the pre-wake health check", func() bool {
		return tp.health.checks() == 1
	})
	// Burst done at t+1s: the remaining 4s cannot hold the 4.2s quiet
	// period, so the next check must land right after the burst - no further
	// clock advance may be needed for it.
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	waitFor(t, 2*time.Second, "the check right after the burst", func() bool {
		return tp.health.checks() == 2
	})

	// The cut-short happens once: the next cycle waits the halved 2.1s and
	// the wake then runs to its timeout.
	tp.clock.BlockUntil(4)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(5)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(6) // burst two done; the 2.1s wait
	tp.clock.Advance(tp.svc.config.Timeout + time.Millisecond)
	if err := <-result; err == nil {
		t.Error("expected timeout error")
	}
}

// TestWaitForWake_SkippedWaitDoesNotBecomeASpin checks that cutting one wait
// short does not degenerate: with a zero startup wait and a long fixed
// interval, the wake performs its immediate check and then waits again - it
// cannot spam packets and checks until the budget expires.
func TestWaitForWake_SkippedWaitDoesNotBecomeASpin(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	tp.machine.Config.WolBurstCount = 1
	tp.svc.config.StartupTime = 0
	tp.machine.Config.WakeHealthCheckInterval = time.Hour
	tp.machine.Config.WakeTimeout = 10 * time.Second

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	// One packet per burst and no interval timers: the startup wait is zero
	// and the hour-long interval no longer fits the budget, so a check lands
	// right after the burst - and the cycle after that waits again.
	waitFor(t, 5*time.Second, "the check right after the burst", func() bool {
		return tp.health.checks() >= 2
	})

	// The wake must be parked on a timer, not spinning: the budget expires.
	tp.clock.Advance(10*time.Second + time.Millisecond)
	if err := <-result; err == nil {
		t.Error("expected timeout error")
	}
	if got := tp.wol.callCount(); got > 4 {
		t.Errorf("wake sent %d packets - the cut-short wait became a spin", got)
	}
}

// TestWaitForWake_BurstCountClampedAtRuntime checks that the 1-10 clamp
// applies at runtime too: a machine configured with wol_burst_count = 20
// bursts 10 packets, not 20.
func TestWaitForWake_BurstCountClampedAtRuntime(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	tp.machine.Config.WolBurstCount = 20
	// The clamped burst takes 4.5s; the default 5s budget would skip the
	// pre-wake probe entirely, so give this wake room to breathe.
	tp.machine.Config.WakeTimeout = 10 * time.Second

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	waitFor(t, 5*time.Second, "the pre-wake health check", func() bool {
		return tp.health.checks() == 1
	})
	tp.clock.BlockUntil(2) // wake timeout + first burst-interval timer
	for want := 2; want <= 10; want++ {
		tp.clock.Advance(500 * time.Millisecond)
		tp.wol.waitForCalls(t, want, 5*time.Second)
		if want < 10 {
			tp.clock.BlockUntil(want + 1) // the next interval timer
		}
	}
	if got := tp.wol.callCount(); got != 10 {
		t.Errorf("clamped burst sent %d packets, want 10", got)
	}

	// Let the wake run to its timeout so the goroutine exits cleanly.
	tp.clock.Advance(tp.machine.Config.WakeTimeout + time.Millisecond)
	if err := <-result; err == nil {
		t.Error("expected timeout error")
	}
}

// hangingHealthChecker never answers: every check blocks until its context
// expires - the host that silently drops probes.
type hangingHealthChecker struct {
	*mockHealthChecker
}

func (h *hangingHealthChecker) Check(ctx context.Context, _, _ string, _ string) bool {
	<-ctx.Done()
	return false
}

// deadlineRecordingHealthChecker records the remaining lifetime of the context
// each check runs under, so a test can pin the deadline a check was given.
type deadlineRecordingHealthChecker struct {
	*mockHealthChecker
	mu        sync.Mutex
	deadlines []time.Duration
}

func (h *deadlineRecordingHealthChecker) Check(ctx context.Context, endpoint, host, source string) bool {
	if d, ok := ctx.Deadline(); ok {
		h.mu.Lock()
		h.deadlines = append(h.deadlines, time.Until(d))
		h.mu.Unlock()
	}
	return h.mockHealthChecker.Check(ctx, endpoint, host, source)
}

func (h *deadlineRecordingHealthChecker) recorded() []time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]time.Duration(nil), h.deadlines...)
}

// TestWaitForWake_ChecksCarryAShortDeadline pins the short timeout wake checks
// run under: every probe a wake issues is capped at wakeCheckTimeout, well
// below the wake budget and healthCheckTimeout, so a host that drops probes
// fails a check fast instead of stalling the cycle.
func TestWaitForWake_ChecksCarryAShortDeadline(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	// A budget far above the cap, so an uncapped check would show through.
	tp.machine.Config.WakeTimeout = 30 * time.Second
	rec := &deadlineRecordingHealthChecker{mockHealthChecker: tp.health}
	tp.svc.healthChecker = rec

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	// Drive one full cycle: pre-wake probe, burst, quiet period, in-loop check.
	waitFor(t, 5*time.Second, "the pre-wake health check", func() bool {
		return tp.health.checks() == 1
	})
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4) // burst done; the startup wait
	tp.clock.Advance(tp.svc.config.StartupTime)
	waitFor(t, 5*time.Second, "the first in-loop check", func() bool {
		return tp.health.checks() == 2
	})

	got := rec.recorded()
	if len(got) < 2 {
		t.Fatalf("recorded %d check deadlines, want at least 2 (pre-wake + in-loop)", len(got))
	}
	for i, d := range got {
		if d > wakeCheckTimeout {
			t.Errorf("check %d ran under a %v deadline, over the %v wake cap",
				i+1, d.Round(time.Millisecond), wakeCheckTimeout)
		}
	}

	// Let the wake run to its timeout so the goroutine exits cleanly.
	tp.clock.Advance(30*time.Second + time.Millisecond)
	if err := <-result; err == nil {
		t.Error("expected timeout error")
	}
}

// TestWaitForWake_BlockedProbeEndsAtDeadline checks that a health check which
// never answers cannot run the wake past its budget: the deadline context
// cancels it and the wake ends in a timeout error. The pre-wake probe is
// capped below the budget, so the packets still go out.
func TestWaitForWake_BlockedProbeEndsAtDeadline(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.Config.WakeTimeout = 4 * time.Second
	tp.svc.healthChecker = &hangingHealthChecker{mockHealthChecker: tp.health}

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	// The pre-wake probe is capped at 4s - 1s burst - 2s reserve = 1s and
	// gives up when its context expires; the burst then goes out on schedule.
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4) // burst done; the startup wait
	tp.clock.Advance(tp.svc.config.StartupTime)

	// The in-loop check blocks on the 2s wake cap. The fake clock runs
	// past the budget: the timeout must end the wake, and no second burst
	// may start.
	tp.clock.Advance(4*time.Second + time.Millisecond)
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Errorf("expected a timeout error, got: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wake did not end at the deadline")
	}
	if got := tp.wol.callCount(); got != 3 {
		t.Errorf("wake sent %d packets, want exactly one burst of 3", got)
	}
}

func TestStartInactivityMonitor_TriggersShutdown(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.Config.InactivityThreshold = 30 * time.Minute

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastActivity = tp.clock.Now().Add(-1 * time.Hour)
	tp.machine.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go tp.svc.startInactivityMonitor(ctx)

	tp.clock.BlockUntil(1)
	tp.clock.Advance(10 * time.Second)

	select {
	case <-tp.ssh.done:
	case <-time.After(5 * time.Second):
		t.Fatal("test timed out waiting for shutdown to be triggered")
	}
}

// ---------------------------------------------------------------------------
// E2E tests — httptest.NewServer wrapping handleRequest
// ---------------------------------------------------------------------------

// doRequest sends a GET to the proxy with the configured test hostname.
func doRequest(t *testing.T, proxyURL string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("GET", proxyURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = testHostname
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return resp
}

// scriptedListener returns a canned sequence of Accept errors, then parks until it
// is closed. It stands in for a kernel that is transiently refusing to hand over
// connections — out of file descriptors, or a client that reset during the handshake.
type scriptedListener struct {
	mu     sync.Mutex
	calls  int
	errs   []error
	closed chan struct{}
	once   sync.Once
}

func newScriptedListener(errs ...error) *scriptedListener {
	return &scriptedListener{errs: errs, closed: make(chan struct{})}
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	i := l.calls
	l.calls++
	l.mu.Unlock()

	if i < len(l.errs) {
		return nil, l.errs[i]
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *scriptedListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *scriptedListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
}

func (l *scriptedListener) acceptCalls() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

func TestServeTCPRoute_RetriesTransientAcceptErrors(t *testing.T) {
	// Any Accept error used to end serveTCPRoute, which propagates through errs to
	// Start and then to log.Fatalf in main. A transient ECONNABORTED — a client that
	// resets during the handshake — would therefore take the whole proxy down,
	// including every HTTP route. net/http's own Serve retries these with backoff.
	listener := newScriptedListener(syscall.ECONNABORTED, syscall.ECONNABORTED, syscall.EMFILE)
	t.Cleanup(func() { listener.Close() })

	tp := newTestProxy(t, nil)
	tp.svc.clock = RealClock{} // the retry backoff sleeps; keep it real and tiny

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := make(chan error, 1)
	go func() { result <- tp.svc.serveTCPRoute(ctx, listener, tp.route) }()

	// It must ride out every scripted error and still be accepting afterwards.
	waitFor(t, 5*time.Second, "the listener to be retried past its scripted errors", func() bool {
		return listener.acceptCalls() > len(listener.errs)
	})

	select {
	case err := <-result:
		t.Fatalf("serveTCPRoute gave up on a transient accept error: %v", err)
	default:
	}

	cancel()
	listener.Close()

	select {
	case err := <-result:
		if err != nil {
			t.Errorf("serveTCPRoute returned %v after cancellation, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveTCPRoute did not return after cancellation")
	}
}

func TestServeTCPRoute_GivesUpOnPermanentAcceptErrors(t *testing.T) {
	// Retrying must not swallow a genuinely broken listener: that error still has to
	// reach Start so the operator sees it instead of a silent hot loop.
	listener := newScriptedListener(errors.New("listener is broken beyond repair"))
	t.Cleanup(func() { listener.Close() })

	tp := newTestProxy(t, nil)
	tp.svc.clock = RealClock{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := make(chan error, 1)
	go func() { result <- tp.svc.serveTCPRoute(ctx, listener, tp.route) }()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("serveTCPRoute returned nil on a permanent accept error")
		}
		if !strings.Contains(err.Error(), "beyond repair") {
			t.Errorf("error %v did not carry the underlying accept failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveTCPRoute hung on a permanent accept error instead of returning it")
	}
}

func TestCheckTCP_CapsTheDialItself(t *testing.T) {
	// The HTTP checks are capped by http.Client.Timeout, but a tcp:// check is bounded
	// only by whatever context reaches it — and waitForWake and markReadyIfHealthy
	// both pass the caller's context straight through with no deadline. Against a host
	// that drops SYNs rather than refusing them, one dial then blocks for the kernel's
	// full SYN-retry schedule (~130s on Linux), which is far longer than any configured
	// timeout and stalls the wake loop that is supposed to be retransmitting WOL.
	//
	// This asserts the cap is configured rather than timing a real blackhole: a
	// reliably-dropping address is not something a test can conjure portably.
	h := NewEndpointHealthChecker(noopLogger{}, RealClock{})

	if h.dialer.Timeout == 0 {
		t.Fatal("checkTCP dials with no timeout; a dropped SYN blocks for the kernel retry schedule")
	}
	if h.dialer.Timeout != healthCheckTimeout {
		t.Errorf("dial timeout = %v, want %v to match the HTTP check timeout",
			h.dialer.Timeout, healthCheckTimeout)
	}
	if h.client.Timeout != healthCheckTimeout {
		t.Errorf("HTTP check timeout = %v, want %v; the two checks should agree",
			h.client.Timeout, healthCheckTimeout)
	}
}

func TestHandleRequest_WakeLogNamesTheRoute(t *testing.T) {
	// The TCP path logs "waking for :2222", but the HTTP path logged a bare
	// "attempting to wake". With several HTTP routes on one machine, the logs could
	// not say which hostname pulled the box out of suspend.
	logger := &recordingLogger{}
	tp := newTestProxy(t, nil)
	tp.svc.logger = logger

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = false
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := httptest.NewRequest("GET", "/api/server/ping", nil).WithContext(ctx)
	r.Host = testHostname
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		tp.svc.handleRequest(w, r)
		close(done)
	}()

	// The wake itself never completes here; only the line it logs on the way in
	// matters. Cancelling the request context unwinds the goroutine afterwards.
	waitFor(t, 5*time.Second, "the wake log line to name the route", func() bool {
		return strings.Contains(logger.all(), "waking for "+testHostname)
	})

	cancel()
	<-done
}

// servesOneRequest drives handleRequest against a live, ready machine and returns
// everything that was logged. The backend is dead, so the request 502s — the log
// lines under test are written before any of that.
func servesOneRequest(t *testing.T, prepare func(*http.Request)) string {
	t.Helper()
	logger := &recordingLogger{}
	tp := newTestProxy(t, nil)
	tp.svc.logger = logger

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	r := httptest.NewRequest("GET", "/api/server/ping", nil)
	r.Host = testHostname
	prepare(r)

	tp.svc.handleRequest(httptest.NewRecorder(), r)
	return logger.all()
}

func TestHandleRequest_LogsTheConnectingAddress(t *testing.T) {
	// "Which route woke the box" is only half the question; the other half is who
	// asked. Without the peer address the logs cannot tell a phone doing background
	// sync from a monitor polling a health endpoint.
	logged := servesOneRequest(t, func(r *http.Request) {
		r.RemoteAddr = "10.0.0.42:51234"
	})

	if !strings.Contains(logged, "10.0.0.42:51234") {
		t.Errorf("request log did not name the connecting address:\n%s", logged)
	}
}

func TestHandleRequest_LogsForwardedForAlongsideThePeer(t *testing.T) {
	// Behind a reverse proxy, RemoteAddr is that proxy and the original client is
	// only in X-Forwarded-For. Report both: the peer is what actually connected,
	// the header is a claim by whatever wrote it.
	logged := servesOneRequest(t, func(r *http.Request) {
		r.RemoteAddr = "10.0.0.1:443"
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
	})

	if !strings.Contains(logged, "10.0.0.1:443") {
		t.Errorf("request log dropped the peer address:\n%s", logged)
	}
	if !strings.Contains(logged, "203.0.113.7") {
		t.Errorf("request log dropped the forwarded-for client:\n%s", logged)
	}
}

func TestHandleRequest_HealthyTarget(t *testing.T) {
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "hello")
	}))

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.LastActivity = tp.clock.Now().Add(-time.Hour)
	tp.machine.mu.Unlock()

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	resp := doRequest(t, proxy.URL)
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello" {
		t.Errorf("expected body 'hello', got %q", body)
	}

	tp.machine.mu.RLock()
	activity := tp.machine.LastActivity
	tp.machine.mu.RUnlock()
	if !activity.Equal(tp.clock.Now()) {
		t.Errorf("expected LastActivity refreshed to %v, got %v", tp.clock.Now(), activity)
	}
}

// hostSeenByBackend sends one request for testHostname through the proxy and
// returns the Host header the backend received.
func hostSeenByBackend(t *testing.T, preserveHost bool) (seen, destination string) {
	t.Helper()
	hosts := make(chan string, 1)
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts <- r.Host
	}))
	tp.route.PreserveHost = preserveHost
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	resp := doRequest(t, proxy.URL)
	resp.Body.Close()

	return <-hosts, strings.TrimPrefix(tp.backend.URL, "http://")
}

func TestHandleRequest_RewritesHostToTheDestinationByDefault(t *testing.T) {
	seen, destination := hostSeenByBackend(t, false)
	if seen != destination {
		t.Errorf("backend saw Host %q, want the destination's %q", seen, destination)
	}
}

func TestHandleRequest_PreserveHostForwardsTheClientsHost(t *testing.T) {
	seen, _ := hostSeenByBackend(t, true)
	if seen != testHostname {
		t.Errorf("backend saw Host %q, want the client's %q", seen, testHostname)
	}
}

// readinessHostsSent sends one request to a route that is not yet ready and
// returns the Host each readiness check was asked to send.
func readinessHostsSent(t *testing.T, preserveHost bool) []string {
	t.Helper()
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	tp.route.PreserveHost = preserveHost

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	tp.route.mu.Lock()
	tp.route.IsReady = false
	tp.route.mu.Unlock()

	tp.health.setResult(true)

	r := httptest.NewRequest("GET", "/", nil)
	r.Host = testHostname
	tp.svc.handleRequest(httptest.NewRecorder(), r)

	return tp.health.checkedHosts()
}

func TestHandleRequest_ReadinessCheckUsesItsURLsHostByDefault(t *testing.T) {
	hosts := readinessHostsSent(t, false)
	if len(hosts) != 1 || hosts[0] != "" {
		t.Errorf("readiness checks sent hosts %q, want one check with no override", hosts)
	}
}

func TestHandleRequest_PreserveHostReadinessCheckSendsTheRouteHostname(t *testing.T) {
	// The proxy behind doormouse picks the backend by Host, so a readiness check
	// without it would test whatever its default site is.
	hosts := readinessHostsSent(t, true)
	if len(hosts) != 1 || hosts[0] != testHostname {
		t.Errorf("readiness checks sent hosts %q, want one check as %q", hosts, testHostname)
	}
}

func TestHandleRequest_ExpiredReadinessCache_ServesWithoutWaitingForAPollTick(t *testing.T) {
	// Background checks refresh readiness every health_check_interval but the cache
	// only lasts health_cache_duration, so there is a window where readiness is stale
	// on a route that is perfectly fine. Requests in that window must not pay a full
	// poll interval of latency.
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	tp.route.mu.Lock()
	tp.route.IsReady = true
	tp.route.LastCheck = tp.clock.Now().Add(-2 * tp.svc.config.HealthCacheDuration)
	tp.route.mu.Unlock()

	tp.health.setResult(true)

	r := httptest.NewRequest("GET", "/", nil)
	r.Host = testHostname
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		tp.svc.handleRequest(w, r)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleRequest waited for a poll tick instead of re-checking readiness immediately")
	}

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestHandleRequest_LiveMachineButUnreadyRoute_WaitsInsteadOfForwarding(t *testing.T) {
	var served int32
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&served, 1)
		w.WriteHeader(http.StatusOK)
	}))

	// The box is up, but the service behind this route has not finished starting.
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	tp.route.mu.Lock()
	tp.route.IsReady = false
	tp.route.LastCheck = time.Time{}
	tp.route.mu.Unlock()

	tp.health.setResult(false)

	r := httptest.NewRequest("GET", "/", nil)
	r.Host = testHostname
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		tp.svc.handleRequest(w, r)
		close(done)
	}()

	// Drive the clock forward until the handler returns, so a missing readiness gate
	// fails the assertions below instead of deadlocking the test.
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				tp.clock.Advance(tp.svc.config.Timeout + time.Second)
				time.Sleep(time.Millisecond)
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleRequest did not return")
	}

	if got := atomic.LoadInt32(&served); got != 0 {
		t.Errorf("backend served %d request(s); an unready route must not be forwarded to", got)
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", w.Code)
	}
	if tp.wol.callCount() != 0 {
		t.Error("a live machine should not be sent WOL packets just because a route is unready")
	}
}

func TestHandleRequest_UnknownHostname(t *testing.T) {
	tp := newTestProxy(t, nil)

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	req, err := http.NewRequest("GET", proxy.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "unknown.host"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

// TestHandleRequest_WakeTimeout checks that a request gets 503 when the machine
// does not come up inside the wake budget.
func TestHandleRequest_WakeTimeout(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = false
	tp.machine.mu.Unlock()
	tp.health.setResult(false)

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	result := make(chan int, 1)
	go func() {
		resp := doRequest(t, proxy.URL)
		resp.Body.Close()
		result <- resp.StatusCode
	}()

	tp.clock.BlockUntil(2)
	tp.clock.Advance(tp.svc.config.Timeout + time.Millisecond)

	select {
	case code := <-result:
		if code != http.StatusServiceUnavailable {
			t.Errorf("expected 503, got %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("test timed out")
	}
}

// TestHandleRequest_WakeSuccess checks that a request for an asleep machine is
// proxied once the wake confirms the machine came up.
func TestHandleRequest_WakeSuccess(t *testing.T) {
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = false
	tp.machine.mu.Unlock()
	tp.health.setResult(false)

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	result := make(chan int, 1)
	go func() {
		resp := doRequest(t, proxy.URL)
		resp.Body.Close()
		result <- resp.StatusCode
	}()

	// Step through the wake burst, then let the first health check land after
	// startup_time.
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4)
	tp.health.setResult(true)
	tp.clock.Advance(tp.svc.config.StartupTime)

	select {
	case code := <-result:
		if code != 200 {
			t.Errorf("expected 200 after wake, got %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("test timed out")
	}
}

// TestHandleRequest_ExpiredCache_WakesSuccessfully checks that a request whose
// health entry has merely gone stale is served without waking anything: the
// pre-burst health check refreshes the entry and the request is proxied.
func TestHandleRequest_ExpiredCache_WakesSuccessfully(t *testing.T) {
	// A target that was healthy but has a stale cache hits the wake path.
	// waitForWake checks health once before it sends anything, so the stale
	// entry is refreshed and the request is proxied - with no magic packets and
	// without paying the startup quiet period for a machine that is already up.
	tp := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now().Add(-15 * time.Second) // stale cache
	tp.machine.mu.Unlock()
	tp.health.setResult(true)

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	done := make(chan int, 1)
	go func() {
		resp := doRequest(t, proxy.URL)
		resp.Body.Close()
		done <- resp.StatusCode
	}()

	select {
	case code := <-done:
		if code != 200 {
			t.Errorf("expected 200 after expired cache + healthy check, got %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("test timed out")
	}

	if n := tp.wol.callCount(); n != 0 {
		t.Errorf("expected no WOL packets for a machine that answers the pre-wake check, got %d", n)
	}
	tp.machine.mu.RLock()
	defer tp.machine.mu.RUnlock()
	if !tp.machine.IsHealthy {
		t.Error("machine should be left marked healthy")
	}
	if !tp.machine.LastCheck.After(tp.clock.Now().Add(-time.Nanosecond)) {
		t.Errorf("LastCheck = %v, want it refreshed to the current clock time %v",
			tp.machine.LastCheck, tp.clock.Now())
	}
}

func TestHandleRequest_BackendError(t *testing.T) {
	// Create backend, close it immediately so any proxy connection fails.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	backendURL := backend.URL
	backend.Close()

	tp := newTestProxy(t, nil)
	tp.route.Destination = backendURL
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	resp := doRequest(t, proxy.URL)
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("expected 502 for backend error, got %d", resp.StatusCode)
	}
}

// ---------------------------------------------------------------------------
// E2E scenario tests — two complete flows that document the app's purpose.
// ---------------------------------------------------------------------------

// TestE2E_ProxyToHealthyTarget verifies the golden path: a request arrives for
// a healthy, cached target and is proxied transparently to the backend. The
// response body, status, and LastActivity update are all checked.
func TestE2E_ProxyToHealthyTarget(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/data" {
			t.Errorf("backend got path %q, want /api/data", r.URL.Path)
		}
		w.Header().Set("X-Backend", "yes")
		w.WriteHeader(200)
		fmt.Fprint(w, "backend response")
	}))
	defer backend.Close()

	tp := newTestProxy(t, nil)
	tp.route.Destination = backend.URL
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now()
	tp.machine.mu.Unlock()

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	req, _ := http.NewRequest("GET", proxy.URL+"/api/data", nil)
	req.Host = testHostname
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("X-Backend") != "yes" {
		t.Error("response header X-Backend not forwarded from backend")
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "backend response" {
		t.Errorf("body = %q, want %q", body, "backend response")
	}

	// LastActivity must be updated after a proxied request.
	before := tp.clock.Now().Add(-time.Hour)
	tp.machine.mu.RLock()
	activity := tp.machine.LastActivity
	tp.machine.mu.RUnlock()
	if !activity.After(before) {
		t.Error("LastActivity was not updated after proxied request")
	}
}

// TestE2E_WakeOnDemandAndProxy verifies the signature feature: a request
// arrives for a target that is down; the proxy sends WOL magic packets and
// polls until the target comes up, then proxies the original request.
func TestE2E_WakeOnDemandAndProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "awake")
	}))
	defer backend.Close()

	tp := newTestProxy(t, nil)
	tp.route.Destination = backend.URL
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = false
	tp.machine.mu.Unlock()
	tp.health.setResult(false)

	proxy := httptest.NewServer(http.HandlerFunc(tp.svc.handleRequest))
	defer proxy.Close()

	result := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest("GET", proxy.URL+"/wake-me", nil)
		req.Host = testHostname
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Errorf("request failed: %v", err)
			return
		}
		result <- resp
	}()

	// Wait for the wake to register its timeout and first burst timer.
	tp.clock.BlockUntil(2)

	// WOL packet must be sent with the configured MAC and broadcast address.
	tp.clock.Advance(500 * time.Millisecond)
	tp.wol.waitForCalls(t, 1, 5*time.Second)

	tp.wol.mu.Lock()
	call := tp.wol.calls[0]
	tp.wol.mu.Unlock()
	if call.mac != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("WOL MAC = %q, want AA:BB:CC:DD:EE:FF", call.mac)
	}
	if call.ip != "255.255.255.255" {
		t.Errorf("WOL broadcast IP = %q, want 255.255.255.255", call.ip)
	}

	// Step through the rest of the burst, then simulate the target coming
	// online; the first health check lands after startup_time.
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4)
	tp.health.setResult(true)
	tp.clock.Advance(tp.svc.config.StartupTime)

	select {
	case resp := <-result:
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("status = %d, want 200 after wake", resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "awake" {
			t.Errorf("body = %q, want %q", body, "awake")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for wake-and-proxy to complete")
	}
}

// ---------------------------------------------------------------------------
// Boundary tests — kill CONDITIONALS_BOUNDARY mutants on >= 300 checks,
// method-default logic, and inactivity/cache duration thresholds.
// ---------------------------------------------------------------------------

func TestEndpointHealthChecker_Check_Status300(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(300)
	}))
	defer backend.Close()
	hc := NewEndpointHealthChecker(noopLogger{}, RealClock{})
	if hc.Check(context.Background(), backend.URL+"/health", "", "test") {
		t.Error("expected Check to return false for status 300 (>= 300 is unhealthy)")
	}
}

func TestShutdownTarget_HTTP_Status300(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(300)
	}))
	defer backend.Close()
	tp := newTestProxy(t, nil)
	tp.machine.Config.SSHHost = ""
	tp.machine.Config.SSHUser = ""
	tp.machine.Config.SSHKeyPath = ""
	tp.machine.Config.ShutdownCommand = ""
	tp.machine.Config.ShutdownHTTPUrl = backend.URL + "/shutdown"
	if err := tp.svc.shutdownMachine(testMachineName); err == nil {
		t.Fatal("expected error for status 300 (>= 300 is failure)")
	}
}

func TestShutdownTarget_HTTP_CustomMethodHonored(t *testing.T) {
	var gotMethod string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		w.WriteHeader(200)
	}))
	defer backend.Close()
	tp := newTestProxy(t, nil)
	tp.machine.Config.SSHHost = ""
	tp.machine.Config.SSHUser = ""
	tp.machine.Config.SSHKeyPath = ""
	tp.machine.Config.ShutdownCommand = ""
	tp.machine.Config.ShutdownHTTPUrl = backend.URL + "/shutdown"
	tp.machine.Config.ShutdownHTTPMethod = "DELETE"
	if err := tp.svc.shutdownMachine(testMachineName); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotMethod != "DELETE" {
		t.Errorf("expected method DELETE, got %q (custom method must not be overwritten with POST)", gotMethod)
	}
}

func TestCheckInactiveTargets_ExactThreshold_NoShutdown(t *testing.T) {
	tp := newTestProxy(t, nil)
	threshold := 30 * time.Minute
	tp.machine.Config.InactivityThreshold = threshold
	tp.machine.mu.Lock()
	tp.machine.IsHealthy = true
	tp.machine.LastActivity = tp.clock.Now().Add(-threshold) // exactly at threshold, not over
	tp.machine.mu.Unlock()
	tp.svc.checkInactiveMachines()
	select {
	case <-tp.ssh.done:
		t.Error("shutdown must not trigger when inactiveDuration == threshold (> not >=)")
	default:
	}
}

func TestHealthCacheStatus_ExactBoundary_Cached(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.machine.IsHealthy = true
	tp.machine.LastCheck = tp.clock.Now().Add(-tp.svc.config.HealthCacheDuration) // age == duration exactly
	cached, reason := tp.svc.healthCacheStatus(tp.machine)
	if !cached {
		t.Errorf("expected cache still valid when age == HealthCacheDuration (> not >=), reason: %s", reason)
	}
}

func TestRealClock_ProvidesWorkingTimeSources(t *testing.T) {
	c := RealClock{}

	if c.Now().IsZero() {
		t.Error("Now returned the zero time")
	}
	if c.After(time.Millisecond) == nil {
		t.Error("After returned a nil channel")
	}

	ticker := c.NewTicker(time.Millisecond)
	defer ticker.Stop()
	select {
	case <-ticker.C():
	case <-time.After(5 * time.Second):
		t.Fatal("real ticker never fired")
	}
}

// TestWakeAndWait_ConcurrentRequests_JoinSingleWake checks that requests
// arriving while a wake is in flight join that wake instead of starting
// another one, so a burst of clients sends one set of magic packets.
func TestWakeAndWait_ConcurrentRequests_JoinSingleWake(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	joinLogger := newJoinSignalLogger()
	tp.svc.logger = joinLogger

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	first := make(chan error, 1)
	go func() { first <- tp.svc.wakeAndWait(ctx, tp.machine) }()
	// The initiator's wake registers the wake timeout and the first burst timer.
	tp.clock.BlockUntil(2)

	second := make(chan error, 1)
	go func() { second <- tp.svc.wakeAndWait(ctx, tp.machine) }()
	// The joiner's own log line proves it captured the in-flight wake
	// before the test drives the wake to completion - no sleeping involved.
	joinLogger.awaitJoin(t)

	if got := tp.wol.callCount(); got != 1 {
		t.Fatalf("expected the second request to join the in-progress wake (1 WOL packet), got %d", got)
	}
	if got := tp.clock.registeredCount(); got != 2 {
		t.Errorf("expected the joiner to register no timers of its own, got %d", got)
	}

	// Complete the wake; both callers must return with the same outcome.
	tp.health.setResult(true)
	tp.clock.Advance(500 * time.Millisecond) // burst timer 1 -> packet #2
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond) // burst timer 2 -> packet #3 + wait timer
	tp.clock.BlockUntil(4)
	tp.clock.Advance(tp.svc.config.StartupTime) // first health check lands, machine is up

	for i, ch := range []chan error{first, second} {
		select {
		case err := <-ch:
			if err != nil {
				t.Errorf("wake %d returned error: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("wake %d never returned", i)
		}
	}

	if got := tp.wol.callCount(); got != 3 {
		t.Errorf("expected one burst of 3 WOL packets for the single wake, got %d", got)
	}
}

// TestWakeAndWait_FailedPollCycle_KeepsWakeHeld checks that a wake which has
// not finished keeps holding the machine: later requests join it rather than
// firing a parallel burst.
func TestWakeAndWait_FailedPollCycle_KeepsWakeHeld(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	joinLogger := newJoinSignalLogger()
	tp.svc.logger = joinLogger

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	first := make(chan error, 1)
	go func() { first <- tp.svc.wakeAndWait(ctx, tp.machine) }()
	tp.clock.BlockUntil(2)

	// Drive a full cycle: the burst completes and the first health check lands
	// after startup_time, finding the machine still down. The wake then starts
	// its second burst and parks on its first burst timer - a quiet point from
	// which a joiner cannot be confused with wake progress.
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4)
	tp.clock.Advance(tp.svc.config.StartupTime)
	waitFor(t, 5*time.Second, "the wake to start its second burst", func() bool {
		return tp.wol.callCount() >= 4 && tp.health.checks() >= 1 && tp.clock.registeredCount() == 5
	})
	before := tp.wol.callCount()

	second := make(chan error, 1)
	go func() { second <- tp.svc.wakeAndWait(ctx, tp.machine) }()
	joinLogger.awaitJoin(t)

	if got := tp.wol.callCount(); got != before {
		t.Errorf("expected the later request to join the in-progress wake, got %d extra WOL packet(s)", got-before)
	}
	if got := tp.clock.registeredCount(); got != 5 {
		t.Errorf("expected the joiner to register no timers of its own, got %d", got)
	}
}

const wakeOptionsConfig = `
port = "8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[machines]]
name = "llamacpp"
mac_address = "A8:A1:59:40:D6:7D"
broadcast_ip = "192.168.50.255"
health_check = "http://192.168.50.2:8080/health"
wake_timeout = "120s"
wake_health_check_interval = "2s"
wol_burst_count = 5

[[machines]]
name = "other"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "10.0.0.255"
health_check = "tcp://other.local:22"

[[routes]]
machine = "llamacpp"
hostname = "llamacpp.home.com"
destination = "http://192.168.50.2:8080"

[[routes]]
machine = "other"
hostname = "other.home.com"
destination = "http://other.local"
`

// TestLoadConfigWakeOptions checks that the wake knobs parse and that the
// per-machine ones stay zero (meaning "use the default") when omitted.
func TestLoadConfigWakeOptions(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, wakeOptionsConfig), RealClock{})
	if err != nil {
		t.Fatalf("config failed to load: %v", err)
	}
	if got := cfg.StartupTime; got != 29500*time.Millisecond {
		t.Errorf("default StartupTime = %v, want 29.5s: half of the 60s timeout minus the 1s initial burst", got)
	}

	m := cfg.Machines["llamacpp"]
	if m == nil {
		t.Fatalf("expected machine 'llamacpp', got %v", cfg.Machines)
	}
	if got := m.Config.WakeTimeout; got != 120*time.Second {
		t.Errorf("WakeTimeout = %v, want 120s", got)
	}
	if got := m.Config.WakeHealthCheckInterval; got != 2*time.Second {
		t.Errorf("WakeHealthCheckInterval = %v, want 2s", got)
	}
	if got := m.Config.WolBurstCount; got != 5 {
		t.Errorf("WolBurstCount = %d, want 5", got)
	}

	other := cfg.Machines["other"]
	if other == nil {
		t.Fatalf("expected machine 'other', got %v", cfg.Machines)
	}
	if got := other.Config.WakeTimeout; got != 0 {
		t.Errorf("machine without wake_timeout: WakeTimeout = %v, want 0 (global default)", got)
	}
	if got := other.Config.WakeHealthCheckInterval; got != 0 {
		t.Errorf("machine without wake_health_check_interval: WakeHealthCheckInterval = %v, want 0 (adaptive)", got)
	}
	if got := other.Config.WolBurstCount; got != 0 {
		t.Errorf("machine without wol_burst_count: WolBurstCount = %d, want 0 (default burst)", got)
	}
}

// startup_time must stay below the *effective* wake timeout: the global
// timeout by default, a machine's wake_timeout when it sets one.
func TestLoadConfigWakeValidation(t *testing.T) {
	load := func(t *testing.T, globalExtra, machineExtra string) error {
		t.Helper()
		src := `
port = "8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"
` + globalExtra + `
[[machines]]
name = "nas"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "255.255.255.255"
health_check = "tcp://nas.local:22"
` + machineExtra + `
[[routes]]
machine = "nas"
hostname = "nas.home.com"
destination = "http://nas.local"
`
		_, err := LoadConfig(writeTempConfig(t, src), RealClock{})
		return err
	}

	if err := load(t, `startup_time = "90s"`, ""); err == nil ||
		!strings.Contains(err.Error(), "must be less than timeout") {
		t.Errorf("startup_time above the global timeout must be rejected, got: %v", err)
	}
	if err := load(t, `startup_time = "90s"`, `wake_timeout = "30s"`); err == nil ||
		!strings.Contains(err.Error(), "must be less than wake_timeout") {
		t.Errorf("startup_time above a per-machine wake_timeout must be rejected, got: %v", err)
	}
	if err := load(t, `startup_time = "90s"`, `wake_timeout = "2m"`); err != nil {
		t.Errorf("startup_time below the machine's own wake_timeout must be accepted, got: %v", err)
	}
	if err := load(t, "", `wake_timeout = "nope"`); err == nil ||
		!strings.Contains(err.Error(), "invalid wake_timeout") {
		t.Errorf("invalid wake_timeout must be rejected, got: %v", err)
	}
	if err := load(t, "", `wake_timeout = "0s"`); err == nil ||
		!strings.Contains(err.Error(), "must be positive") {
		t.Errorf("a zero wake_timeout must be rejected, got: %v", err)
	}
	if err := load(t, "", `wake_timeout = "-30s"`); err == nil ||
		!strings.Contains(err.Error(), "must be positive") {
		t.Errorf("a negative wake_timeout must be rejected, got: %v", err)
	}
	if err := load(t, "", `wake_health_check_interval = "nope"`); err == nil ||
		!strings.Contains(err.Error(), "invalid wake_health_check_interval") {
		t.Errorf("invalid wake_health_check_interval must be rejected, got: %v", err)
	}
	if err := load(t, "", "wol_burst_count = 11"); err == nil ||
		!strings.Contains(err.Error(), "wol_burst_count") {
		t.Errorf("wol_burst_count above 10 must be rejected, got: %v", err)
	}
	if err := load(t, "", "wol_burst_count = 0"); err != nil {
		t.Errorf("wol_burst_count = 0 means unset and must be accepted, got: %v", err)
	}
	// The quiet period must leave room for the initial burst inside the budget.
	if err := load(t, `startup_time = "59.5s"`, ""); err == nil ||
		!strings.Contains(err.Error(), "must be less than timeout") {
		t.Errorf("a quiet period that leaves no room for a check after the burst must be rejected, got: %v", err)
	}
	if err := load(t, `startup_time = "58s"`, ""); err != nil {
		t.Errorf("a quiet period that leaves room for the burst and a check must be accepted, got: %v", err)
	}
	// The max int64 duration plus the burst overflows to negative, so a naive
	// startupTime+burst >= budget comparison would accept it. Compare against
	// budget-burst instead.
	if err := load(t, `startup_time = "2562047h47m16.854775807s"`, ""); err == nil ||
		!strings.Contains(err.Error(), "must be less than timeout") {
		t.Errorf("an overflowing startup_time must be rejected against the timeout, got: %v", err)
	}
	if err := load(t, `startup_time = "2562047h47m16.854775807s"`, `wake_timeout = "1m"`); err == nil ||
		!strings.Contains(err.Error(), "must be less than wake_timeout") {
		t.Errorf("an overflowing startup_time must be rejected against the wake_timeout, got: %v", err)
	}
}

// A config that never mentions startup_time must keep loading when its wake
// budgets are short. The quiet period is derived from the tightest effective
// budget instead of a fixed 30s that the validation would then reject.
func TestLoadConfigImplicitStartupTime(t *testing.T) {
	load := func(t *testing.T, globalTimeout, globalExtra, machineExtra string) (*ProxyConfig, error) {
		t.Helper()
		src := `
port = "8080"
timeout = "` + globalTimeout + `"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"
` + globalExtra + `
[[machines]]
name = "nas"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "255.255.255.255"
health_check = "tcp://nas.local:22"
` + machineExtra + `
[[routes]]
machine = "nas"
hostname = "nas.home.com"
destination = "http://nas.local"
`
		return LoadConfig(writeTempConfig(t, src), RealClock{})
	}

	// The e2e shape: a 5s global timeout and no startup_time. Before, the 30s
	// default was rejected against it and the proxy refused to start.
	cfg, err := load(t, "5s", "", "")
	if err != nil {
		t.Fatalf("a short timeout with no startup_time must load, got: %v", err)
	}
	if got := cfg.StartupTime; got != 2000*time.Millisecond {
		t.Errorf("implicit StartupTime = %v, want half of the 5s budget minus the 1s initial burst", got)
	}

	// The tightest budget wins, whichever level it comes from.
	cfg, err = load(t, "10m", "", "wake_timeout = \"8s\"")
	if err != nil {
		t.Fatalf("config failed to load: %v", err)
	}
	if got := cfg.StartupTime; got != 3500*time.Millisecond {
		t.Errorf("implicit StartupTime = %v, want half of the tightest budget (8s wake_timeout minus the 1s burst)", got)
	}

	// A long-timeout config keeps the documented 30s default.
	cfg, err = load(t, "10m", "", "")
	if err != nil {
		t.Fatalf("config failed to load: %v", err)
	}
	if got := cfg.StartupTime; got != 30*time.Second {
		t.Errorf("implicit StartupTime = %v, want the 30s default for a 10m timeout", got)
	}

	// Explicit values are still held to the rule strictly, equality included.
	if _, err := load(t, "5s", "startup_time = \"5s\"", ""); err == nil ||
		!strings.Contains(err.Error(), "must be less than timeout") {
		t.Errorf("an explicit startup_time equal to the timeout must be rejected, got: %v", err)
	}
	if _, err := load(t, "10m", "startup_time = \"9s\"", "wake_timeout = \"8s\""); err == nil ||
		!strings.Contains(err.Error(), "must be less than wake_timeout") {
		t.Errorf("an explicit startup_time above a wake_timeout must be rejected, got: %v", err)
	}

	// A budget too tight even for the burst keeps loading: the wake adapts
	// (the pre-wake probe is skipped and the check lands right after the
	// burst) instead of the proxy refusing to start. The merge-base loader
	// accepted timeout = "1s"; the burst reservation must not regress that.
	if _, err := load(t, "1s", "", ""); err != nil {
		t.Errorf(`timeout = "1s" with no startup_time must load, got: %v`, err)
	}
	if _, err := load(t, "500ms", "", ""); err != nil {
		t.Errorf(`timeout = "500ms" with no startup_time must load, got: %v`, err)
	}
}

// TestPerMachineWakeTimeoutHonoredAndRetryable checks that a machine's own
// wake_timeout bounds its wake even when the global timeout is longer, and that
// a failed wake releases the machine so a later request starts a fresh one.
func TestPerMachineWakeTimeoutHonoredAndRetryable(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	tp.machine.Config.WakeTimeout = 2 * time.Second // shorter than the global 5s

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	first := make(chan error, 1)
	go func() { first <- tp.svc.wakeAndWait(ctx, tp.machine) }()
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4) // wait timer for the first cycle
	// The machine's 2s budget expires before its own wait timer does.
	tp.clock.Advance(1*time.Second + time.Millisecond)

	select {
	case err := <-first:
		if err == nil || !strings.Contains(err.Error(), "after 2s") {
			t.Errorf("expected wake to time out at the machine's own 2s budget, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wake never returned")
	}

	// The failed wake released the machine: a later request starts a fresh one
	// instead of joining a dead wake.
	second := make(chan error, 1)
	go func() { second <- tp.svc.wakeAndWait(ctx, tp.machine) }()
	tp.clock.BlockUntil(6) // new wake's timeout + first burst timer
	before := tp.wol.callCount()
	tp.clock.Advance(500 * time.Millisecond)
	tp.wol.waitForCalls(t, before+1, 5*time.Second)

	tp.clock.Advance(2*time.Second + time.Millisecond)
	if err := <-second; err == nil {
		t.Error("expected the second wake to time out as well")
	}
}

// TestWakeSurvivesInitiatorDisconnect checks that the wake is owned by the
// proxy: the request that started it can give up, and the wake still runs to
// completion for everyone still waiting and for later requests.
func TestWakeSurvivesInitiatorDisconnect(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	joinLogger := newJoinSignalLogger()
	tp.svc.logger = joinLogger

	ctx1, cancel1 := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { first <- tp.svc.wakeAndWait(ctx1, tp.machine) }()
	tp.clock.BlockUntil(2)

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	second := make(chan error, 1)
	go func() { second <- tp.svc.wakeAndWait(ctx2, tp.machine) }()
	joinLogger.awaitJoin(t) // the joiner parks on the in-flight wake

	// The client that started the wake gives up. Only its wait ends; the wake
	// itself keeps running.
	cancel1()
	select {
	case err := <-first:
		if err != context.Canceled {
			t.Errorf("initiator got %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("initiator never returned after cancel")
	}

	// The machine comes up; the wake completes on its own schedule and the
	// joiner sees the result.
	tp.health.setResult(true)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4)
	tp.clock.Advance(tp.svc.config.StartupTime)

	select {
	case err := <-second:
		if err != nil {
			t.Errorf("joiner got %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("joiner never returned")
	}

	tp.machine.mu.RLock()
	healthy := tp.machine.IsHealthy
	tp.machine.mu.RUnlock()
	if !healthy {
		t.Error("expected machine marked healthy even though the initiator left")
	}
	if got := tp.wol.callCount(); got != 3 {
		t.Errorf("expected one burst of 3 WOL packets, got %d", got)
	}
}

// TestWakeFixedCheckInterval checks that wake_health_check_interval pins the
// polling to a fixed interval instead of halving it adaptively.
func TestWakeFixedCheckInterval(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	tp.machine.Config.WakeHealthCheckInterval = 1 * time.Second

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	// The check that runs before any packet is sent, and fails: the machine
	// really is down, so the burst path is what follows.
	waitFor(t, 5*time.Second, "the pre-wake health check", func() bool {
		return tp.health.checks() == 1
	})

	// Burst, then the first in-loop check lands after startup_time (t+2s) and fails.
	tp.clock.BlockUntil(2)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4)
	tp.clock.Advance(tp.svc.config.StartupTime)
	waitFor(t, 5*time.Second, "the first wake health check", func() bool {
		return tp.health.checks() == 2
	})

	// Step the next burst (ends t+3s) plus 600ms. Adaptive halving of the 1s
	// startup_time would already have polled at t+3.5s; the fixed 1s interval
	// polls at t+4s, so at t+3.6s there must still be exactly two checks.
	// BlockUntil each registration before the advance that fires it, so the
	// wait timer's deadline is anchored at t+3s, not at a later now.
	tp.clock.BlockUntil(5)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(6)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(7)
	tp.clock.Advance(600 * time.Millisecond)
	if got := tp.health.checks(); got != 2 {
		t.Fatalf("fixed 1s interval must not poll at t+3.5s, got %d checks", got)
	}

	// The fixed wait expires at t+4s, before the 5s wake timeout.
	tp.clock.Advance(500 * time.Millisecond)
	waitFor(t, 5*time.Second, "the second wake health check", func() bool {
		return tp.health.checks() == 3
	})

	// Let it time out so the goroutine exits cleanly.
	tp.clock.Advance(tp.svc.config.Timeout + time.Millisecond)
	if err := <-result; err == nil {
		t.Error("expected timeout error")
	}
}

// TestWakeAdaptiveCheckInterval checks that without wake_health_check_interval
// the wait between checks halves every cycle - startup_time, then half of it,
// and so on - and never drops below the 500ms floor.
func TestWakeAdaptiveCheckInterval(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.health.setResult(false)
	// A long budget keeps the wake timeout out of the picture; the 8s
	// startup_time halves into clean powers of two.
	tp.svc.config.StartupTime = 8 * time.Second
	tp.machine.Config.WakeTimeout = 10 * time.Minute

	result := make(chan error, 1)
	go func() { result <- tp.svc.waitForWake(context.Background(), tp.machine) }()

	// The pre-wake check fails and the first burst runs its course (packets at
	// t, t+0.5s, t+1s); the 8s wait is then registered. Every cycle re-sends
	// the burst before waiting, and each Advance fires exactly one timer while
	// the wake registers exactly one new one - BlockUntil keeps the test one
	// registration ahead of every Advance.
	waitFor(t, 5*time.Second, "the pre-wake health check", func() bool {
		return tp.health.checks() == 1
	})
	tp.clock.BlockUntil(2) // wake timeout + first burst-interval timer
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(3)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(4) // burst done; the 8s wait

	// The waits halve every cycle: 8s, 4s, 2s, 1s. Between two waits the new
	// burst sends its remaining packets 500ms apart.
	tp.clock.Advance(8 * time.Second) // wait lands -> check #2
	waitFor(t, 5*time.Second, "health check 2", func() bool { return tp.health.checks() == 2 })
	tp.clock.BlockUntil(5) // second burst, first interval timer
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(6)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(7)            // burst done; the 4s wait
	tp.clock.Advance(4 * time.Second) // -> check #3
	waitFor(t, 5*time.Second, "health check 3", func() bool { return tp.health.checks() == 3 })
	tp.clock.BlockUntil(8)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(9)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(10)           // burst done; the 2s wait
	tp.clock.Advance(2 * time.Second) // -> check #4
	waitFor(t, 5*time.Second, "health check 4", func() bool { return tp.health.checks() == 4 })
	tp.clock.BlockUntil(11)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(12)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(13)       // burst done; the 1s wait
	tp.clock.Advance(time.Second) // -> check #5
	waitFor(t, 5*time.Second, "health check 5", func() bool { return tp.health.checks() == 5 })
	tp.clock.BlockUntil(14)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(15)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(16) // the halved 500ms wait - the floor, not 250ms

	// The floor holds: the burst ended at t+20s, so at t+20.26s the 500ms wait
	// must not have fired yet, and at t+20.5s it must land check #6.
	tp.clock.Advance(260 * time.Millisecond)
	if got := tp.health.checks(); got != 5 {
		t.Fatalf("wait dropped below the 500ms floor: %d checks at t+20.26s", got)
	}
	tp.clock.Advance(240 * time.Millisecond)
	waitFor(t, 5*time.Second, "health check 6 at the floor", func() bool { return tp.health.checks() == 6 })
	tp.clock.BlockUntil(17)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(18)
	tp.clock.Advance(500 * time.Millisecond)
	tp.clock.BlockUntil(19) // 500ms halves to 250ms -> clamped back to 500ms

	// The floor holds for the next halving too.
	tp.clock.Advance(260 * time.Millisecond)
	if got := tp.health.checks(); got != 6 {
		t.Fatalf("wait dropped below the 500ms floor: %d checks at t+21.76s", got)
	}
	tp.clock.Advance(240 * time.Millisecond)
	waitFor(t, 5*time.Second, "health check 7 at the floor", func() bool { return tp.health.checks() == 7 })

	// Let it time out so the goroutine exits cleanly.
	tp.clock.Advance(10 * time.Minute)
	if err := <-result; err == nil {
		t.Error("expected timeout error")
	}
}

func TestBackgroundCheck_StampsLastCheckFromInjectedClock(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer backend.Close()

	clock := newManualClock(time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC))
	hc := NewEndpointHealthChecker(noopLogger{}, clock)

	machine := &Machine{
		Name:   testMachineName,
		Config: &MachineConfig{HealthCheck: backend.URL},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hc.StartBackgroundChecks(ctx, map[string]*Machine{testMachineName: machine}, nil, time.Minute)
	if err := hc.WaitForInitialChecks(ctx); err != nil {
		t.Fatalf("initial checks did not complete: %v", err)
	}

	machine.mu.RLock()
	defer machine.mu.RUnlock()
	if !machine.IsHealthy {
		t.Error("expected machine healthy after a 200 background check")
	}
	if !machine.LastCheck.Equal(clock.Now()) {
		t.Errorf("expected LastCheck stamped from the injected clock (%v), got %v", clock.Now(), machine.LastCheck)
	}
}

func TestBackgroundChecks_RouteReadinessOnlyPolledWhileMachineIsLive(t *testing.T) {
	var mu sync.Mutex
	machineUp := false
	readinessHits := 0

	liveness := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		up := machineUp
		mu.Unlock()
		if !up {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer liveness.Close()

	readiness := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		readinessHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer readiness.Close()

	clock := newManualClock(time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC))
	hc := NewEndpointHealthChecker(noopLogger{}, clock)

	machine := &Machine{Name: testMachineName, Config: &MachineConfig{HealthCheck: liveness.URL}}
	route := &Route{Name: testHostname, Machine: machine, Hostname: testHostname,
		Destination: readiness.URL, HealthCheck: readiness.URL}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const interval = time.Minute
	hc.StartBackgroundChecks(ctx, map[string]*Machine{testMachineName: machine}, []*Route{route}, interval)
	if err := hc.WaitForInitialChecks(ctx); err != nil {
		t.Fatalf("initial checks did not complete: %v", err)
	}

	mu.Lock()
	hitsWhileDown := readinessHits
	mu.Unlock()
	if hitsWhileDown != 0 {
		t.Errorf("route readiness was polled %d time(s) while the machine was down; a sleeping box should generate no per-route traffic", hitsWhileDown)
	}
	route.mu.RLock()
	ready := route.IsReady
	route.mu.RUnlock()
	if ready {
		t.Error("a route on a down machine must not be marked ready")
	}

	clock.BlockUntil(1)
	mu.Lock()
	machineUp = true
	mu.Unlock()
	clock.Advance(interval)

	waitFor(t, 5*time.Second, "route readiness to be polled once the machine is live", func() bool {
		route.mu.RLock()
		defer route.mu.RUnlock()
		return route.IsReady
	})
}

func TestLoadConfig_SeedsLastActivityFromInjectedClock(t *testing.T) {
	clock := newManualClock(time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC))

	cfg, err := LoadConfig(writeTempConfig(t, validConfig), clock)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	for name, machine := range cfg.Machines {
		if !machine.LastActivity.Equal(clock.Now()) {
			t.Errorf("machine %s: expected LastActivity seeded from the injected clock (%v), got %v",
				name, clock.Now(), machine.LastActivity)
		}
	}
}

func TestBackgroundCheck_PeriodicTick_DowngradesToUnhealthy(t *testing.T) {
	var mu sync.Mutex
	healthy := true
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if healthy {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(500)
	}))
	defer backend.Close()

	clock := newManualClock(time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC))
	hc := NewEndpointHealthChecker(noopLogger{}, clock)

	machine := &Machine{
		Name:   testMachineName,
		Config: &MachineConfig{HealthCheck: backend.URL},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const interval = time.Minute
	hc.StartBackgroundChecks(ctx, map[string]*Machine{testMachineName: machine}, nil, interval)
	if err := hc.WaitForInitialChecks(ctx); err != nil {
		t.Fatalf("initial checks did not complete: %v", err)
	}
	// The interval ticker is registered only after the initial check completes.
	clock.BlockUntil(1)

	mu.Lock()
	healthy = false
	mu.Unlock()

	clock.Advance(interval)

	waitFor(t, 5*time.Second, "the periodic check to mark the machine unhealthy", func() bool {
		machine.mu.RLock()
		defer machine.mu.RUnlock()
		return !machine.IsHealthy
	})

	machine.mu.RLock()
	defer machine.mu.RUnlock()
	if !machine.LastCheck.Equal(clock.Now()) {
		t.Errorf("expected LastCheck advanced to %v, got %v", clock.Now(), machine.LastCheck)
	}
}

func TestBackgroundChecks_PreserveHostRouteIsCheckedAsItsHostname(t *testing.T) {
	machineUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer machineUp.Close()

	// Stands in for a reverse proxy that only knows the route by name.
	frontProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != testHostname {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer frontProxy.Close()

	hc := NewEndpointHealthChecker(noopLogger{}, newManualClock(time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)))
	machine := &Machine{Name: testMachineName, Config: &MachineConfig{HealthCheck: machineUp.URL}}
	route := &Route{Name: testHostname, Machine: machine, Hostname: testHostname,
		Destination: frontProxy.URL, HealthCheck: frontProxy.URL, PreserveHost: true}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hc.StartBackgroundChecks(ctx, map[string]*Machine{testMachineName: machine}, []*Route{route}, time.Minute)
	if err := hc.WaitForInitialChecks(ctx); err != nil {
		t.Fatalf("initial checks did not complete: %v", err)
	}

	route.mu.RLock()
	ready := route.IsReady
	route.mu.RUnlock()
	if !ready {
		t.Error("route should be ready: its check reaches the front proxy as its own hostname")
	}
}
