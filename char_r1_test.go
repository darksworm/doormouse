package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	r1Patience        = 5 * time.Second
	r1IncomingLog     = "INFO Incoming request for hostname: server.local -> machine: server, path: /, client: 192.0.2.1:1234"
	r1HealthyLog      = "INFO Machine server is healthy, proxying immediately"
	r1WaitingLog      = "INFO Route server.local not ready (no prior readiness check), waiting"
	r1UnavailableBody = "Service temporarily unavailable\n"
)

type r1Logger struct {
	mu    sync.Mutex
	lines []string
}

func (l *r1Logger) record(level, line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, level+" "+line)
}

func (l *r1Logger) Info(msg string, args ...interface{}) { l.record("INFO", fmt.Sprintf(msg, args...)) }
func (l *r1Logger) Error(msg string, args ...interface{}) {
	l.record("ERROR", fmt.Sprintf(msg, args...))
}

func (l *r1Logger) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

type r1Rig struct {
	*testProxy
	logger   *r1Logger
	served   atomic.Int32
	response *httptest.ResponseRecorder
	done     chan struct{}
}

func r1LiveMachineWithUnreadyRoute(t *testing.T) *r1Rig {
	t.Helper()
	rig := &r1Rig{logger: &r1Logger{}, response: httptest.NewRecorder(), done: make(chan struct{})}
	rig.testProxy = newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rig.served.Add(1)
		fmt.Fprint(w, "served")
	}))
	rig.svc.logger = rig.logger
	rig.machine.IsHealthy = true
	rig.machine.LastCheck = rig.clock.Now()
	rig.route.IsReady = false
	rig.route.LastCheck = time.Time{}
	return rig
}

func (rig *r1Rig) startRequest(ctx context.Context, host string) {
	r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	r.Host = host
	go func() {
		defer close(rig.done)
		rig.svc.handleRequest(rig.response, r)
	}()
}

func (rig *r1Rig) waitUntilPolling(t *testing.T) {
	t.Helper()
	waitFor(t, r1Patience, "the handler to register its timeout and its ticker", func() bool {
		rig.clock.mu.Lock()
		defer rig.clock.mu.Unlock()
		return rig.clock.registered == 2
	})
}

func (rig *r1Rig) tickUntilChecks(t *testing.T, n int) {
	t.Helper()
	rig.clock.Advance(rig.svc.config.PollInterval)
	waitFor(t, r1Patience, fmt.Sprintf("readiness check %d", n), func() bool { return rig.health.checks() == n })
}

func (rig *r1Rig) waitUntilDone(t *testing.T) {
	t.Helper()
	select {
	case <-rig.done:
	case <-time.After(r1Patience):
		t.Fatal("handleRequest did not return")
	}
}

func (rig *r1Rig) mustAnswer(t *testing.T, status int, body string) {
	t.Helper()
	if rig.response.Code != status || rig.response.Body.String() != body {
		t.Errorf("answer = %d %q, want %d %q", rig.response.Code, rig.response.Body.String(), status, body)
	}
}

func (rig *r1Rig) mustHaveServed(t *testing.T, want int32) {
	t.Helper()
	if got := rig.served.Load(); got != want {
		t.Errorf("backend served %d request(s), want %d", got, want)
	}
}

func (rig *r1Rig) mustHaveLogged(t *testing.T, want ...string) {
	t.Helper()
	if got := rig.logger.all(); !reflect.DeepEqual(got, want) {
		t.Errorf("log =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func (rig *r1Rig) mustHaveStoppedItsTicker(t *testing.T) {
	t.Helper()
	rig.clock.mu.Lock()
	defer rig.clock.mu.Unlock()
	if len(rig.clock.tickers) != 1 {
		t.Fatalf("handler created %d ticker(s), want 1", len(rig.clock.tickers))
	}
	ticker := rig.clock.tickers[0]
	ticker.mu.Lock()
	defer ticker.mu.Unlock()
	if !ticker.stopped {
		t.Error("handler returned without stopping its ticker")
	}
}

func (rig *r1Rig) proxyLogs() []string {
	return []string{
		fmt.Sprintf("INFO Proxying GET / to %s (Host: %s, Content-Length: 0, Content-Type: )",
			rig.backend.URL, strings.TrimPrefix(rig.backend.URL, "http://")),
		"INFO Response from server.local: status=200, content-length=6",
	}
}

func TestChar_R1_UnknownHostnameIsLoggedAsAnErrorAndGets404(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)

	rig.startRequest(context.Background(), "unknown.host:8080")
	rig.waitUntilDone(t)

	rig.mustAnswer(t, http.StatusNotFound, "No route configured for this hostname\n")
	rig.mustHaveServed(t, 0)
	rig.mustHaveLogged(t, "ERROR No route found for hostname: unknown.host:8080")
}

func TestChar_R1_LiveMachineAndReadyRouteAreServedWithoutAnyCheck(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)
	rig.route.IsReady = true
	rig.route.LastCheck = rig.clock.Now()

	rig.startRequest(context.Background(), testHostname)
	rig.waitUntilDone(t)

	rig.mustAnswer(t, http.StatusOK, "served")
	rig.mustHaveServed(t, 1)
	rig.mustHaveLogged(t, append([]string{r1IncomingLog, r1HealthyLog}, rig.proxyLogs()...)...)
	if got := rig.health.checks(); got != 0 {
		t.Errorf("handler made %d health check(s), want 0", got)
	}
}

func TestChar_R1_RouteReadyOnTheSecondTickIsServedThen(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)

	rig.startRequest(context.Background(), testHostname)
	rig.waitUntilPolling(t)
	rig.tickUntilChecks(t, 2)
	rig.mustHaveServed(t, 0)
	rig.health.setResult(true)
	rig.tickUntilChecks(t, 3)
	rig.waitUntilDone(t)

	rig.mustAnswer(t, http.StatusOK, "served")
	rig.mustHaveServed(t, 1)
	rig.mustHaveLogged(t, append([]string{r1IncomingLog, r1HealthyLog, r1WaitingLog}, rig.proxyLogs()...)...)
	rig.mustHaveStoppedItsTicker(t)
}

func TestChar_R1_RouteNeverReadyGets503AfterTheTimeout(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)

	rig.startRequest(context.Background(), testHostname)
	rig.waitUntilPolling(t)
	for n := 2; n <= 5; n++ {
		rig.tickUntilChecks(t, n)
	}
	rig.clock.Advance(rig.svc.config.PollInterval)
	rig.waitUntilDone(t)

	rig.mustAnswer(t, http.StatusServiceUnavailable, r1UnavailableBody)
	rig.mustHaveServed(t, 0)
	rig.mustHaveLogged(t, r1IncomingLog, r1HealthyLog, r1WaitingLog,
		"ERROR Route server.local did not become ready: timeout waiting for route server.local to become ready after 5s")
	rig.mustHaveStoppedItsTicker(t)
}

func TestChar_R1_RequestCancelledWhileWaitingReturnsWithoutForwarding(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rig.startRequest(ctx, testHostname)
	rig.waitUntilPolling(t)
	cancel()
	rig.waitUntilDone(t)

	rig.mustAnswer(t, http.StatusServiceUnavailable, r1UnavailableBody)
	rig.mustHaveServed(t, 0)
	rig.mustHaveLogged(t, r1IncomingLog, r1HealthyLog, r1WaitingLog,
		"ERROR Route server.local did not become ready: context canceled")
	rig.mustHaveStoppedItsTicker(t)
}

type r1ClosingHealth struct {
	*mockHealthChecker
	logger *r1Logger
}

func (h *r1ClosingHealth) CloseIdleConnections() { h.logger.Info("CLOSE IDLE") }

func TestChar_R1_RequestCancelledDuringTheWakeIsNotForwarded(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)
	rig.svc.healthChecker = &r1ClosingHealth{rig.health, rig.logger}
	rig.machine.IsHealthy = false
	rig.route.IsReady = true
	rig.route.LastCheck = rig.clock.Now()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rig.startRequest(ctx, testHostname)
	rig.waitUntilDone(t)

	rig.mustAnswer(t, http.StatusServiceUnavailable, r1UnavailableBody)
	rig.mustHaveServed(t, 0)
	logged := strings.Join(rig.logger.all(), "\n")
	for _, want := range []string{"INFO CLOSE IDLE", "ERROR Failed to wake machine server: context canceled"} {
		if !strings.Contains(logged, want) {
			t.Errorf("log misses %q:\n%s", want, logged)
		}
	}
	if strings.Contains(logged, "is now healthy") {
		t.Errorf("a failed wake was logged as a success:\n%s", logged)
	}
}

func TestChar_R1_WokenMachineIsLoggedAndServed(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)
	rig.svc.config.Timeout = 24 * time.Hour
	rig.machine.IsHealthy = false
	rig.health.setResult(true)

	rig.startRequest(context.Background(), testHostname)
	waitFor(t, r1Patience, "the woken machine to serve the request", func() bool {
		rig.clock.Advance(rig.svc.config.PollInterval)
		select {
		case <-rig.done:
			return true
		default:
			return false
		}
	})

	rig.mustAnswer(t, http.StatusOK, "served")
	rig.mustHaveServed(t, 1)
	if logged := strings.Join(rig.logger.all(), "\n"); !strings.Contains(logged, "INFO Machine server is now healthy, proxying request") {
		t.Errorf("log misses the woken line:\n%s", logged)
	}
}
