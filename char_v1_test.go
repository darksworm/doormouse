package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	v1Deadline   = 20 * time.Second
	v1ShortLimit = 200 * time.Millisecond
	v1LongLimit  = 5 * time.Minute
)

type v1ChecksStart struct {
	machines map[string]*Machine
	routes   []*Route
	interval time.Duration
}

type v1Recorder struct {
	mockHealthChecker
	recMu      sync.Mutex
	events     []string
	httpAddr   chan string
	initialErr error
	started    v1ChecksStart
	contexts   []context.Context
}

func (r *v1Recorder) record(event string) {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	r.events = append(r.events, event)
}

func (r *v1Recorder) recorded() []string {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	return append([]string(nil), r.events...)
}

func (r *v1Recorder) Info(msg string, args ...interface{}) {
	r.record("INFO " + fmt.Sprintf(msg, args...))
	if strings.HasPrefix(msg, "HTTP server listening on ") {
		r.httpAddr <- fmt.Sprint(args[0])
	}
}

func (r *v1Recorder) Error(msg string, args ...interface{}) {
	r.record("ERROR " + fmt.Sprintf(msg, args...))
}

func (r *v1Recorder) StartBackgroundChecks(ctx context.Context, machines map[string]*Machine, routes []*Route, interval time.Duration) {
	r.started = v1ChecksStart{machines: machines, routes: routes, interval: interval}
	r.contexts = append(r.contexts, ctx)
	r.record("StartBackgroundChecks")
}

func (r *v1Recorder) WaitForInitialChecks(ctx context.Context) error {
	r.contexts = append(r.contexts, ctx)
	r.record("WaitForInitialChecks")
	return r.initialErr
}

type v1Rig struct {
	*testProxy
	rec *v1Recorder
	cfg *ProxyConfig
}

func newV1Rig(t *testing.T, backend http.Handler) *v1Rig {
	t.Helper()
	tp := newTestProxy(t, backend)
	rec := &v1Recorder{httpAddr: make(chan string, 1)}
	tp.svc.logger = rec
	tp.svc.healthChecker = rec

	rig := &v1Rig{testProxy: tp, rec: rec, cfg: tp.svc.config}
	rig.cfg.Port = "127.0.0.1:0"
	rig.cfg.RoutesByListenPort = map[int]*Route{}
	rig.cfg.RequestHeaderTimeout = v1LongLimit
	rig.cfg.ServerReadTimeout = v1LongLimit
	rig.cfg.ServerWriteTimeout = v1LongLimit
	rig.cfg.ServerIdleTimeout = v1LongLimit
	rig.markHealthy()
	return rig
}

func (r *v1Rig) markHealthy() {
	r.machine.mu.Lock()
	defer r.machine.mu.Unlock()
	r.machine.IsHealthy = true
	r.machine.LastCheck = r.clock.Now()
}

func (r *v1Rig) isHealthy() bool {
	r.machine.mu.RLock()
	defer r.machine.mu.RUnlock()
	return r.machine.IsHealthy
}

func (r *v1Rig) addTCPRoutes(ports ...int) {
	for _, port := range ports {
		number := len(r.cfg.Routes)
		route := &Route{
			Name:        fmt.Sprintf("tcp-%d", 99-number),
			Machine:     r.machine,
			ListenPort:  port,
			Destination: fmt.Sprintf("127.0.0.1:%d", number),
			HealthCheck: fmt.Sprintf("tcp://127.0.0.1:%d", number),
		}
		r.cfg.Routes = append(r.cfg.Routes, route)
		r.cfg.RoutesByListenPort[port] = route
	}
}

func (r *v1Rig) startInBackground(ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() { result <- r.svc.Start(ctx) }()
	return result
}

func (r *v1Rig) serve(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	result := r.startInBackground(ctx)
	t.Cleanup(func() {
		cancel()
		if err := v1Await(t, result, "Start to return"); err != nil {
			t.Errorf("Start returned %v on a cancelled context, want nil", err)
		}
	})
	return v1Await(t, r.rec.httpAddr, "the HTTP server")
}

func (r *v1Rig) monitorStarted(t *testing.T) <-chan struct{} {
	t.Helper()
	started := make(chan struct{})
	go func() {
		r.clock.BlockUntil(1)
		close(started)
	}()
	t.Cleanup(func() { r.clock.After(0) })
	return started
}

func (r *v1Rig) requireOneListeningLinePerTCPRoute(t *testing.T) {
	t.Helper()
	lines := strings.Join(r.rec.recorded(), "\n") + "\n"
	if got := strings.Count(lines, "INFO Listening on "); got != len(r.cfg.RoutesByListenPort) {
		t.Errorf("%d TCP servers started, want %d:\n%s", got, len(r.cfg.RoutesByListenPort), lines)
	}
	for port, route := range r.cfg.RoutesByListenPort {
		want := fmt.Sprintf(":%d for machine %s -> %s\n", port, testMachineName, route.Destination)
		if strings.Count(lines, want) != 1 {
			t.Errorf("want one TCP server on port %d for %s:\n%s", port, route.Destination, lines)
		}
	}
}

func v1Context(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), v1Deadline)
	t.Cleanup(cancel)
	return ctx
}

func v1Await[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(v1Deadline):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func v1Listen(t *testing.T, addr string) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func v1HeldPort(t *testing.T) int {
	t.Helper()
	listener := v1Listen(t, ":0")
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().(*net.TCPAddr).Port
}

func v1FreePorts(t *testing.T, count int) []int {
	t.Helper()
	ports := make([]int, 0, count)
	for len(ports) < count {
		listener := v1Listen(t, ":0")
		defer listener.Close()
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

func v1Loopback(port int) string {
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func v1RequirePortsFree(t *testing.T, ports []int) {
	t.Helper()
	for _, port := range ports {
		listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			t.Errorf("port %d is still bound after Start returned: %v", port, err)
			continue
		}
		listener.Close()
	}
}

type v1WantError struct {
	prefix string
	cause  error
}

func (want v1WantError) check(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, want.cause) {
		t.Fatalf("Start returned %v, want an error that wraps %v", err, want.cause)
	}
	if text := want.prefix + errors.Unwrap(err).Error(); err.Error() != text {
		t.Errorf("Start returned %q, want %q", err, text)
	}
}

func v1Exchange(addr, request string) (string, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(v1Deadline))
	go io.WriteString(conn, request)
	response, err := io.ReadAll(conn)
	return string(response), err
}

func v1StatusLine(response string) string {
	line, _, _ := strings.Cut(response, "\r\n")
	return line
}

func v1ListeningSocketPort(fd int) int {
	accepting, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if err != nil || accepting == 0 {
		return 0
	}
	addr, err := syscall.Getsockname(fd)
	if err != nil {
		return 0
	}
	switch addr := addr.(type) {
	case *syscall.SockaddrInet4:
		return addr.Port
	case *syscall.SockaddrInet6:
		return addr.Port
	}
	return 0
}

func v1BreakListener(t *testing.T, port int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || v1ListeningSocketPort(fd) != port {
			continue
		}
		if err := syscall.Shutdown(fd, syscall.SHUT_RDWR); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("no listening socket on port %d", port)
}

func TestChar_V1_Start_FailedInitialChecksStopEverythingElse(t *testing.T) {
	rig := newV1Rig(t, nil)
	rig.cfg.Port = v1Loopback(v1HeldPort(t))
	rig.addTCPRoutes(v1HeldPort(t))
	rig.rec.initialErr = errors.New("no machine answered")

	err := rig.svc.Start(v1Context(t))

	v1WantError{"initial health checks failed: ", rig.rec.initialErr}.check(t, err)
	want := []string{
		"StartBackgroundChecks",
		"INFO Waiting for initial health checks to complete...",
		"WaitForInitialChecks",
	}
	if got := rig.rec.recorded(); !reflect.DeepEqual(got, want) {
		t.Errorf("events = %q, want %q", got, want)
	}
	select {
	case <-rig.monitorStarted(t):
		t.Error("the inactivity monitor runs although the initial checks failed")
	case <-time.After(v1ShortLimit):
	}
}

func TestChar_V1_Start_StepsInOrderUntilCancelled(t *testing.T) {
	rig := newV1Rig(t, nil)
	ports := v1FreePorts(t, 2)
	rig.addTCPRoutes(ports...)
	ctx, cancel := context.WithCancel(v1Context(t))
	defer cancel()

	result := rig.startInBackground(ctx)
	addr := v1Await(t, rig.rec.httpAddr, "the HTTP server")
	cancel()
	if err := v1Await(t, result, "Start to return"); err != nil {
		t.Errorf("Start returned %v on a cancelled context, want nil", err)
	}

	v1RequirePortsFree(t, ports)
	v1Listen(t, addr).Close()
	rig.requireOneListeningLinePerTCPRoute(t)
	want := []string{
		"StartBackgroundChecks",
		"INFO Waiting for initial health checks to complete...",
		"WaitForInitialChecks",
		"INFO Initial health checks completed, starting HTTP server",
		"INFO Configured route: server.local -> server (http://127.0.0.1:19999)",
		"INFO Configured route: tcp-98 -> server (127.0.0.1:1)",
		"INFO Configured route: tcp-97 -> server (127.0.0.1:2)",
	}
	if got := rig.rec.recorded()[:len(want)]; !reflect.DeepEqual(got, want) {
		t.Errorf("events = %q, want %q", got, want)
	}
}

func TestChar_V1_Start_HealthChecksGetTheCallersContextAndTheConfig(t *testing.T) {
	rig := newV1Rig(t, nil)
	rig.cfg.Port = v1Loopback(v1HeldPort(t))
	rig.cfg.HealthCheckInterval = 42 * time.Second
	ctx := v1Context(t)

	if err := rig.svc.Start(ctx); err == nil {
		t.Fatal("Start returned nil although the HTTP port is taken")
	}

	want := v1ChecksStart{machines: rig.cfg.Machines, routes: rig.cfg.Routes, interval: 42 * time.Second}
	if got := rig.rec.started; !reflect.DeepEqual(got, want) {
		t.Errorf("StartBackgroundChecks got %+v, want %+v", got, want)
	}
	for _, got := range rig.rec.contexts {
		if got != ctx {
			t.Errorf("a health check call got %v, want the context of the caller", got)
		}
	}
}

func TestChar_V1_Start_InactivityMonitorOutlivesAFailedStart(t *testing.T) {
	rig := newV1Rig(t, nil)
	rig.cfg.Port = v1Loopback(v1HeldPort(t))
	rig.machine.Config.InactivityThreshold = time.Minute

	if err := rig.svc.Start(v1Context(t)); err == nil {
		t.Fatal("Start returned nil although the HTTP port is taken")
	}

	v1Await(t, rig.monitorStarted(t), "the inactivity monitor")
	for round := 1; round <= 2; round++ {
		rig.markHealthy()
		rig.clock.Advance(2 * time.Minute)
		waitFor(t, v1Deadline, fmt.Sprintf("idle shutdown %d", round), func() bool {
			return rig.ssh.calls() == round && !rig.isHealthy()
		})
	}
}

func TestChar_V1_Start_TakenHTTPPortReleasesTheTCPPorts(t *testing.T) {
	rig := newV1Rig(t, nil)
	rig.cfg.Port = v1Loopback(v1HeldPort(t))
	ports := v1FreePorts(t, 16)
	rig.addTCPRoutes(ports...)
	ctx := v1Context(t)
	goroutines := runtime.NumGoroutine()

	err := rig.svc.Start(ctx)
	v1RequirePortsFree(t, ports)

	v1WantError{"could not listen on " + rig.cfg.Port + ": ", syscall.EADDRINUSE}.check(t, err)
	waitFor(t, v1Deadline/2, "the TCP servers to end", func() bool {
		return runtime.NumGoroutine() < goroutines+len(ports)
	})
}

func TestChar_V1_Start_TakenTCPPortStopsBeforeTheHTTPServer(t *testing.T) {
	rig := newV1Rig(t, nil)
	rig.cfg.Port = v1Loopback(v1HeldPort(t))
	ports := v1FreePorts(t, 16)
	taken, takenLater := v1HeldPort(t), v1HeldPort(t)
	rig.addTCPRoutes(ports...)
	rig.addTCPRoutes(taken, takenLater)

	err := rig.svc.Start(v1Context(t))
	v1RequirePortsFree(t, ports)

	prefix := fmt.Sprintf("could not listen on port %d for machine %s: ", taken, testMachineName)
	v1WantError{prefix, syscall.EADDRINUSE}.check(t, err)
}

func TestChar_V1_Start_MissingCertificateWindsDownTheTCPServers(t *testing.T) {
	rig := newV1Rig(t, nil)
	rig.cfg.SSLCertificate = filepath.Join(t.TempDir(), "absent.pem")
	rig.cfg.SSLCertificateKey = filepath.Join(t.TempDir(), "absent.key")
	ports := v1FreePorts(t, 3)
	rig.addTCPRoutes(ports...)
	ctx := v1Context(t)

	err := rig.svc.Start(ctx)

	v1RequirePortsFree(t, ports)
	v1WantError{"failed to load SSL certificate: ", os.ErrNotExist}.check(t, err)
	if ctx.Err() != nil {
		t.Error("the TCP servers ran on until the caller cancelled the context")
	}
	rig.requireOneListeningLinePerTCPRoute(t)
}

type v1ParkedBackend struct {
	entered chan struct{}
	release chan struct{}
}

func (b v1ParkedBackend) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	close(b.entered)
	<-b.release
	io.WriteString(w, "drained")
}

func TestChar_V1_Start_BrokenTCPServerWaitsForTheHTTPDrain(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("breaks a listening socket through /proc/self/fd")
	}
	backend := v1ParkedBackend{entered: make(chan struct{}), release: make(chan struct{})}
	rig := newV1Rig(t, backend)
	releaseOnce := sync.OnceFunc(func() { close(backend.release) })
	t.Cleanup(releaseOnce)
	ports := v1FreePorts(t, 2)
	rig.addTCPRoutes(ports...)

	result := rig.startInBackground(v1Context(t))
	addr := v1Await(t, rig.rec.httpAddr, "the HTTP server")
	response := v1GetInBackground(addr)
	v1Await(t, backend.entered, "the request to reach the backend")
	v1BreakListener(t, ports[0])
	v1RequireNoReturnDuringDrain(t, addr, result)

	releaseOnce()
	if got := v1Await(t, response, "the response"); !strings.HasSuffix(got, "drained") {
		t.Errorf("response = %q, want the whole body", got)
	}
	err := v1Await(t, result, "Start to return")
	v1RequirePortsFree(t, ports)
	if !errors.Is(err, syscall.EINVAL) || !strings.Contains(err.Error(), fmt.Sprintf(":%d failed: ", ports[0])) {
		t.Errorf("Start returned %v, want the accept error of port %d", err, ports[0])
	}
}

func v1GetInBackground(addr string) <-chan string {
	response := make(chan string, 1)
	go func() {
		got, err := v1Exchange(addr, "GET / HTTP/1.1\r\nHost: server.local\r\nConnection: close\r\n\r\n")
		if err != nil {
			got = err.Error()
		}
		response <- got
	}()
	return response
}

func v1RequireNoReturnDuringDrain(t *testing.T, addr string, result <-chan error) {
	t.Helper()
	waitFor(t, v1Deadline, "the HTTP server to stop accepting", func() bool {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return true
		}
		conn.Close()
		return false
	})
	select {
	case err := <-result:
		t.Fatalf("Start returned %v while a request was still in flight", err)
	case <-time.After(v1ShortLimit):
	}
}

func TestChar_V1_Start_ServerDropsSlowAndIdleClients(t *testing.T) {
	const halfHeader = "GET / HTTP/1.1\r\nHost: nowhere.test"
	tests := []struct {
		name                string
		limit               func(cfg *ProxyConfig)
		request, wantStatus string
	}{
		{"half a header, RequestHeaderTimeout", func(cfg *ProxyConfig) {
			cfg.RequestHeaderTimeout = v1ShortLimit
		}, halfHeader, ""},
		{"half a header, ServerReadTimeout without RequestHeaderTimeout", func(cfg *ProxyConfig) {
			cfg.RequestHeaderTimeout, cfg.ServerReadTimeout = 0, v1ShortLimit
		}, halfHeader, ""},
		{"kept-alive connection, ServerIdleTimeout", func(cfg *ProxyConfig) {
			cfg.ServerIdleTimeout = v1ShortLimit
		}, halfHeader + "\r\n\r\n", "HTTP/1.1 404 Not Found"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rig := newV1Rig(t, nil)
			tc.limit(rig.cfg)

			response, err := v1Exchange(rig.serve(t), tc.request)

			if err != nil || v1StatusLine(response) != tc.wantStatus {
				t.Errorf("got %q and error %v, want status %q and a closed connection", response, err, tc.wantStatus)
			}
		})
	}
}

func TestChar_V1_Start_WriteTimeoutCutsALongStream(t *testing.T) {
	rig := newV1Rig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pace := time.NewTicker(5 * time.Millisecond)
		defer pace.Stop()
		for r.Context().Err() == nil {
			io.WriteString(w, "tick\n")
			w.(http.Flusher).Flush()
			<-pace.C
		}
	}))
	rig.cfg.ServerWriteTimeout = v1ShortLimit

	response, err := v1Exchange(rig.serve(t), "GET / HTTP/1.1\r\nHost: server.local\r\n\r\n")

	if err != nil {
		t.Errorf("the endless stream was not cut: %v", err)
	}
	if strings.HasSuffix(response, "0\r\n\r\n") {
		t.Errorf("the stream ended cleanly, want it cut: %q", response)
	}
}

func TestChar_V1_Start_HeaderSizeLimit(t *testing.T) {
	tests := []struct {
		name       string
		padding    int
		wantStatus string
	}{
		{"just under 1 MB", 1<<20 - 4096, "HTTP/1.1 404 Not Found"},
		{"over 1 MB", 1<<20 + 64<<10, "HTTP/1.1 431 Request Header Fields Too Large"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := "GET / HTTP/1.1\r\nHost: nowhere.test\r\nConnection: close\r\nX-Padding: " +
				strings.Repeat("a", tc.padding) + "\r\n\r\n"

			response, err := v1Exchange(newV1Rig(t, nil).serve(t), request)

			if v1StatusLine(response) != tc.wantStatus {
				t.Errorf("got %q and error %v, want status %q", response, err, tc.wantStatus)
			}
		})
	}
}

func TestChar_V1_Start_RedirectsAPathThatIsNotClean(t *testing.T) {
	addr := newV1Rig(t, nil).serve(t)

	response, err := v1Exchange(addr, "POST /a//b HTTP/1.1\r\nHost: nowhere.test\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")

	if !strings.HasPrefix(response, "HTTP/1.1 30") || !strings.Contains(response, "\r\nLocation: /a/b\r\n") {
		t.Errorf("got %q and error %v, want a redirect to /a/b", response, err)
	}
}
