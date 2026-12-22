package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	p1Deadline  = 20 * time.Second
	p1RouteName = "p1-route"
	p1Megabyte  = 1024 * 1024
)

type p1Logger struct {
	mu    sync.Mutex
	lines []string
}

func (l *p1Logger) record(level, line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, level+" "+line)
}

func (l *p1Logger) Info(msg string, args ...interface{}) { l.record("INFO", fmt.Sprintf(msg, args...)) }

func (l *p1Logger) Error(msg string, args ...interface{}) {
	l.record("ERROR", fmt.Sprintf(msg, args...))
}

func (l *p1Logger) recorded() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

func (l *p1Logger) hasLine(prefix, fragment string) bool {
	return slices.ContainsFunc(l.recorded(), func(line string) bool {
		return strings.HasPrefix(line, prefix) && strings.Contains(line, fragment)
	})
}

type p1Rig struct {
	*testProxy
	logger *p1Logger
}

func p1NewRig(t *testing.T, backend http.HandlerFunc) *p1Rig {
	t.Helper()
	rig := &p1Rig{testProxy: newTestProxy(t, backend), logger: &p1Logger{}}
	rig.svc.logger = rig.logger
	rig.route.Name = p1RouteName
	rig.machine.mu.Lock()
	defer rig.machine.mu.Unlock()
	rig.machine.IsHealthy = true
	rig.machine.LastCheck = rig.clock.Now()
	return rig
}

func (rig *p1Rig) backendHost() string {
	return strings.TrimPrefix(rig.backend.URL, "http://")
}

func (rig *p1Rig) lastActivity() time.Time {
	rig.machine.mu.RLock()
	defer rig.machine.mu.RUnlock()
	return rig.machine.LastActivity
}

func (rig *p1Rig) proxy(r *http.Request) *httptest.ResponseRecorder {
	ctx, cancel := context.WithTimeout(r.Context(), p1Deadline)
	defer cancel()
	r.Host = testHostname
	w := httptest.NewRecorder()
	rig.svc.proxyRequest(w, r.WithContext(ctx), rig.route)
	return w
}

func (rig *p1Rig) serve(t *testing.T, writeTimeout time.Duration) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(rig.svc.handleRequest))
	server.Config.WriteTimeout = writeTimeout
	server.Start()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func (rig *p1Rig) mustHold(t *testing.T, connections int, lastActivity time.Time) {
	t.Helper()
	if got := rig.machine.openConnections(); got != connections {
		t.Errorf("open connections = %d, want %d", got, connections)
	}
	if got := rig.lastActivity(); !got.Equal(lastActivity) {
		t.Errorf("LastActivity = %v, want %v", got, lastActivity)
	}
}

func (rig *p1Rig) mustReleaseTheMachine(t *testing.T) {
	t.Helper()
	waitFor(t, p1Deadline, "the machine to be released", func() bool {
		return rig.machine.openConnections() == 0
	})
}

func (rig *p1Rig) mustHaveLogged(t *testing.T, want ...string) {
	t.Helper()
	if got := rig.logger.recorded(); !slices.Equal(got, want) {
		t.Errorf("logged:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

type p1Answer struct {
	status int
	body   string
}

func p1MustAnswer(t *testing.T, w *httptest.ResponseRecorder, want p1Answer) {
	t.Helper()
	if got := (p1Answer{w.Code, w.Body.String()}); got != want {
		t.Errorf("client got %+v, want %+v", got, want)
	}
}

func p1Await(t *testing.T, event <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(p1Deadline):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

type p1Client struct {
	net.Conn
	reader *bufio.Reader
}

func p1Send(t *testing.T, addr, headers string) *p1Client {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(p1Deadline)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n%s\r\n", testHostname, headers); err != nil {
		t.Fatalf("send request: %v", err)
	}
	return &p1Client{Conn: conn, reader: bufio.NewReader(conn)}
}

func (c *p1Client) mustReadHead(t *testing.T, status int) *http.Response {
	t.Helper()
	resp, err := http.ReadResponse(c.reader, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d", resp.StatusCode, status)
	}
	return resp
}

func p1MustRead(t *testing.T, r io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if n, err := io.ReadFull(r, got); err != nil || string(got) != want {
		t.Fatalf("read %q (%v), want %q", got[:n], err, want)
	}
}

func TestChar_P1_UnparsableDestinationAnswers500(t *testing.T) {
	rig := p1NewRig(t, func(http.ResponseWriter, *http.Request) {})
	rig.route.Destination = "http://[::1"
	_, parseErr := url.Parse(rig.route.Destination)
	rig.clock.Advance(time.Hour)

	w := rig.proxy(httptest.NewRequest("GET", "/", nil))

	p1MustAnswer(t, w, p1Answer{http.StatusInternalServerError, "Internal server error\n"})
	rig.mustHaveLogged(t, fmt.Sprintf("ERROR Invalid target URL http://[::1: %v", parseErr))
	rig.mustHold(t, 0, rig.clock.Now())
}

var p1Uploads = []struct {
	name     string
	size     int
	declared int64
	extraLog []string
}{
	{"exactly 1 MB", p1Megabyte, p1Megabyte, nil},
	{"1 MB and 1 byte", p1Megabyte + 1, p1Megabyte + 1,
		[]string{"INFO Large upload detected (1048577 bytes) for POST /base/upload"}},
	{"over 1 MB of unknown length", p1Megabyte + 1, -1, nil},
}

func TestChar_P1_UploadsAreForwardedAndLogged(t *testing.T) {
	for _, tc := range p1Uploads {
		t.Run(tc.name, func(t *testing.T) {
			rig := p1NewRig(t, func(w http.ResponseWriter, r *http.Request) {
				received, _ := io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusCreated)
				fmt.Fprintf(w, "%s %s %d", r.Method, r.URL, received)
			})
			rig.route.Destination = rig.backend.URL + "/base"
			r := httptest.NewRequest("POST", "/upload?part=2", strings.NewReader(strings.Repeat("x", tc.size)))
			r.ContentLength = tc.declared
			r.Header.Set("Content-Type", "application/x-p1")

			w := rig.proxy(r)

			answer := fmt.Sprintf("POST /base/upload?part=2 %d", tc.size)
			p1MustAnswer(t, w, p1Answer{http.StatusCreated, answer})
			want := []string{fmt.Sprintf(
				"INFO Proxying POST /base/upload to %s/base (Host: %s, Content-Length: %d, Content-Type: application/x-p1)",
				rig.backend.URL, rig.backendHost(), tc.declared)}
			want = append(want, tc.extraLog...)
			want = append(want, fmt.Sprintf("INFO Response from p1-route: status=201, content-length=%d", len(answer)))
			rig.mustHaveLogged(t, want...)
		})
	}
}

func TestChar_P1_PreservedHostIsForwardedAndLogged(t *testing.T) {
	rig := p1NewRig(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Host) })
	rig.route.PreserveHost = true

	w := rig.proxy(httptest.NewRequest("GET", "/page", nil))

	p1MustAnswer(t, w, p1Answer{http.StatusOK, testHostname})
	rig.mustHaveLogged(t,
		fmt.Sprintf("INFO Proxying GET /page to %s (Host: server.local, Content-Length: 0, Content-Type: )", rig.backend.URL),
		"INFO Response from p1-route: status=200, content-length=12")
}

func TestChar_P1_BackendDownAnswers502(t *testing.T) {
	rig := p1NewRig(t, func(http.ResponseWriter, *http.Request) {})
	rig.backend.Close()

	w := rig.proxy(httptest.NewRequest("GET", "/", nil))

	p1MustAnswer(t, w, p1Answer{http.StatusBadGateway, "Bad Gateway\n"})
	if !rig.logger.hasLine("ERROR Proxy error for server (server.local): ", "dial tcp "+rig.backendHost()) {
		t.Errorf("no proxy error line in:\n%s", strings.Join(rig.logger.recorded(), "\n"))
	}
	if got := len(rig.logger.recorded()); got != 2 {
		t.Errorf("logged %d lines, want the request and the error only", got)
	}
}

func TestChar_P1_SlowResponseHeadersAnswer502(t *testing.T) {
	release := make(chan struct{})
	rig := p1NewRig(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	rig.svc.config.ResponseHeaderTimeout = 50 * time.Millisecond

	w := rig.proxy(httptest.NewRequest("GET", "/", nil))

	p1MustAnswer(t, w, p1Answer{http.StatusBadGateway, "Bad Gateway\n"})
	if !rig.logger.hasLine("ERROR Proxy error for server (server.local): ", "timeout awaiting response headers") {
		t.Errorf("no timeout line in:\n%s", strings.Join(rig.logger.recorded(), "\n"))
	}
}

func TestChar_P1_WriteTimeoutBelowResponseHeaderTimeoutClosesTheConnectionWithoutA502(t *testing.T) {
	release := make(chan struct{})
	rig := p1NewRig(t, func(http.ResponseWriter, *http.Request) { <-release })
	rig.svc.config.ResponseHeaderTimeout = 500 * time.Millisecond
	addr := rig.serve(t, 50*time.Millisecond)
	t.Cleanup(func() { close(release) })

	got, err := io.ReadAll(p1Send(t, addr, "").reader)

	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the proxy kept the connection open")
	}
	if len(got) != 0 {
		t.Errorf("client got %q, want a closed connection and no response", got)
	}
	if !rig.logger.hasLine("ERROR Proxy error for server (server.local): ", "timeout awaiting response headers") {
		t.Errorf("no timeout line in:\n%s", strings.Join(rig.logger.recorded(), "\n"))
	}
}

func TestChar_P1_StreamedChunksReachTheClientAsTheyAreSent(t *testing.T) {
	firstRead := make(chan struct{})
	rig := p1NewRig(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-firstRead:
			fmt.Fprint(w, "data: last\n\n")
		case <-r.Context().Done():
		}
	})

	resp := p1Send(t, rig.serve(t, 0), "").mustReadHead(t, http.StatusOK)
	p1MustRead(t, resp.Body, "data: first\n\n")
	close(firstRead)
	p1MustRead(t, resp.Body, "data: last\n\n")

	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 {
		t.Errorf("after the last chunk the client got %q (%v), want a clean end", rest, err)
	}
	if !rig.logger.hasLine("INFO Response from p1-route: status=200, content-length=-1", "") {
		t.Errorf("no response line in:\n%s", strings.Join(rig.logger.recorded(), "\n"))
	}
}

func TestChar_P1_WriteTimeoutEndsAStreamThatIsStillRunning(t *testing.T) {
	rig := p1NewRig(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for r.Context().Err() == nil {
			fmt.Fprint(w, "data: tick\n\n")
			w.(http.Flusher).Flush()
		}
	})

	client := p1Send(t, rig.serve(t, 50*time.Millisecond), "")

	if _, err := io.Copy(io.Discard, client.reader); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the stream outlived the write timeout")
	}
	rig.mustReleaseTheMachine(t)
}

func TestChar_P1_BackendAbortCutsTheResponseAndReleasesTheMachine(t *testing.T) {
	rig := p1NewRig(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})

	resp := p1Send(t, rig.serve(t, 0), "").mustReadHead(t, http.StatusOK)
	p1MustRead(t, resp.Body, "data: first\n\n")

	if rest, err := io.ReadAll(resp.Body); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("after the abort the client got %q (%v), want an unexpected EOF", rest, err)
	}
	rig.mustReleaseTheMachine(t)
}

func p1EchoAfterUpgrade(w http.ResponseWriter, r *http.Request) {
	conn, buffered, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n",
		r.Header.Get("Upgrade"))
	io.Copy(conn, buffered)
}

func (c *p1Client) mustEcho(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(c, line); err != nil {
		t.Fatalf("write to the upgraded connection: %v", err)
	}
	p1MustRead(t, c.reader, line)
}

func TestChar_P1_UpgradedConnectionOutlivesTheWriteTimeout(t *testing.T) {
	const writeTimeout = 50 * time.Millisecond
	rig := p1NewRig(t, p1EchoAfterUpgrade)

	client := p1Send(t, rig.serve(t, writeTimeout), "Connection: Upgrade\r\nUpgrade: p1-echo\r\n")
	resp := client.mustReadHead(t, http.StatusSwitchingProtocols)
	if got := resp.Header.Get("Upgrade"); got != "p1-echo" {
		t.Errorf("Upgrade header = %q, want p1-echo", got)
	}
	upgraded := time.Now()
	client.mustEcho(t, "early\n")
	waitFor(t, p1Deadline, "10 write timeouts to pass", func() bool {
		return time.Since(upgraded) > 10*writeTimeout
	})
	client.mustEcho(t, "late\n")

	rig.mustHold(t, 1, rig.clock.Now())
	if !rig.logger.hasLine("INFO Response from p1-route: status=101, ", "") {
		t.Errorf("no response line in:\n%s", strings.Join(rig.logger.recorded(), "\n"))
	}
	client.Close()
	rig.mustReleaseTheMachine(t)
}

func TestChar_P1_CompressionIsLeftToTheClientAndTheBackend(t *testing.T) {
	const body = "bytes the proxy must not decode"
	seen := make(chan []string, 1)
	rig := p1NewRig(t, func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Values("Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		fmt.Fprint(w, body)
	})

	w := rig.proxy(httptest.NewRequest("GET", "/", nil))

	if got := <-seen; len(got) != 0 {
		t.Errorf("backend saw Accept-Encoding %q, the client sent none", got)
	}
	p1MustAnswer(t, w, p1Answer{http.StatusOK, body})
	if got := w.Header().Get("Content-Encoding"); got != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", got)
	}
}

func TestChar_P1_ForwardedForGainsTheConnectingAddress(t *testing.T) {
	rig := p1NewRig(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Forwarded-For"))
	})
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.10:4711"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")

	p1MustAnswer(t, rig.proxy(r), p1Answer{http.StatusOK, "203.0.113.7, 192.0.2.10"})
}

func TestChar_P1_EachRequestOpensItsOwnBackendConnection(t *testing.T) {
	rig := p1NewRig(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.RemoteAddr) })

	first := rig.proxy(httptest.NewRequest("GET", "/", nil)).Body.String()
	second := rig.proxy(httptest.NewRequest("GET", "/", nil)).Body.String()

	if first == "" || first == second {
		t.Errorf("backend saw the requests come from %q and %q, want 2 connections", first, second)
	}
}

func TestChar_P1_MachineIsHeldAndStampedAtTheStartAndTheEnd(t *testing.T) {
	arrived, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	rig := p1NewRig(t, func(http.ResponseWriter, *http.Request) {
		close(arrived)
		<-release
	})
	releaseBackend := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseBackend)
	rig.clock.Advance(time.Hour)
	start := rig.clock.Now()

	go func() {
		defer close(done)
		rig.proxy(httptest.NewRequest("GET", "/", nil))
	}()
	p1Await(t, arrived, "the request to reach the backend")
	rig.clock.Advance(2 * time.Hour)

	rig.mustHold(t, 1, start)
	releaseBackend()
	p1Await(t, done, "the request to finish")
	rig.mustHold(t, 0, start.Add(2*time.Hour))
}
