package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type backendConnections struct {
	mu   sync.Mutex
	open map[net.Conn]bool
}

func (c *backendConnections) track(conn net.Conn, state http.ConnState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch state {
	case http.StateNew:
		c.open[conn] = true
	case http.StateClosed, http.StateHijacked:
		delete(c.open, conn)
	}
}

func (c *backendConnections) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.open)
}

func TestProxyRequest_FinishedRequestsLeaveNoIdleBackendConnections(t *testing.T) {
	connections := &backendConnections{open: map[net.Conn]bool{}}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	backend.Config.ConnState = connections.track
	backend.Start()
	t.Cleanup(backend.Close)
	rig := p1NewRig(t, nil)
	rig.route.Destination = backend.URL

	for range 50 {
		p1MustAnswer(t, rig.proxy(httptest.NewRequest("GET", "/", nil)), p1Answer{http.StatusOK, "ok"})
	}

	waitFor(t, 5*time.Second, "every backend connection to close", func() bool {
		return connections.count() == 0
	})
}

func TestBackendTransport_GivesUpOnABackendThatNeverFinishesTheTLSHandshake(t *testing.T) {
	transport := newTestProxy(t, nil).svc.newBackendTransport()
	transport.TLSHandshakeTimeout /= 100
	silent := sshHostThat(t, func(net.Conn) {})
	ctx, cancel := context.WithTimeout(context.Background(), t1Patience)
	defer cancel()
	request := httptest.NewRequest("GET", "https://"+silent, nil).WithContext(ctx)

	response, err := transport.RoundTrip(request)

	if err == nil {
		response.Body.Close()
		t.Fatal("a silent backend answered")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the handshake has no limit, it only ended with the request: %v", err)
	}
}

func TestBackendTransport_SpeaksHTTP2ToAnHTTPSBackendThatOffersIt(t *testing.T) {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Proto)
	}))
	backend.EnableHTTP2 = true
	backend.StartTLS()
	t.Cleanup(backend.Close)
	transport := newTestProxy(t, nil).svc.newBackendTransport()
	defer transport.CloseIdleConnections()
	trusted := x509.NewCertPool()
	trusted.AddCert(backend.Certificate())
	transport.TLSClientConfig = &tls.Config{RootCAs: trusted}

	response, err := transport.RoundTrip(httptest.NewRequest("GET", backend.URL, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if got, err := io.ReadAll(response.Body); err != nil || string(got) != "HTTP/2.0" {
		t.Errorf("the backend saw protocol %q (%v), want HTTP/2.0", got, err)
	}
}

type http2Rig struct {
	*p1Rig
	transport   *http.Transport
	connections *backendConnections
}

func newHTTP2Rig(t *testing.T, handler http.HandlerFunc) *http2Rig {
	t.Helper()
	rig := &http2Rig{p1Rig: p1NewRig(t, nil), connections: &backendConnections{open: map[net.Conn]bool{}}}
	rig.backend = httptest.NewUnstartedServer(handler)
	rig.backend.EnableHTTP2 = true
	rig.backend.Config.ConnState = rig.connections.track
	rig.backend.StartTLS()
	t.Cleanup(rig.backend.Close)
	rig.route.Destination = rig.backend.URL
	trusted := x509.NewCertPool()
	trusted.AddCert(rig.backend.Certificate())
	rig.transport = rig.svc.newBackendTransport()
	rig.transport.TLSClientConfig = &tls.Config{RootCAs: trusted}
	return rig
}

func (rig *http2Rig) forward(w http.ResponseWriter, r *http.Request) {
	target, err := url.Parse(rig.route.Destination)
	if err != nil {
		panic(err)
	}
	rig.svc.forward(w, r, rig.route, target, rig.transport.Clone())
}

func (rig *http2Rig) mustCloseEveryConnection(t *testing.T) {
	t.Helper()
	waitFor(t, 5*time.Second, "every backend connection to close", func() bool {
		return rig.connections.count() == 0
	})
}

func TestForward_ClientThatGivesUpOnASilentBackendLeavesNoHTTP2Connection(t *testing.T) {
	arrived := make(chan struct{})
	rig := newHTTP2Rig(t, func(_ http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	})

	for range 20 {
		ctx, giveUp := context.WithCancel(context.Background())
		go func() {
			<-arrived
			giveUp()
		}()
		rig.forward(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(ctx))
	}

	rig.mustCloseEveryConnection(t)
}

func TestForward_ClientThatGivesUpBeforeItsRequestIsSentLeavesNoHTTP2Connection(t *testing.T) {
	rig := newHTTP2Rig(t, func(http.ResponseWriter, *http.Request) {})

	ctx, giveUp := context.WithCancel(context.Background())
	gone := make(chan struct{})
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			giveUp()
			<-gone
		},
	})

	rig.forward(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(ctx))
	close(gone)

	rig.mustCloseEveryConnection(t)
}

func TestForward_BackendGetsOnlyTheClientHeadersAndTheForwardedAddress(t *testing.T) {
	seen := make(chan http.Header, 1)
	record := func(_ http.ResponseWriter, r *http.Request) { seen <- r.Header }
	overHTTP1, overHTTP2 := p1NewRig(t, record), newHTTP2Rig(t, record)
	want := http.Header{"X-Client": {"kept"}, "User-Agent": {"client/1"}, "X-Forwarded-For": {"192.0.2.1"}}

	for protocol, forward := range map[string]func(http.ResponseWriter, *http.Request){
		"HTTP/1": func(w http.ResponseWriter, r *http.Request) { overHTTP1.svc.proxyRequest(w, r, overHTTP1.route) },
		"HTTP/2": overHTTP2.forward,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
		r.Header.Set("X-Client", "kept")
		r.Header.Set("User-Agent", "client/1")
		w := httptest.NewRecorder()

		forward(w, r)

		if len(seen) == 0 {
			t.Fatalf("the %s backend got no request, the client got status %d", protocol, w.Code)
		}
		if got := <-seen; !reflect.DeepEqual(got, want) {
			t.Errorf("the %s backend got headers %v, want %v", protocol, got, want)
		}
	}
}

func (rig *http2Rig) shortenIdleTimeout() (longerThanIdle time.Duration) {
	rig.transport.IdleConnTimeout = 50 * time.Millisecond
	return 4 * rig.transport.IdleConnTimeout
}

func (rig *http2Rig) serveForward(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(rig.forward))
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func TestForward_HTTP2StreamSurvivesAPauseLongerThanTheIdleTimeout(t *testing.T) {
	resume := make(chan struct{})
	rig := newHTTP2Rig(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s first\n", r.Proto)
		w.(http.Flusher).Flush()
		select {
		case <-resume:
			fmt.Fprint(w, "last\n")
		case <-r.Context().Done():
		}
	})
	pause := rig.shortenIdleTimeout()

	resp := p1Send(t, rig.serveForward(t), "").mustReadHead(t, http.StatusOK)
	p1MustRead(t, resp.Body, "HTTP/2.0 first\n")
	time.Sleep(pause)
	close(resume)
	p1MustRead(t, resp.Body, "last\n")

	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 {
		t.Errorf("after the last chunk the client got %q (%v), want a clean end", rest, err)
	}
	rig.mustCloseEveryConnection(t)
}

func (rig *http2Rig) trustBackendInWholeProcess(t *testing.T) {
	t.Helper()
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	replaceSystemRootsOnce.Do(func() { x509.SetFallbackRoots(rig.transport.TLSClientConfig.RootCAs) })
}

var replaceSystemRootsOnce sync.Once

func TestForward_WebSocketToAnHTTP2BackendSurvivesAPauseLongerThanTheIdleTimeout(t *testing.T) {
	const pause = 1500 * time.Millisecond
	rig := newHTTP2Rig(t, p1EchoAfterUpgrade)
	if idle := rig.transport.IdleConnTimeout; pause <= idle {
		t.Fatalf("the pause of %v must be longer than the idle timeout of %v", pause, idle)
	}
	rig.trustBackendInWholeProcess(t)

	client := p1Send(t, rig.serve(t, 0), "Connection: Upgrade\r\nUpgrade: websocket\r\n")
	client.mustReadHead(t, http.StatusSwitchingProtocols)
	client.mustEcho(t, "early\n")
	time.Sleep(pause)
	client.mustEcho(t, "late\n")

	rig.mustHold(t, 1, rig.clock.Now())
	client.Close()
	rig.mustReleaseTheMachine(t)
}

type slowResponseWriter struct {
	*httptest.ResponseRecorder
	beforeWrite func()
}

func (w slowResponseWriter) Write(p []byte) (int, error) {
	w.beforeWrite()
	return w.ResponseRecorder.Write(p)
}

func TestForward_SlowClientGetsTheWholeHTTP2AnswerAfterItsConnectionClosed(t *testing.T) {
	answer := strings.Repeat("x", p1Megabyte)
	rig := newHTTP2Rig(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, answer) })
	rig.shortenIdleTimeout()
	w := httptest.NewRecorder()

	rig.forward(slowResponseWriter{w, func() { rig.mustCloseEveryConnection(t) }},
		httptest.NewRequest("GET", "/", nil))

	if w.Code != http.StatusOK || w.Body.String() != answer {
		t.Errorf("client got status %d and %d bytes, want 200 and %d", w.Code, w.Body.Len(), len(answer))
	}
}
