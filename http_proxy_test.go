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
	silent := t1AcceptInto(t, make(chan net.Conn, 1))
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
