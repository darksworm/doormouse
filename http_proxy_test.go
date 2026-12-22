package main

import (
	"fmt"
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
