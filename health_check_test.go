package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHealthCheck_TCPCheckClosesItsConnection(t *testing.T) {
	accepted := make(chan net.Conn, 1)
	address := t1AcceptInto(t, accepted)
	checker := NewEndpointHealthChecker(noopLogger{}, RealClock{})

	if !checker.Check(context.Background(), "tcp://"+address, "", "test") {
		t.Fatal("the check of a listening port failed")
	}

	conn := t1Receive(t, accepted, "the connection of the check")
	defer conn.Close()
	t1Check(t, t1ReadEnd(conn))
}

func TestHealthCheck_HTTPCheckLeavesNoConnectionOpenOnTheMachine(t *testing.T) {
	connections := &backendConnections{open: map[net.Conn]bool{}}
	machine := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	machine.Config.ConnState = connections.track
	machine.Start()
	t.Cleanup(machine.Close)
	checker := NewEndpointHealthChecker(noopLogger{}, RealClock{})

	if !checker.Check(context.Background(), machine.URL, "", "test") {
		t.Fatal("the check of a healthy endpoint failed")
	}

	waitFor(t, 5*time.Second, "the connection of the check to close", func() bool {
		return connections.count() == 0
	})
}
