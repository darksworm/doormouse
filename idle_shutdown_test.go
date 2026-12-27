package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const idleThreshold = time.Hour

type idleRig struct {
	*testProxy
	t       *testing.T
	checker *EndpointHealthChecker
	up      atomic.Bool
}

func newIdleRig(t *testing.T) *idleRig {
	t.Helper()
	rig := &idleRig{t: t}
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !rig.up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(endpoint.Close)
	rig.testProxy = newTestProxy(t, nil)
	rig.machine.Config.HealthCheck = endpoint.URL
	rig.machine.Config.InactivityThreshold = idleThreshold
	rig.checker = NewEndpointHealthChecker(noopLogger{}, rig.clock)
	return rig
}

func (rig *idleRig) checkHealth(up bool) {
	rig.up.Store(up)
	rig.checker.performCheck(context.Background(), testMachineName, rig.machine, nil)
}

func (rig *idleRig) mustHaveShutDown(times int, when string) {
	rig.t.Helper()
	rig.svc.checkInactiveMachines()
	if got := rig.ssh.calls(); got != times {
		rig.t.Fatalf("%s: %d shutdown(s) sent, want %d", when, got, times)
	}
}

func TestIdleShutdown_MachineSwitchedOnByHandStaysUpForAFullThreshold(t *testing.T) {
	rig := newIdleRig(t)
	rig.clock.Advance(8 * time.Hour)
	rig.checkHealth(false)
	rig.clock.Advance(30 * time.Second)
	rig.checkHealth(true)

	rig.clock.Advance(idleThreshold)
	rig.checkHealth(true)
	rig.mustHaveShutDown(0, "a full threshold after the machine came up")

	rig.clock.Advance(time.Second)
	rig.mustHaveShutDown(1, "just past the threshold")
}

func TestIdleShutdown_MachineThatStaysUpWithoutTrafficIsShutDownAfterTheThreshold(t *testing.T) {
	rig := newIdleRig(t)
	rig.checkHealth(true)

	rig.clock.Advance(idleThreshold)
	rig.checkHealth(true)
	rig.mustHaveShutDown(0, "at the threshold")

	rig.clock.Advance(time.Second)
	rig.checkHealth(true)
	rig.mustHaveShutDown(1, "just past the threshold")
}

func TestIdleShutdown_ShutdownThatDidNothingIsTriedAgainAfterTheNextHealthCheck(t *testing.T) {
	rig := newIdleRig(t)
	rig.checkHealth(true)
	rig.clock.Advance(idleThreshold + time.Second)
	rig.mustHaveShutDown(1, "past the threshold")

	rig.mustHaveShutDown(1, "before the next health check")
	rig.clock.Advance(30 * time.Second)
	rig.checkHealth(true)
	rig.mustHaveShutDown(2, "the machine still answers")
}

func TestIdleShutdown_FailedCheckOnAMachineInUseOnlyRestartsItsIdleTime(t *testing.T) {
	rig := newIdleRig(t)
	rig.checkHealth(true)
	rig.machine.holdConnection()
	rig.clock.Advance(2 * idleThreshold)
	rig.checkHealth(false)
	rig.checkHealth(true)
	if got, want := rig.machine.LastActivity, rig.clock.Now(); !got.Equal(want) {
		t.Fatalf("idle time starts at %v, want %v", got, want)
	}
	rig.mustHaveShutDown(0, "a connection is open")
	if got := rig.machine.openConnections(); got != 1 {
		t.Fatalf("open connections = %d, want 1", got)
	}

	rig.machine.releaseConnection(rig.clock.Now())
	rig.clock.Advance(idleThreshold)
	rig.mustHaveShutDown(0, "at the threshold")
	rig.clock.Advance(time.Second)
	rig.mustHaveShutDown(1, "just past the threshold")
}
