package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandleRequest_ExpiredReadinessIsCheckedAgainBeforeForwarding(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)
	rig.route.IsReady = true
	rig.route.LastCheck = rig.clock.Now().Add(-2 * rig.svc.config.HealthCacheDuration)
	rig.health.setResult(false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rig.startRequest(ctx, testHostname)
	rig.waitUntilPolling(t)
	cancel()
	rig.waitUntilDone(t)

	rig.mustAnswer(t, http.StatusServiceUnavailable, r1UnavailableBody)
	rig.mustHaveServed(t, 0)
}

func TestHandleRequest_RequestsAfterAFinishedReadinessWaitAreNotCheckedAgain(t *testing.T) {
	rig := r1LiveMachineWithUnreadyRoute(t)
	rig.health.setResult(true)

	for range 3 {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = testHostname
		rig.svc.handleRequest(httptest.NewRecorder(), r)
	}

	rig.mustHaveServed(t, 3)
	if got := rig.health.checks(); got != 1 {
		t.Errorf("readiness checks = %d, want 1 for all 3 requests", got)
	}
}
