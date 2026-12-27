package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestRouteForRequest_MatchesTheHostnameInAnyCase(t *testing.T) {
	config, err := LoadConfig(writeTempConfig(t, strings.Replace(machinesConfigWithoutThreshold, "server.local", "Server.Local", 1)), RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewProxyService(config, nil, nil, nil, noopLogger{}, RealClock{})

	for _, host := range []string{"server.local", "Server.Local", "SERVER.LOCAL:8080"} {
		if got := svc.routeForRequest(&http.Request{Host: host}); got != config.Routes[0] {
			t.Errorf("route for %q = %v, want the route of Server.Local", host, got)
		}
	}
}

func TestRouteForRequest_ARequestWithoutAHostNeverMatchesATCPRoute(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.svc.config.Routes = append(tp.svc.config.Routes, &Route{Name: ":2222", ListenPort: 2222, Machine: tp.machine})

	if got := tp.svc.routeForRequest(&http.Request{}); got != nil {
		t.Errorf("route = %s, want none", got.Name)
	}
}

func TestRouteForRequest_TheExactHostnameWinsOverAnotherCase(t *testing.T) {
	tp := newTestProxy(t, nil)
	upper := &Route{Name: "upper", Hostname: strings.ToUpper(testHostname), Machine: tp.machine}
	tp.svc.config.Routes = []*Route{upper, tp.route}
	tp.svc.config.RoutesByHostname[upper.Hostname] = upper

	if got := tp.svc.routeForRequest(&http.Request{Host: testHostname}); got != tp.route {
		t.Errorf("route = %s, want %s", got.Name, tp.route.Name)
	}
}
