package main

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	h1MachineURL = "http://machine.test/health"
	h1RouteAURL  = "http://a.test/ready"
	h1RouteBURL  = "http://b.test/ready"

	h1MachineCheck = "CHECK " + h1MachineURL + " host="
	h1RouteACheck  = "CHECK " + h1RouteAURL + " host=a.example"
	h1RouteBCheck  = "CHECK " + h1RouteBURL + " host="

	h1MachineFailed = "INFO Health check (background) failed for " + h1MachineURL + ": status 503"
	h1RouteAFailed  = "INFO Health check (background) failed for " + h1RouteAURL + ": status 503"
	h1RouteBFailed  = "INFO Health check (background) failed for " + h1RouteBURL + ": status 503"

	h1MachineUp       = "INFO Health check for alias (" + h1MachineURL + "): UP"
	h1MachineDown     = "INFO Health check for alias (" + h1MachineURL + "): DOWN"
	h1MachineWaking   = "INFO Background health check for alias (" + h1MachineURL + ") running while wake is in progress"
	h1DowngradePrefix = "INFO Background health check for alias (" + h1MachineURL + "): downgrading healthy to unhealthy (check took "

	h1RouteAReady    = "INFO Route route-a on machine box: READY"
	h1RouteANotReady = "INFO Route route-a on machine box: NOT READY"
	h1RouteBReady    = "INFO Route route-b on machine box: READY"
)

type h1ContextKey struct{}

type h1Rig struct {
	t         *testing.T
	start     time.Time
	clock     *ManualClock
	checker   *EndpointHealthChecker
	machine   *Machine
	routeA    *Route
	routeB    *Route
	down      map[string]bool
	checkTime time.Duration
	events    []string
	contexts  []h1CheckContext
}

type h1CheckContext struct {
	ctx        context.Context
	errAtCheck error
}

type h1Status struct {
	up        bool
	lastCheck time.Time
}

func newH1Rig(t *testing.T) *h1Rig {
	t.Helper()
	start := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	machine := &Machine{Name: "box", Config: &MachineConfig{HealthCheck: h1MachineURL}}
	r := &h1Rig{
		t:       t,
		start:   start,
		clock:   newManualClock(start),
		machine: machine,
		routeA:  &Route{Name: "route-a", Machine: machine, Hostname: "a.example", HealthCheck: h1RouteAURL, PreserveHost: true},
		routeB:  &Route{Name: "route-b", Machine: machine, Hostname: "b.example", HealthCheck: h1RouteBURL},
		down:    map[string]bool{},
	}
	r.checker = NewEndpointHealthChecker(r, r.clock)
	r.checker.client = &http.Client{Transport: r}
	return r
}

func (r *h1Rig) Info(msg string, args ...interface{}) {
	r.events = append(r.events, "INFO "+fmt.Sprintf(msg, args...))
	r.assertUnlocked()
}

func (r *h1Rig) Error(msg string, args ...interface{}) {
	r.events = append(r.events, "ERROR "+fmt.Sprintf(msg, args...))
	r.assertUnlocked()
}

func (r *h1Rig) RoundTrip(req *http.Request) (*http.Response, error) {
	r.events = append(r.events, fmt.Sprintf("CHECK %s host=%s", req.URL, req.Host))
	r.contexts = append(r.contexts, h1CheckContext{req.Context(), req.Context().Err()})
	r.assertUnlocked()
	r.clock.Advance(r.checkTime)
	status := http.StatusOK
	if r.down[req.URL.String()] {
		status = http.StatusServiceUnavailable
	}
	return &http.Response{StatusCode: status, Body: http.NoBody, Request: req}, nil
}

func (r *h1Rig) assertUnlocked() {
	r.t.Helper()
	if !r.machine.mu.TryLock() {
		r.t.Error("the machine lock is held during a check or a log call")
	} else {
		r.machine.mu.Unlock()
	}
	for _, route := range []*Route{r.routeA, r.routeB} {
		if !route.mu.TryLock() {
			r.t.Errorf("the lock of %s is held during a check or a log call", route.Name)
			continue
		}
		route.mu.Unlock()
	}
}

func (r *h1Rig) perform(routes ...*Route) []string {
	return r.performWith(context.Background(), routes...)
}

func (r *h1Rig) performWith(ctx context.Context, routes ...*Route) []string {
	r.events = nil
	r.checker.performCheck(ctx, "alias", r.machine, routes)
	return r.events
}

func h1AssertEvents(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("events\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func h1AssertMachine(t *testing.T, r *h1Rig, want h1Status) {
	t.Helper()
	if r.machine.IsHealthy != want.up {
		t.Errorf("machine IsHealthy = %v, want %v", r.machine.IsHealthy, want.up)
	}
	if !r.machine.LastCheck.Equal(want.lastCheck) {
		t.Errorf("machine LastCheck = %v, want %v", r.machine.LastCheck, want.lastCheck)
	}
}

func h1AssertRoute(t *testing.T, route *Route, want h1Status) {
	t.Helper()
	if route.IsReady != want.up {
		t.Errorf("%s IsReady = %v, want %v", route.Name, route.IsReady, want.up)
	}
	if !route.LastCheck.Equal(want.lastCheck) {
		t.Errorf("%s LastCheck = %v, want %v", route.Name, route.LastCheck, want.lastCheck)
	}
}

func TestChar_H1_PerformCheckLogsWakeInProgressAndStillChecks(t *testing.T) {
	r := newH1Rig(t)
	r.machine.IsWaking = true
	r.checkTime = time.Second

	h1AssertEvents(t, r.perform(), h1MachineWaking, h1MachineCheck, h1MachineUp)

	h1AssertMachine(t, r, h1Status{true, r.start.Add(time.Second)})
	if !r.machine.IsWaking {
		t.Error("the check cleared IsWaking")
	}
}

func TestChar_H1_PerformCheckLogsOneLinePerHealthChange(t *testing.T) {
	r := newH1Rig(t)
	r.checkTime = time.Second
	steps := []struct {
		name string
		down bool
		want []string
	}{
		{"unhealthy stays unhealthy", true, []string{h1MachineCheck, h1MachineFailed}},
		{"unhealthy to healthy", false, []string{h1MachineCheck, h1MachineUp}},
		{"healthy stays healthy", false, []string{h1MachineCheck}},
		{"healthy to unhealthy", true, []string{h1MachineCheck, h1MachineFailed, h1MachineDown, h1DowngradePrefix + "1s)"}},
		{"unhealthy repeats", true, []string{h1MachineCheck, h1MachineFailed}},
		{"healthy again", false, []string{h1MachineCheck, h1MachineUp}},
	}
	for i, step := range steps {
		r.down[h1MachineURL] = step.down
		t.Log(step.name)
		h1AssertEvents(t, r.perform(), step.want...)
		h1AssertMachine(t, r, h1Status{!step.down, r.start.Add(time.Duration(i+1) * time.Second)})
	}
}

func TestChar_H1_PerformCheckRoundsTheDowngradeDurationToMilliseconds(t *testing.T) {
	r := newH1Rig(t)
	r.machine.IsHealthy = true
	r.down[h1MachineURL] = true
	r.checkTime = 1234567 * time.Microsecond

	h1AssertEvents(t, r.perform(),
		h1MachineCheck, h1MachineFailed, h1MachineDown, h1DowngradePrefix+"1.235s)")

	h1AssertMachine(t, r, h1Status{false, r.start.Add(r.checkTime)})
}

func TestChar_H1_MachineDownResetsEveryRouteWithoutCheckingIt(t *testing.T) {
	r := newH1Rig(t)
	r.down[h1MachineURL] = true
	r.checkTime = time.Second
	checkedA, checkedB := r.start.Add(-time.Minute), r.start.Add(-time.Hour)
	r.routeA.IsReady, r.routeA.LastCheck = true, checkedA
	r.routeB.IsReady, r.routeB.LastCheck = true, checkedB

	h1AssertEvents(t, r.perform(r.routeA, r.routeB), h1MachineCheck, h1MachineFailed)

	h1AssertRoute(t, r.routeA, h1Status{false, checkedA})
	h1AssertRoute(t, r.routeB, h1Status{false, checkedB})
}

func TestChar_H1_MachineUpChecksItsRoutesInOrder(t *testing.T) {
	r := newH1Rig(t)
	r.checkTime = time.Second

	h1AssertEvents(t, r.perform(r.routeA, r.routeB),
		h1MachineCheck, h1MachineUp,
		h1RouteACheck, h1RouteAReady,
		h1RouteBCheck, h1RouteBReady)

	h1AssertMachine(t, r, h1Status{true, r.start.Add(time.Second)})
	h1AssertRoute(t, r.routeA, h1Status{true, r.start.Add(2 * time.Second)})
	h1AssertRoute(t, r.routeB, h1Status{true, r.start.Add(3 * time.Second)})
}

func TestChar_H1_RouteReadinessIsLoggedOnlyWhenItChanges(t *testing.T) {
	r := newH1Rig(t)
	r.machine.IsHealthy = true
	r.checkTime = time.Second
	steps := []struct {
		name string
		down bool
		want []string
	}{
		{"not ready stays not ready", true, []string{h1MachineCheck, h1RouteACheck, h1RouteAFailed}},
		{"not ready to ready", false, []string{h1MachineCheck, h1RouteACheck, h1RouteAReady}},
		{"ready stays ready", false, []string{h1MachineCheck, h1RouteACheck}},
		{"ready to not ready", true, []string{h1MachineCheck, h1RouteACheck, h1RouteAFailed, h1RouteANotReady}},
	}
	for i, step := range steps {
		r.down[h1RouteAURL] = step.down
		t.Log(step.name)
		h1AssertEvents(t, r.perform(r.routeA), step.want...)
		h1AssertRoute(t, r.routeA, h1Status{!step.down, r.start.Add(time.Duration(2*i+2) * time.Second)})
	}
}

func TestChar_H1_FailingRouteDoesNotStopTheNextOne(t *testing.T) {
	r := newH1Rig(t)
	r.machine.IsHealthy = true
	r.routeA.IsReady = true
	r.down[h1RouteAURL], r.down[h1RouteBURL] = true, true

	h1AssertEvents(t, r.perform(r.routeA, r.routeB),
		h1MachineCheck,
		h1RouteACheck, h1RouteAFailed, h1RouteANotReady,
		h1RouteBCheck, h1RouteBFailed)

	h1AssertRoute(t, r.routeA, h1Status{false, r.start})
	h1AssertRoute(t, r.routeB, h1Status{false, r.start})
	h1AssertMachine(t, r, h1Status{true, r.start})
}

func TestChar_H1_EachCheckHasItsOwnTimeoutUnderTheCallersContext(t *testing.T) {
	r := newH1Rig(t)
	parent := context.WithValue(context.Background(), h1ContextKey{}, "caller")

	before := time.Now()
	r.performWith(parent, r.routeA, r.routeB)
	after := time.Now()

	if len(r.contexts) != 3 {
		t.Fatalf("got %d checks, want 3", len(r.contexts))
	}
	previous := before.Add(healthCheckTimeout)
	for i, check := range r.contexts {
		h1AssertCheckContext(t, check)
		deadline, _ := check.ctx.Deadline()
		if !deadline.After(previous) || deadline.After(after.Add(healthCheckTimeout)) {
			t.Errorf("check %d: deadline %v is not a fresh %v timeout", i, deadline, healthCheckTimeout)
		}
		previous = deadline
	}
}

func h1AssertCheckContext(t *testing.T, check h1CheckContext) {
	t.Helper()
	if check.errAtCheck != nil {
		t.Errorf("the context was already done when the check started: %v", check.errAtCheck)
	}
	if check.ctx.Err() != context.Canceled {
		t.Errorf("context after performCheck: err = %v, want it cancelled", check.ctx.Err())
	}
	if check.ctx.Value(h1ContextKey{}) != "caller" {
		t.Error("the check context does not come from the caller's context")
	}
}
