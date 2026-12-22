package main

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Health checker: dispatches on the endpoint scheme — tcp:// dials, anything else is an HTTP GET
type EndpointHealthChecker struct {
	client           *http.Client
	logger           Logger
	dialer           net.Dialer
	clock            Clock
	initialCheckDone map[string]bool
	initialCheckMu   sync.RWMutex
	initialWaitGroup sync.WaitGroup
}

func NewEndpointHealthChecker(logger Logger, clock Clock) *EndpointHealthChecker {
	transport := &http.Transport{
		DisableKeepAlives: true,
	}
	return &EndpointHealthChecker{
		client: &http.Client{
			Timeout:   healthCheckTimeout,
			Transport: transport,
		},
		dialer:           net.Dialer{Timeout: healthCheckTimeout},
		logger:           logger,
		clock:            clock,
		initialCheckDone: make(map[string]bool),
	}
}

func (h *EndpointHealthChecker) CloseIdleConnections() {
	if transport, ok := h.client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func (h *EndpointHealthChecker) Check(ctx context.Context, endpoint, host, source string) bool {
	if address, ok := strings.CutPrefix(endpoint, tcpScheme); ok {
		return h.checkTCP(ctx, address, source)
	}
	return h.checkHTTP(ctx, endpoint, host, source)
}

// checkTCP reports liveness by opening and immediately closing a connection. For
// anything that is not an HTTP server — sshd being the motivating case — accepting
// a connection is the only readiness signal there is.
func (h *EndpointHealthChecker) checkTCP(ctx context.Context, address string, source string) bool {
	conn, err := h.dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		h.logger.Info("Health check (%s) failed for %s%s: %v", source, tcpScheme, address, err)
		return false
	}
	conn.Close()
	return true
}

func (h *EndpointHealthChecker) checkHTTP(ctx context.Context, endpoint, host, source string) bool {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		h.logger.Info("Health check (%s) failed for %s: %v", source, endpoint, err)
		return false
	}
	// Empty leaves the URL's own host, which is what net/http sends by default.
	req.Host = host

	resp, err := h.client.Do(req)
	if err != nil {
		h.logger.Info("Health check (%s) failed for %s: %v", source, endpoint, err)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		h.logger.Info("Health check (%s) failed for %s: status %d", source, endpoint, resp.StatusCode)
		return false
	}

	return true
}

func (h *EndpointHealthChecker) StartBackgroundChecks(ctx context.Context, machines map[string]*Machine, routes []*Route, interval time.Duration) {
	for name, machine := range machines {
		h.initialWaitGroup.Add(1)
		go h.backgroundCheck(ctx, name, machine, routesTo(machine, routes), interval)
	}
}

func (h *EndpointHealthChecker) WaitForInitialChecks(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		h.initialWaitGroup.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *EndpointHealthChecker) backgroundCheck(ctx context.Context, name string, machine *Machine, routes []*Route, interval time.Duration) {
	// Perform initial check
	h.performCheck(ctx, name, machine, routes)
	h.markInitialCheckDone(name)
	h.initialWaitGroup.Done()

	ticker := h.clock.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			h.performCheck(ctx, name, machine, routes)
		}
	}
}

func (h *EndpointHealthChecker) performCheck(ctx context.Context, name string, machine *Machine, routes []*Route) {
	h.logCheckDuringWake(name, machine)

	result := h.checkMachine(ctx, machine)
	h.logHealthChange(name, machine, result)

	if !result.healthy {
		h.CloseIdleConnections()
	}

	h.checkRoutes(ctx, machine, routes, result.healthy)
}

func (h *EndpointHealthChecker) logCheckDuringWake(name string, machine *Machine) {
	machine.mu.RLock()
	isWaking := machine.IsWaking
	machine.mu.RUnlock()
	if isWaking {
		h.logger.Info("Background health check for %s (%s) running while wake is in progress",
			name, machine.Config.HealthCheck)
	}
}

type machineCheckResult struct {
	started        time.Time
	healthy        bool
	previousHealth bool
}

func (h *EndpointHealthChecker) checkMachine(ctx context.Context, machine *Machine) machineCheckResult {
	checkStarted := h.clock.Now()
	checkCtx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	defer cancel()

	healthy := h.Check(checkCtx, machine.Config.HealthCheck, "", "background")

	machine.mu.Lock()
	previousHealth := machine.IsHealthy
	machine.IsHealthy = healthy
	machine.LastCheck = h.clock.Now()
	machine.mu.Unlock()

	return machineCheckResult{started: checkStarted, healthy: healthy, previousHealth: previousHealth}
}

func (h *EndpointHealthChecker) logHealthChange(name string, machine *Machine, result machineCheckResult) {
	if result.healthy != result.previousHealth {
		status := "DOWN"
		if result.healthy {
			status = "UP"
		}
		h.logger.Info("Health check for %s (%s): %s", name, machine.Config.HealthCheck, status)
	}

	if !result.healthy && result.previousHealth {
		h.logger.Info(
			"Background health check for %s (%s): downgrading healthy to unhealthy (check took %v)",
			name, machine.Config.HealthCheck, h.clock.Now().Sub(result.started).Round(time.Millisecond),
		)
	}
}

func (h *EndpointHealthChecker) checkRoutes(ctx context.Context, machine *Machine, routes []*Route, machineLive bool) {
	for _, route := range routes {
		if !machineLive {
			markNotReadyWithoutPolling(route)
			continue
		}
		h.checkRoute(ctx, machine, route)
	}
}

func markNotReadyWithoutPolling(route *Route) {
	route.mu.Lock()
	route.IsReady = false
	route.mu.Unlock()
}

func (h *EndpointHealthChecker) checkRoute(ctx context.Context, machine *Machine, route *Route) {
	checkCtx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	ready := h.Check(checkCtx, route.HealthCheck, route.healthCheckHost(), "background")
	cancel()

	route.mu.Lock()
	previous := route.IsReady
	route.IsReady = ready
	route.LastCheck = h.clock.Now()
	route.mu.Unlock()

	if ready != previous {
		status := "NOT READY"
		if ready {
			status = "READY"
		}
		h.logger.Info("Route %s on machine %s: %s", route.Name, machine.Name, status)
	}
}

// routesTo returns the routes that reach the given machine.
func routesTo(machine *Machine, routes []*Route) []*Route {
	matched := make([]*Route, 0, len(routes))
	for _, route := range routes {
		if route.Machine == machine {
			matched = append(matched, route)
		}
	}
	return matched
}

func (h *EndpointHealthChecker) markInitialCheckDone(name string) {
	h.initialCheckMu.Lock()
	defer h.initialCheckMu.Unlock()
	h.initialCheckDone[name] = true
}
