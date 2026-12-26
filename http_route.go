package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (p *ProxyService) handleRequest(w http.ResponseWriter, r *http.Request) {
	route := p.routeForRequest(r)

	if route == nil {
		p.logger.Error("No route found for hostname: %s", r.Host)
		http.Error(w, "No route configured for this hostname", http.StatusNotFound)
		return
	}

	machineState := route.Machine
	machineName := machineState.Name

	p.logger.Info("Incoming request for hostname: %s -> machine: %s, path: %s, client: %s",
		r.Host, machineName, r.URL.Path, p.clientAddr(r))

	cached, reason := p.healthCacheStatus(machineState)
	if cached {
		p.logger.Info("Machine %s is healthy, proxying immediately", machineName)
		p.serveWhenReady(w, r, route)
		return
	}

	if err := p.wakeMachineOfRoute(r.Context(), route, reason); err != nil {
		http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	p.logger.Info("Machine %s is now healthy, proxying request", machineName)
	p.serveWhenReady(w, r, route)
}

func (p *ProxyService) wakeMachineOfRoute(ctx context.Context, route *Route, downReason string) error {
	machineState := route.Machine
	machineName := machineState.Name

	p.logger.Info("Machine %s appears down (%s), waking for %s", machineName, downReason, route.Name)
	p.healthChecker.CloseIdleConnections()
	err := p.wakeAndWait(ctx, machineState)
	if err != nil {
		p.logger.Error("Failed to wake machine %s: %v", machineName, err)
	}
	return err
}

func (p *ProxyService) serveWhenReady(w http.ResponseWriter, r *http.Request, route *Route) {
	cached, reason := p.readyCacheStatus(route)
	if cached {
		p.proxyRequest(w, r, route)
		return
	}

	p.logger.Info("Route %s not ready (%s), waiting", route.Name, reason)
	if err := p.waitForReady(r.Context(), route); err != nil {
		p.logger.Error("Route %s did not become ready: %v", route.Name, err)
		http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	p.proxyRequest(w, r, route)
}

func (p *ProxyService) readyCacheStatus(route *Route) (cached bool, reason string) {
	route.mu.RLock()
	defer route.mu.RUnlock()

	if !route.IsReady {
		if route.LastCheck.IsZero() {
			return false, "no prior readiness check"
		}
		return false, fmt.Sprintf("marked unready (last check %v ago)",
			p.clock.Now().Sub(route.LastCheck).Round(time.Second))
	}

	age := p.clock.Now().Sub(route.LastCheck)
	if age > p.config.HealthCacheDuration {
		return false, fmt.Sprintf("cached readiness expired (last check %v ago)", age.Round(time.Second))
	}

	return true, ""
}

func (p *ProxyService) waitForReady(ctx context.Context, route *Route) error {
	if p.markReadyIfHealthy(ctx, route) {
		return nil
	}

	timeout := p.clock.After(p.config.Timeout)
	ticker := p.clock.NewTicker(p.config.PollInterval)
	defer ticker.Stop()

	for {
		if err := p.waitForReadinessTick(ctx, route, timeout, ticker); err != nil {
			return err
		}
		if p.markReadyIfHealthy(ctx, route) {
			return nil
		}
	}
}

func (p *ProxyService) waitForReadinessTick(ctx context.Context, route *Route, timeout <-chan time.Time, ticker Ticker) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timeout:
		return fmt.Errorf("timeout waiting for route %s to become ready after %v",
			route.Name, p.config.Timeout)
	case <-ticker.C():
		return nil
	}
}

func (p *ProxyService) markReadyIfHealthy(ctx context.Context, route *Route) bool {
	if !p.healthChecker.Check(ctx, route.HealthCheck, route.healthCheckHost(), "readiness") {
		return false
	}

	route.mu.Lock()
	route.IsReady = true
	route.LastCheck = p.clock.Now()
	route.mu.Unlock()
	return true
}

func (p *ProxyService) routeForRequest(r *http.Request) *Route {
	host := r.Host
	if colonIndex := strings.Index(host, ":"); colonIndex != -1 {
		host = host[:colonIndex]
	}

	if route, exact := p.config.RoutesByHostname[host]; exact {
		return route
	}
	return p.firstRouteForHostnameInAnyCase(host)
}

func (p *ProxyService) firstRouteForHostnameInAnyCase(host string) *Route {
	for _, route := range p.config.Routes {
		if !route.IsTCP() && strings.EqualFold(route.Hostname, host) {
			return route
		}
	}
	return nil
}
