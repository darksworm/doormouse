package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

// A retried accept backs off between attempts, so a listener that is failing for a
// reason we cannot fix does not spin a core while it recovers.
const (
	acceptRetryDelayMin = 5 * time.Millisecond
	acceptRetryDelayMax = 1 * time.Second
)

// isTemporaryAcceptError reports whether an Accept failure is worth retrying. These
// are conditions a listener recovers from unaided: a client that reset during the
// handshake, or the process briefly out of descriptors or buffers. Anything else
// means the listener is broken, and that has to reach the operator rather than
// becoming a silent retry loop.
func isTemporaryAcceptError(err error) bool {
	return errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM)
}

func (p *ProxyService) serveTCPRoute(ctx context.Context, listener net.Listener, route *Route) error {
	go closeListenerWhenDone(ctx, listener)

	p.logger.Info("Listening on %s for machine %s -> %s",
		listener.Addr(), route.Machine.Name, route.Destination)

	delay := time.Duration(0)
	for {
		conn, err := listener.Accept()
		if err == nil {
			delay = 0
			go p.forwardTCPConn(ctx, conn, route)
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		if !isTemporaryAcceptError(err) {
			return fmt.Errorf("accept on %s failed: %w", listener.Addr(), err)
		}

		delay = nextAcceptRetryDelay(delay)
		p.logger.Error("Accept on %s failed (%v), retrying in %v",
			listener.Addr(), err, delay)
		if !p.waitForAcceptRetry(ctx, delay) {
			return nil
		}
	}
}

func closeListenerWhenDone(ctx context.Context, listener net.Listener) {
	<-ctx.Done()
	listener.Close()
}

func nextAcceptRetryDelay(previous time.Duration) time.Duration {
	if previous == 0 {
		return acceptRetryDelayMin
	}
	return min(2*previous, acceptRetryDelayMax)
}

func (p *ProxyService) waitForAcceptRetry(ctx context.Context, delay time.Duration) bool {
	select {
	case <-p.clock.After(delay):
		return true
	case <-ctx.Done():
		return false
	}
}

func (p *ProxyService) forwardTCPConn(ctx context.Context, client net.Conn, route *Route) {
	defer client.Close()

	if !p.wakeForTCPRoute(ctx, route) || !p.waitForTCPRouteReady(ctx, route) {
		return
	}

	dialer := net.Dialer{Timeout: p.config.Timeout}
	upstream, err := dialer.DialContext(ctx, "tcp", route.Destination)
	if err != nil {
		p.logger.Error("Could not reach %s for route %s: %v", route.Destination, route.Name, err)
		return
	}
	defer upstream.Close()

	machine := route.Machine
	machine.mu.Lock()
	machine.LastActivity = p.clock.Now()
	machine.mu.Unlock()

	machine.holdConnection()
	defer func() { machine.releaseConnection(p.clock.Now()) }()

	spliceUntilBothDirectionsEnd(ctx, client, upstream)
}

func (p *ProxyService) wakeForTCPRoute(ctx context.Context, route *Route) bool {
	machine := route.Machine
	cached, reason := p.healthCacheStatus(machine)
	if cached {
		return true
	}

	p.logger.Info("Machine %s appears down (%s), waking for %s", machine.Name, reason, route.Name)
	if err := p.wakeAndWait(ctx, machine); err != nil {
		p.logger.Error("Failed to wake machine %s for %s: %v", machine.Name, route.Name, err)
		return false
	}
	return true
}

func (p *ProxyService) waitForTCPRouteReady(ctx context.Context, route *Route) bool {
	cached, reason := p.readyCacheStatus(route)
	if cached {
		return true
	}

	p.logger.Info("Route %s not ready (%s), waiting before forwarding", route.Name, reason)
	if err := p.waitForReady(ctx, route); err != nil {
		p.logger.Error("Route %s did not become ready: %v", route.Name, err)
		return false
	}
	return true
}

func spliceUntilBothDirectionsEnd(ctx context.Context, client, upstream net.Conn) {
	var copies sync.WaitGroup
	copies.Add(2)
	splice := func(dst, src net.Conn) {
		defer copies.Done()
		copyThenHalfClose(dst, src)
	}
	go splice(upstream, client)
	go splice(client, upstream)

	done := make(chan struct{})
	go func() {
		copies.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}
}

func copyThenHalfClose(dst, src net.Conn) {
	io.Copy(dst, src)
	if conn, ok := dst.(*net.TCPConn); ok {
		conn.CloseWrite()
	}
}
