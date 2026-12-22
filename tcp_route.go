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

// serveTCPRoute accepts connections on listener and forwards each to the route's
// destination, waking the machine first if it is asleep. It returns when ctx is
// cancelled or the listener stops accepting.
func (p *ProxyService) serveTCPRoute(ctx context.Context, listener net.Listener, route *Route) error {
	go func() {
		<-ctx.Done()
		listener.Close()
	}()

	p.logger.Info("Listening on %s for machine %s -> %s",
		listener.Addr(), route.Machine.Name, route.Destination)

	delay := time.Duration(0)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !isTemporaryAcceptError(err) {
				return fmt.Errorf("accept on %s failed: %w", listener.Addr(), err)
			}

			// Back off rather than spinning, and keep serving: this route failing
			// hard would propagate to main and take every other route down with it.
			if delay == 0 {
				delay = acceptRetryDelayMin
			} else {
				delay *= 2
			}
			if delay > acceptRetryDelayMax {
				delay = acceptRetryDelayMax
			}
			p.logger.Error("Accept on %s failed (%v), retrying in %v",
				listener.Addr(), err, delay)

			select {
			case <-p.clock.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}

		delay = 0
		go p.forwardTCPConn(ctx, conn, route)
	}
}

// forwardTCPConn wakes the machine if needed, then splices the accepted connection
// to the destination. The client is already connected while we wake, so it waits on
// the upstream's protocol banner rather than on connect — an ssh client with a short
// ConnectTimeout still gets through a slow wake.
func (p *ProxyService) forwardTCPConn(ctx context.Context, client net.Conn, route *Route) {
	defer client.Close()

	machine := route.Machine
	if cached, reason := p.healthCacheStatus(machine); !cached {
		p.logger.Info("Machine %s appears down (%s), waking for %s", machine.Name, reason, route.Name)
		if err := p.wakeAndWait(ctx, machine); err != nil {
			p.logger.Error("Failed to wake machine %s for %s: %v", machine.Name, route.Name, err)
			return
		}
	}

	if cached, reason := p.readyCacheStatus(route); !cached {
		p.logger.Info("Route %s not ready (%s), waiting before forwarding", route.Name, reason)
		if err := p.waitForReady(ctx, route); err != nil {
			p.logger.Error("Route %s did not become ready: %v", route.Name, err)
			return
		}
	}

	dialer := net.Dialer{Timeout: p.config.Timeout}
	upstream, err := dialer.DialContext(ctx, "tcp", route.Destination)
	if err != nil {
		p.logger.Error("Could not reach %s for route %s: %v", route.Destination, route.Name, err)
		return
	}
	defer upstream.Close()

	machine.mu.Lock()
	machine.LastActivity = p.clock.Now()
	machine.mu.Unlock()

	machine.holdConnection()
	defer func() { machine.releaseConnection(p.clock.Now()) }()

	// Both directions must finish before the deferred closes run. A client that
	// half-closes its write side — ssh and scp both do, once the request is sent —
	// ends one direction while the response is still streaming back on the other.
	var copies sync.WaitGroup
	copies.Add(2)
	splice := func(dst, src net.Conn) {
		defer copies.Done()
		io.Copy(dst, src)
		// Half-close so the peer sees EOF while the other direction still drains.
		if conn, ok := dst.(*net.TCPConn); ok {
			conn.CloseWrite()
		}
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
