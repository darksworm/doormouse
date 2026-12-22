package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
)

func isSecureServer(config *ProxyConfig) bool {
	return config.SSLCertificate != "" && config.SSLCertificateKey != ""
}

func (p *ProxyService) Start(ctx context.Context) error {
	if err := p.runInitialHealthChecks(ctx); err != nil {
		return err
	}

	go p.startInactivityMonitor(ctx)

	p.logger.Info("Initial health checks completed, starting HTTP server")
	p.logConfiguredRoutes()

	// A failure in any one server winds down the rest, so that the first real error
	// is what Start reports rather than whichever goroutine happens to notice the
	// shutdown first.
	ctx, cancelServers := context.WithCancel(ctx)
	defer cancelServers()

	servers := &serverGroup{errs: make(chan error, len(p.config.Routes)+1)}
	defer servers.closeTCPListeners()
	if err := p.bindAndServeTCPRoutes(ctx, servers); err != nil {
		return err
	}

	if err := p.bindAndServeHTTP(ctx, servers); err != nil {
		return err
	}

	return servers.waitForEveryServer(cancelServers)
}

func (p *ProxyService) runInitialHealthChecks(ctx context.Context) error {
	p.healthChecker.StartBackgroundChecks(
		ctx,
		p.config.Machines,
		p.config.Routes,
		p.config.HealthCheckInterval,
	)

	p.logger.Info("Waiting for initial health checks to complete...")
	if err := p.healthChecker.WaitForInitialChecks(ctx); err != nil {
		return fmt.Errorf("initial health checks failed: %w", err)
	}
	return nil
}

func (p *ProxyService) logConfiguredRoutes() {
	for _, route := range p.config.Routes {
		p.logger.Info("Configured route: %s -> %s (%s)",
			route.Name, route.Machine.Name, route.Destination)
	}
}

type serverGroup struct {
	errs         chan error
	started      int
	tcpListeners []net.Listener
}

func (g *serverGroup) closeTCPListeners() {
	for _, listener := range g.tcpListeners {
		listener.Close()
	}
}

func (p *ProxyService) bindAndServeTCPRoutes(ctx context.Context, servers *serverGroup) error {
	for _, route := range p.config.Routes {
		if !route.IsTCP() {
			continue
		}

		listener, err := net.Listen("tcp", fmt.Sprintf(":%d", route.ListenPort))
		if err != nil {
			return fmt.Errorf("could not listen on port %d for machine %s: %w",
				route.ListenPort, route.Machine.Name, err)
		}
		servers.tcpListeners = append(servers.tcpListeners, listener)

		servers.run(func() error { return p.serveTCPRoute(ctx, listener, route) })
	}
	return nil
}

func (p *ProxyService) bindAndServeHTTP(ctx context.Context, servers *serverGroup) error {
	server := p.newHTTPServer()

	listener, err := net.Listen("tcp", p.config.Port)
	if err != nil {
		return fmt.Errorf("could not listen on %s: %w", p.config.Port, err)
	}

	servers.run(func() error { return p.serveHTTP(ctx, server, listener) })
	return nil
}

func (p *ProxyService) newHTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleRequest)

	return &http.Server{
		Addr:              p.config.Port,
		Handler:           mux,
		ReadTimeout:       p.config.ServerReadTimeout,
		WriteTimeout:      p.config.ServerWriteTimeout,
		IdleTimeout:       p.config.ServerIdleTimeout,
		ReadHeaderTimeout: p.config.RequestHeaderTimeout,
		MaxHeaderBytes:    1 << 20,
	}
}

func (g *serverGroup) run(serve func() error) {
	g.started++
	go func() { g.errs <- serve() }()
}

func (g *serverGroup) waitForEveryServer(cancelServers context.CancelFunc) error {
	var firstErr error
	for i := 0; i < g.started; i++ {
		if err := <-g.errs; err != nil && firstErr == nil {
			firstErr = err
			cancelServers()
		}
	}
	return firstErr
}

// serveHTTP serves until the context is cancelled, then drains in-flight requests
// before returning. A clean shutdown is not an error.
//
// server.Shutdown closes the listener first, which unblocks server.Serve() with
// http.ErrServerClosed while Shutdown is still waiting on active handlers.
// Returning on ErrServerClosed alone would let main exit before the grace window
// finishes and cut every in-flight response, so wait for the shutdown goroutine
// too.
func (p *ProxyService) serveHTTP(ctx context.Context, server *http.Server, listener net.Listener) error {
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()

		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			server.Close()
		}
	}()

	err := p.serveOn(server, listener)
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	return err
}

func (p *ProxyService) serveOn(server *http.Server, listener net.Listener) error {
	if isSecureServer(p.config) {
		// Use HTTPS when both certificate and key are provided
		tlsConfig := &tls.Config{
			Certificates: make([]tls.Certificate, 1),
		}

		cert, err := tls.LoadX509KeyPair(p.config.SSLCertificate, p.config.SSLCertificateKey)
		if err != nil {
			return fmt.Errorf("failed to load SSL certificate: %w", err)
		}
		tlsConfig.Certificates[0] = cert
		server.TLSConfig = tlsConfig

		p.logger.Info("HTTPS server listening on %s with SSL certificates", listener.Addr())
		//The files in these methods are ignored since there is already a certificate in the config.
		return server.ServeTLS(listener, "", "")
	} else {
		p.logger.Info("HTTP server listening on %s", listener.Addr())
		return server.Serve(listener)
	}
}
