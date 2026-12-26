package main

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

func (p *ProxyService) proxyRequest(w http.ResponseWriter, r *http.Request, route *Route) {
	machineState := route.Machine
	machineState.mu.Lock()
	machineState.LastActivity = p.clock.Now()
	machineState.mu.Unlock()

	machineState.holdConnection()
	defer func() { machineState.releaseConnection(p.clock.Now()) }()

	targetURL, err := url.Parse(route.Destination)
	if err != nil {
		p.logger.Error("Invalid target URL %s: %v", route.Destination, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	p.forward(w, r, route, targetURL, p.newBackendTransport())
}

func (p *ProxyService) forward(w http.ResponseWriter, r *http.Request, route *Route, targetURL *url.URL, transport *http.Transport) {
	defer transport.CloseIdleConnections()

	proxy := p.newRouteProxy(route, targetURL)
	proxy.Transport = transport
	proxy.ServeHTTP(w, r)
}

func (p *ProxyService) newRouteProxy(route *Route, targetURL *url.URL) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(targetURL)

	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		if !route.PreserveHost {
			req.Host = targetURL.Host
		}

		p.logForwardedRequest(req, targetURL)
	}

	proxy.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, err error) {
		p.logger.Error("Proxy error for %s (%s): %v", route.Machine.Name, route.Hostname, err)
		http.Error(rw, "Bad Gateway", http.StatusBadGateway)
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		p.logger.Info("Response from %s: status=%d, content-length=%d",
			route.Name, resp.StatusCode, resp.ContentLength)
		return nil
	}

	return proxy
}

func (p *ProxyService) newBackendTransport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   60 * time.Second,
			KeepAlive: 60 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       time.Second,
		TLSHandshakeTimeout:   20 * time.Second,
		ExpectContinueTimeout: 5 * time.Second,
		MaxIdleConnsPerHost:   10,
		DisableCompression:    true,
		ResponseHeaderTimeout: p.config.ResponseHeaderTimeout,
		ReadBufferSize:        1024 * 1024,
		WriteBufferSize:       1024 * 1024,
	}
}

func (p *ProxyService) logForwardedRequest(req *http.Request, targetURL *url.URL) {
	contentLength := req.ContentLength
	contentType := req.Header.Get("Content-Type")
	p.logger.Info("Proxying %s %s to %s (Host: %s, Content-Length: %d, Content-Type: %s)",
		req.Method, req.URL.Path, targetURL, req.Host, contentLength, contentType)

	if contentLength > 1024*1024 {
		p.logger.Info("Large upload detected (%d bytes) for %s %s",
			contentLength, req.Method, req.URL.Path)
	}
}
