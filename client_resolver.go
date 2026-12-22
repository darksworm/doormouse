package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

func (p *ProxyService) clientAddr(r *http.Request) string {
	addr := r.RemoteAddr
	if host, ok := p.clientResolver.resolve(clientIP(addr)); ok {
		addr = fmt.Sprintf("%s (hostname: %s)", addr, host)
	}
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		return fmt.Sprintf("%s (forwarded for %s)", addr, forwarded)
	}
	return addr
}

func clientIP(remoteAddr string) string {
	ip, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return ip
}

type clientResolver struct {
	enabled       bool
	successTTL    time.Duration
	failureTTL    time.Duration
	lookupTimeout time.Duration
	resolver      *net.Resolver
	lookupFn      func(ip string, timeout time.Duration) (string, error)

	maxEntries int

	mu              sync.RWMutex
	cache           map[string]clientHostEntry
	keysOldestFirst []string
	inFlight        map[string]*clientLookup
}

type clientHostEntry struct {
	hostname   string
	resolvedAt time.Time
}

type clientLookup struct {
	wg   sync.WaitGroup
	host string
	err  error
}

const maxClientHostCacheEntries = 8192
const maxClientHostLookups = 64

func newClientResolver(enabled bool) *clientResolver {
	r := &clientResolver{
		enabled:       enabled,
		successTTL:    30 * time.Minute,
		failureTTL:    2 * time.Minute,
		lookupTimeout: time.Second,
		resolver:      net.DefaultResolver,
		maxEntries:    maxClientHostCacheEntries,
		cache:         make(map[string]clientHostEntry),
		inFlight:      make(map[string]*clientLookup),
	}
	r.lookupFn = func(ip string, timeout time.Duration) (string, error) {
		return lookupClientAddr(r.resolver, ip, timeout)
	}
	return r
}

func (r *clientResolver) resolve(ip string) (string, bool) {
	if !r.enabled || ip == "" {
		return "", false
	}
	if host, ok := r.cached(ip); ok {
		return host, host != ""
	}

	host, err := r.lookupOnce(ip)
	if err != nil {
		return "", false
	}
	return host, host != ""
}

func (r *clientResolver) lookupOnce(ip string) (string, error) {
	r.mu.Lock()
	if entry, ok := r.cache[ip]; ok && !r.entryExpired(entry, time.Now()) {
		r.mu.Unlock()
		return entry.hostname, nil
	}
	if call, ok := r.inFlight[ip]; ok {
		r.mu.Unlock()
		call.wg.Wait()
		return call.host, call.err
	}
	if len(r.inFlight) >= maxClientHostLookups {
		r.mu.Unlock()
		return "", nil
	}
	call := &clientLookup{}
	call.wg.Add(1)
	r.inFlight[ip] = call
	r.mu.Unlock()

	return r.runLookup(ip, call)
}

func (r *clientResolver) runLookup(ip string, call *clientLookup) (string, error) {
	host, err := r.lookupFn(ip, r.lookupTimeout)
	if err != nil {
		host = ""
	} else {
		host = strings.TrimSuffix(host, ".")
	}
	call.host, call.err = host, err

	r.cacheThenRelease(ip, call)
	return host, err
}

func (r *clientResolver) cacheThenRelease(ip string, call *clientLookup) {
	r.store(ip, call.host)

	r.mu.Lock()
	delete(r.inFlight, ip)
	r.mu.Unlock()

	call.wg.Done()
}

func (r *clientResolver) cached(ip string) (string, bool) {
	r.mu.RLock()
	entry, ok := r.cache[ip]
	r.mu.RUnlock()
	if !ok {
		return "", false
	}
	if r.entryExpired(entry, time.Now()) {
		return "", false
	}
	return entry.hostname, true
}

func (r *clientResolver) entryTTL(entry clientHostEntry) time.Duration {
	if entry.hostname == "" {
		return r.failureTTL
	}
	return r.successTTL
}

func (r *clientResolver) entryExpired(entry clientHostEntry, now time.Time) bool {
	return now.Sub(entry.resolvedAt) > r.entryTTL(entry)
}

func (r *clientResolver) store(ip, host string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if _, exists := r.cache[ip]; exists {
		r.cache[ip] = clientHostEntry{hostname: host, resolvedAt: now}
		r.touchOrderLocked(ip)
		return
	}

	r.makeRoomLocked(now)
	r.cache[ip] = clientHostEntry{hostname: host, resolvedAt: now}
	r.keysOldestFirst = append(r.keysOldestFirst, ip)
}

func (r *clientResolver) touchOrderLocked(ip string) {
	for i, k := range r.keysOldestFirst {
		if k == ip {
			r.keysOldestFirst = append(r.keysOldestFirst[:i], r.keysOldestFirst[i+1:]...)
			break
		}
	}
	r.keysOldestFirst = append(r.keysOldestFirst, ip)
}

func (r *clientResolver) makeRoomLocked(now time.Time) {
	if len(r.cache) < r.maxEntries {
		return
	}
	retained := r.keysOldestFirst[:0]
	for _, key := range r.keysOldestFirst {
		entry, ok := r.cache[key]
		if !ok || r.entryExpired(entry, now) {
			delete(r.cache, key)
			continue
		}
		retained = append(retained, key)
	}
	clear(r.keysOldestFirst[len(retained):])
	r.keysOldestFirst = retained
	for len(r.cache) >= r.maxEntries && len(r.keysOldestFirst) > 0 {
		oldest := r.keysOldestFirst[0]
		r.keysOldestFirst = r.keysOldestFirst[1:]
		delete(r.cache, oldest)
	}
}

func lookupClientAddr(resolver *net.Resolver, ip string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	names, err := resolver.LookupAddr(ctx, ip)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		if name != "" {
			return name, nil
		}
	}
	return "", fmt.Errorf("no PTR record for %s", ip)
}
