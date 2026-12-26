package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientResolverDisabled(t *testing.T) {
	r := newClientResolver(false)
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		t.Fatal("lookup must not run when the resolver is disabled")
		return "", nil
	}
	if _, ok := r.resolve("192.0.2.1"); ok {
		t.Fatal("expected no hostname when the resolver is disabled")
	}
}

func TestClientResolverCachesPositiveResult(t *testing.T) {
	calls := 0
	r := newClientResolver(true)
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		calls++
		return "nas.lan.", nil
	}

	host, ok := r.resolve("192.0.2.10")
	if !ok || host != "nas.lan" {
		t.Fatalf("got (%q, %v), want (nas.lan, true)", host, ok)
	}
	if _, ok := r.resolve("192.0.2.10"); !ok {
		t.Fatal("cached hostname not returned on second resolve")
	}
	if calls != 1 {
		t.Fatalf("expected 1 lookup, got %d", calls)
	}
}

func TestClientResolverCachesNegativeResult(t *testing.T) {
	calls := 0
	r := newClientResolver(true)
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		calls++
		return "", errors.New("no PTR record")
	}

	for i := 0; i < 3; i++ {
		if _, ok := r.resolve("192.0.2.11"); ok {
			t.Fatal("expected no hostname")
		}
	}
	if calls != 1 {
		t.Fatalf("expected 1 lookup (negative results are cached), got %d", calls)
	}
}

func TestClientResolverNegativeTTLExpiry(t *testing.T) {
	calls := 0
	r := newClientResolver(true)
	r.failureTTL = 15 * time.Millisecond
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		calls++
		return "", errors.New("no PTR record")
	}

	r.resolve("192.0.2.12")
	time.Sleep(30 * time.Millisecond)
	r.resolve("192.0.2.12")

	if calls != 2 {
		t.Fatalf("expected the lookup to repeat after the negative TTL, got %d calls", calls)
	}
}

func TestClientResolverDifferentIPsAreIndependent(t *testing.T) {
	seen := map[string]bool{}
	r := newClientResolver(true)
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		seen[ip] = true
		return ip + ".example", nil
	}
	if _, ok := r.resolve("192.0.2.20"); !ok {
		t.Fatal("expected hostname for 192.0.2.20")
	}
	if _, ok := r.resolve("192.0.2.21"); !ok {
		t.Fatal("expected hostname for 192.0.2.21")
	}
	if len(seen) != 2 {
		t.Fatalf("expected lookups for both IPs, saw %v", seen)
	}
}

func TestClientResolverCoalescesConcurrentLookups(t *testing.T) {
	r := newClientResolver(true)

	release := make(chan struct{})
	var calls int32
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		atomic.AddInt32(&calls, 1)
		<-release
		return ip + ".example", nil
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			host, ok := r.resolve("192.0.2.30")
			if !ok || host != "192.0.2.30.example" {
				t.Errorf("resolve() = (%q, %v), want (192.0.2.30.example, true)", host, ok)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("expected 1 lookup for 8 concurrent requests, got %d", n)
	}
	if len(r.inFlightKeys()) != 0 {
		t.Fatal("in-flight lookups must be cleared once they finish")
	}
}

func TestClientResolverEvictsOldestWhenCacheFull(t *testing.T) {
	r := newClientResolver(true)
	r.maxEntries = 3
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		return ip + ".example", nil
	}

	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if _, ok := r.resolve(ip); !ok {
			t.Fatalf("expected a hostname for %s", ip)
		}
	}
	if _, ok := r.resolve("192.0.2.4"); !ok {
		t.Fatal("expected a hostname for 192.0.2.4")
	}

	if got := r.cacheSize(); got != 3 {
		t.Fatalf("cache size = %d, want the cap of 3", got)
	}
	if r.hasKey("192.0.2.1") {
		t.Fatal("the oldest entry should have been evicted to make room")
	}
	for _, ip := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		if !r.hasKey(ip) {
			t.Fatalf("%s should still be cached", ip)
		}
	}
}

func TestClientResolverPrunesExpiredBeforeEvicting(t *testing.T) {
	r := newClientResolver(true)
	r.maxEntries = 2
	r.successTTL = time.Hour

	r.store("192.0.2.1", "old.example")
	r.store("192.0.2.2", "fresh.example")
	r.ageKey("192.0.2.1", 2*time.Hour)

	r.store("192.0.2.3", "new.example")

	if got := r.cacheSize(); got != 2 {
		t.Fatalf("cache size = %d, want the cap of 2", got)
	}
	if r.hasKey("192.0.2.1") {
		t.Fatal("the expired entry should have been pruned")
	}
	if !r.hasKey("192.0.2.2") {
		t.Fatal("a fresh entry must not be evicted while an expired one can be pruned")
	}
	if !r.hasKey("192.0.2.3") {
		t.Fatal("the new entry should have been stored")
	}
}

func TestClientResolverPrunesEveryExpiredEntryToMakeRoomForLaterClients(t *testing.T) {
	r := newClientResolver(true)
	r.maxEntries = 3
	r.store("192.0.2.1", "old.example")
	r.store("192.0.2.2", "old.example")
	r.store("192.0.2.3", "fresh.example")
	r.ageKey("192.0.2.1", time.Hour)
	r.ageKey("192.0.2.2", time.Hour)

	r.store("192.0.2.4", "new.example")
	r.store("192.0.2.5", "newer.example")

	for _, ip := range []string{"192.0.2.3", "192.0.2.4", "192.0.2.5"} {
		if !r.hasKey(ip) {
			t.Errorf("%s was evicted although two expired entries made room", ip)
		}
	}
}

func TestClientResolverUpdateAtCapacityDoesNotEvict(t *testing.T) {
	r := newClientResolver(true)
	r.maxEntries = 2

	r.store("192.0.2.1", "first.example")
	r.store("192.0.2.2", "second.example")
	r.store("192.0.2.1", "updated.example")

	if got := r.cacheSize(); got != 2 {
		t.Fatalf("cache size = %d, want 2 (an update must not evict)", got)
	}
	if !r.hasKey("192.0.2.2") {
		t.Fatal("updating 192.0.2.1 must not evict 192.0.2.2")
	}
	if got := r.hostnameFor("192.0.2.1"); got != "updated.example" {
		t.Fatalf("hostname = %q, want updated.example", got)
	}
}

func TestClientResolverRefreshedEntryLeavesTheFrontOfOrder(t *testing.T) {
	r := newClientResolver(true)
	r.maxEntries = 3
	r.successTTL = time.Hour

	r.store("192.0.2.1", "first.example")
	r.store("192.0.2.2", "second.example")
	r.store("192.0.2.3", "third.example")

	r.store("192.0.2.1", "renewed.example")
	r.store("192.0.2.4", "new.example")

	if got := r.cacheSize(); got != 3 {
		t.Fatalf("cache size = %d, want the cap of 3", got)
	}
	if !r.hasKey("192.0.2.1") {
		t.Fatal("the entry that had just been refreshed must not be the one evicted")
	}
	if r.hasKey("192.0.2.2") {
		t.Fatal("192.0.2.2 is now the least recently resolved entry and should have been evicted")
	}
	if got := r.hostnameFor("192.0.2.1"); got != "renewed.example" {
		t.Fatalf("hostname = %q, want renewed.example", got)
	}
}

func TestClientResolverDefaultCapIs8192(t *testing.T) {
	if got := newClientResolver(true).maxEntries; got != 8192 {
		t.Fatalf("default maxEntries = %d, want 8192", got)
	}
}

func blockingResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
}

func TestClientResolverRefreshedEntryIsStillEvictedOnceItIsTheOldest(t *testing.T) {
	r := newClientResolver(true)
	r.maxEntries = 2
	r.store("192.0.2.1", "first.example")
	r.store("192.0.2.2", "second.example")
	r.store("192.0.2.1", "renewed.example")

	r.store("192.0.2.3", "third.example")
	r.store("192.0.2.4", "fourth.example")

	if r.hasKey("192.0.2.1") || !r.hasKey("192.0.2.3") {
		t.Fatal("the refreshed entry stays forever and pushes out newer clients")
	}
}

func TestLookupClientAddrHonoursTimeout(t *testing.T) {
	const timeout = 50 * time.Millisecond

	start := time.Now()
	host, err := lookupClientAddr(blockingResolver(), "192.0.2.50", timeout)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("expected a timeout error, got (%q, nil)", host)
	}
	if host != "" {
		t.Fatalf("hostname = %q, want empty on error", host)
	}
	if strings.Contains(err.Error(), "no DNS servers") {
		t.Skipf("host has no DNS server for the resolver to dial: %v", err)
	}
	if elapsed < timeout {
		t.Fatalf("returned after %s, before the %s deadline", elapsed, timeout)
	}
	if elapsed > 20*timeout {
		t.Fatalf("returned after %s, want it to stop near the %s deadline", elapsed, timeout)
	}
}

func TestLookupClientAddrPropagatesResolverError(t *testing.T) {
	unreachable := &net.Resolver{
		PreferGo: true,
		Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("no such host")
		},
	}
	if _, err := lookupClientAddr(unreachable, "192.0.2.51", time.Second); err == nil {
		t.Fatal("expected an error when the lookup yields no name")
	}
}

func resolverThatNamesEveryAddress(hostnames ...string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go answerPTRQueryOverTCP(server, hostnames)
			return client, nil
		},
	}
}

func answerPTRQueryOverTCP(conn net.Conn, hostnames []string) {
	defer conn.Close()
	var length uint16
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		return
	}
	query := make([]byte, length)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	const headerSize, typeAndClassSize = 12, 4
	questionEnd := headerSize
	for query[questionEnd] != 0 {
		questionEnd += 1 + int(query[questionEnd])
	}
	questionEnd += 1 + typeAndClassSize

	reply := []byte{query[0], query[1], 0x81, 0x80, 0, 1, 0, byte(len(hostnames)), 0, 0, 0, 0}
	reply = append(reply, query[headerSize:questionEnd]...)
	for _, hostname := range hostnames {
		name := encodeDNSName(hostname)
		reply = append(reply, 0xc0, headerSize, 0, 12, 0, 1, 0, 0, 0, 60, 0, byte(len(name)))
		reply = append(reply, name...)
	}
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
}

func encodeDNSName(hostname string) []byte {
	var name []byte
	for _, label := range strings.Split(hostname, ".") {
		name = append(append(name, byte(len(label))), label...)
	}
	return append(name, 0)
}

func TestLookupClientAddr_FirstPTRNameWins(t *testing.T) {
	resolver := resolverThatNamesEveryAddress("laptop.lan", "alias.lan", "old-name.lan")

	host, err := lookupClientAddr(resolver, "192.0.2.52", time.Second)

	if err != nil || host != "laptop.lan." {
		t.Errorf("lookupClientAddr = (%q, %v), want the first of the 3 names, laptop.lan.", host, err)
	}
}

func TestClientAddr_NamesTheClientFromItsPTRRecord(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.svc.clientResolver = newClientResolver(true)
	tp.svc.clientResolver.resolver = resolverThatNamesEveryAddress("laptop.lan")
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.10:5000"

	if got := tp.svc.clientAddr(req); got != "192.0.2.10:5000 (hostname: laptop.lan)" {
		t.Errorf("clientAddr = %q, want the name from the PTR record", got)
	}
}

func TestClientAddrWithHostname(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.svc.clientResolver = newClientResolver(true)
	tp.svc.clientResolver.lookupFn = func(ip string, _ time.Duration) (string, error) {
		if ip == "172.23.0.3" {
			return "open-webui.", nil
		}
		return "", errors.New("no PTR record")
	}

	req := httptest.NewRequest("GET", "/api/server/ping", nil)
	req.RemoteAddr = "172.23.0.3:57648"

	if got := tp.svc.clientAddr(req); got != "172.23.0.3:57648 (hostname: open-webui)" {
		t.Errorf("clientAddr = %q", got)
	}
}

func TestClientAddrUnresolvableAndForwarded(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.svc.clientResolver = newClientResolver(true)
	tp.svc.clientResolver.lookupFn = func(ip string, _ time.Duration) (string, error) {
		return "", errors.New("no PTR record")
	}

	req := httptest.NewRequest("GET", "/api/server/ping", nil)
	req.RemoteAddr = "203.0.113.7:1234"
	if got := tp.svc.clientAddr(req); got != "203.0.113.7:1234" {
		t.Errorf("clientAddr = %q", got)
	}

	req.Header.Set("X-Forwarded-For", "192.168.50.15")
	if got := tp.svc.clientAddr(req); got != "203.0.113.7:1234 (forwarded for 192.168.50.15)" {
		t.Errorf("clientAddr = %q", got)
	}
}

func TestClientAddrLookupDisabled(t *testing.T) {
	tp := newTestProxy(t, nil)
	tp.svc.clientResolver = newClientResolver(false)
	tp.svc.clientResolver.lookupFn = func(ip string, _ time.Duration) (string, error) {
		t.Fatal("lookup must not run when the resolver is disabled")
		return "", nil
	}

	req := httptest.NewRequest("GET", "/api/server/ping", nil)
	req.RemoteAddr = "172.23.0.3:57648"
	if got := tp.svc.clientAddr(req); got != "172.23.0.3:57648" {
		t.Errorf("clientAddr = %q", got)
	}
}

func TestClientIP(t *testing.T) {
	if got := clientIP("172.23.0.3:57648"); got != "172.23.0.3" {
		t.Fatalf("clientIP = %q, want 172.23.0.3", got)
	}
	if got := clientIP("[::1]:4242"); got != "::1" {
		t.Fatalf("clientIP = %q, want ::1", got)
	}
	if got := clientIP("garbage"); got != "garbage" {
		t.Fatalf("clientIP = %q, want garbage (passthrough)", got)
	}
}

func TestLoadConfigClientHostnameLookup(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, machinesRoutesConfig), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ClientHostnameLookup {
		t.Error("client_hostname_lookup must default to false when absent")
	}

	disabled := "client_hostname_lookup = false\n" + strings.TrimLeft(machinesRoutesConfig, "\n")
	cfg, err = LoadConfig(writeTempConfig(t, disabled), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ClientHostnameLookup {
		t.Error("client_hostname_lookup = false must disable the lookup")
	}

	enabled := "client_hostname_lookup = true\n" + strings.TrimLeft(machinesRoutesConfig, "\n")
	cfg, err = LoadConfig(writeTempConfig(t, enabled), RealClock{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.ClientHostnameLookup {
		t.Error("client_hostname_lookup = true must enable the lookup as an explicit opt-in")
	}
}

func (r *clientResolver) cacheSize() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.cache)
}

func (r *clientResolver) hasKey(ip string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.cache[ip]
	return ok
}

func (r *clientResolver) hostnameFor(ip string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cache[ip].hostname
}

func (r *clientResolver) inFlightKeys() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	keys := make([]string, 0, len(r.inFlight))
	for k := range r.inFlight {
		keys = append(keys, k)
	}
	return keys
}

func (r *clientResolver) ageKey(ip string, age time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.cache[ip]
	if !ok {
		return
	}
	entry.resolvedAt = entry.resolvedAt.Add(-age)
	r.cache[ip] = entry
}
