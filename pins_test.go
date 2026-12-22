package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPin_VersionHasAValueWithoutLinkerFlags(t *testing.T) {
	if version == "" {
		t.Error("version is empty in a build without -X main.version, so the startup line names no version")
	}
}

func TestPin_CheckWithoutAHostSendsTheHostOfTheURL(t *testing.T) {
	seen := make(chan string, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen <- r.Host
	}))
	defer backend.Close()

	checker := NewEndpointHealthChecker(noopLogger{}, RealClock{})
	if !checker.Check(context.Background(), backend.URL, "", "test") {
		t.Fatal("the backend answers 200, want a healthy check")
	}

	if got, want := <-seen, strings.TrimPrefix(backend.URL, "http://"); got != want {
		t.Errorf("backend saw Host %q, want %q", got, want)
	}
}

func TestPin_FirstServerErrorStopsTheOthersAndIsTheOneReported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	broken := errors.New("the listener broke")
	servers := &serverGroup{errs: make(chan error, 2)}
	servers.run(func() error { return broken })
	servers.run(func() error {
		<-ctx.Done()
		return errors.New("stopped by the wind-down")
	})

	if got := servers.waitForEveryServer(cancel); !errors.Is(got, broken) {
		t.Errorf("reported %v, want the error that came first: %v", got, broken)
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Errorf("context ended with %v, want the first error to cancel the other server", ctx.Err())
	}
}

func TestPin_RefreshingTheNewestEntryOfAFullCacheKeepsTheOldest(t *testing.T) {
	resolver := newClientResolver(true)
	resolver.maxEntries = 2
	resolver.store("192.0.2.1", "oldest.example")
	resolver.store("192.0.2.2", "newest.example")

	resolver.store("192.0.2.2", "renewed.example")

	if !resolver.hasKey("192.0.2.1") {
		t.Error("refreshing 192.0.2.2 evicted 192.0.2.1, want both kept")
	}
	if got := resolver.hostnameFor("192.0.2.2"); got != "renewed.example" {
		t.Errorf("hostname of 192.0.2.2 = %q, want renewed.example", got)
	}
}
