package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

const c1IP = "192.0.2.1"

const (
	c1LookupFrame   = "(*clientResolver).lookupOnce("
	c1WaitFrame     = "sync.(*WaitGroup).Wait("
	c1LockFrame     = "sync.(*RWMutex).Lock("
	c1ReadLockFrame = "sync.(*RWMutex).RLock("
	c1ObserverFrame = "c1ObserveUnderReadLock("
)

var errC1NoPTR = errors.New("no PTR record")

type c1Result struct {
	host string
	err  error
}

type c1Published struct {
	cached   bool
	inFlight bool
}

type c1HeldLookup struct {
	resolver *clientResolver
	started  chan struct{}
	release  chan struct{}
	results  chan c1Result
}

func c1HoldLookup(answer c1Result) *c1HeldLookup {
	held := &c1HeldLookup{
		resolver: newClientResolver(true),
		started:  make(chan struct{}, 8),
		release:  make(chan struct{}),
		results:  make(chan c1Result, 8),
	}
	held.resolver.lookupFn = func(string, time.Duration) (string, error) {
		held.started <- struct{}{}
		<-held.release
		return answer.host, answer.err
	}
	return held
}

func (h *c1HeldLookup) call() {
	host, err := h.resolver.lookupOnce(c1IP)
	h.results <- c1Result{host, err}
}

func (h *c1HeldLookup) startLeaderAndWaiter(t *testing.T) {
	t.Helper()
	go h.call()
	<-h.started
	go h.call()
	c1WaitForBlocked(t, 1, c1LookupFrame, c1WaitFrame)
}

func (h *c1HeldLookup) expectResults(t *testing.T, callers int, want c1Result) {
	t.Helper()
	for i := 0; i < callers; i++ {
		if got := <-h.results; got != want {
			t.Errorf("caller got %+v, want %+v", got, want)
		}
	}
}

func c1ResolverWithoutLookups(t *testing.T) *clientResolver {
	t.Helper()
	r := newClientResolver(true)
	r.lookupFn = func(ip string, _ time.Duration) (string, error) {
		t.Errorf("unexpected lookup for %s", ip)
		return "unexpected.lan", nil
	}
	return r
}

func c1FillInFlight(r *clientResolver) {
	for i := len(r.inFlight); i < maxClientHostLookups; i++ {
		r.inFlight[fmt.Sprintf("198.51.100.%d", i)] = &clientLookup{}
	}
}

func c1Blocked(frames ...string) int {
	stacks := make([]byte, 1<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	blocked := 0
	for _, goroutine := range strings.Split(string(stacks), "\n\n") {
		header, calls, _ := strings.Cut(goroutine, "\n")
		if !strings.Contains(header, "[run") && c1ContainsAll(calls, frames) {
			blocked++
		}
	}
	return blocked
}

func c1ContainsAll(calls string, frames []string) bool {
	for _, frame := range frames {
		if !strings.Contains(calls, frame) {
			return false
		}
	}
	return true
}

func c1WaitForBlocked(t *testing.T, n int, frames ...string) {
	t.Helper()
	waitFor(t, 5*time.Second, fmt.Sprintf("%d goroutines blocked in %v", n, frames), func() bool {
		return c1Blocked(frames...) == n
	})
}

func c1ObserveUnderReadLock(r *clientResolver, observed chan<- c1Published, resume <-chan struct{}) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, cached := r.cache[c1IP]
	_, inFlight := r.inFlight[c1IP]
	observed <- c1Published{cached, inFlight}
	<-resume
}

func c1ExpectWaiterStillBlocked(t *testing.T, step string) {
	t.Helper()
	if c1Blocked(c1LookupFrame, c1WaitFrame) != 1 {
		t.Errorf("the waiter woke before %s", step)
	}
}

func c1ExpectOnlyCached(t *testing.T, r *clientResolver, host string) {
	t.Helper()
	if !r.hasKey(c1IP) || r.hostnameFor(c1IP) != host {
		t.Errorf("cached = (%q, %v), want (%q, true)", r.hostnameFor(c1IP), r.hasKey(c1IP), host)
	}
	if keys := r.inFlightKeys(); len(keys) != 0 {
		t.Errorf("in flight after the lookup = %v, want none", keys)
	}
}

func TestChar_C1_StartedLookupReturnsAndCachesItsAnswer(t *testing.T) {
	for name, tc := range map[string]struct{ answer, want c1Result }{
		"only one trailing dot is dropped": {c1Result{"nas.lan..", nil}, c1Result{"nas.lan.", nil}},
		"a failure loses its hostname":     {c1Result{"partial.lan", errC1NoPTR}, c1Result{"", errC1NoPTR}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newClientResolver(true)
			r.lookupTimeout = 123 * time.Millisecond
			var asked []string
			r.lookupFn = func(ip string, timeout time.Duration) (string, error) {
				asked = append(asked, fmt.Sprintf("%s within %s", ip, timeout))
				return tc.answer.host, tc.answer.err
			}

			host, err := r.lookupOnce(c1IP)

			if got := (c1Result{host, err}); got != tc.want {
				t.Errorf("lookupOnce = %+v, want %+v", got, tc.want)
			}
			if got := strings.Join(asked, ", "); got != "192.0.2.1 within 123ms" {
				t.Errorf("lookups = %q, want one for 192.0.2.1 within 123ms", got)
			}
			c1ExpectOnlyCached(t, r, tc.want.host)
		})
	}
}

func TestChar_C1_FreshCacheEntryWinsOverLookupInFlightAndCap(t *testing.T) {
	r := c1ResolverWithoutLookups(t)
	r.store(c1IP, "cached.lan")
	r.inFlight[c1IP] = &clientLookup{host: "shared.lan", err: errC1NoPTR}
	c1FillInFlight(r)

	host, err := r.lookupOnce(c1IP)

	if host != "cached.lan" || err != nil {
		t.Errorf("lookupOnce = (%q, %v), want (cached.lan, nil)", host, err)
	}
}

func TestChar_C1_LookupInFlightIsJoinedAtTheCap(t *testing.T) {
	r := c1ResolverWithoutLookups(t)
	r.inFlight[c1IP] = &clientLookup{host: "shared.lan", err: errC1NoPTR}
	c1FillInFlight(r)

	host, err := r.lookupOnce(c1IP)

	if host != "shared.lan" || err != errC1NoPTR {
		t.Errorf("lookupOnce = (%q, %v), want (shared.lan, %v)", host, err, errC1NoPTR)
	}
	if r.hasKey(c1IP) {
		t.Error("a caller that joined a lookup must not store its result")
	}
}

func TestChar_C1_NewLookupAtTheCapReturnsNothingAndLeavesNoTrace(t *testing.T) {
	r := c1ResolverWithoutLookups(t)
	c1FillInFlight(r)

	host, err := r.lookupOnce(c1IP)

	if host != "" || err != nil {
		t.Errorf("lookupOnce = (%q, %v), want an empty hostname and no error", host, err)
	}
	if r.cacheSize() != 0 {
		t.Error("a lookup refused at the cap must not be cached")
	}
	if _, ok := r.inFlight[c1IP]; ok || len(r.inFlight) != maxClientHostLookups {
		t.Errorf("in flight = %d (refused IP listed: %v), want %d without it", len(r.inFlight), ok, maxClientHostLookups)
	}
}

func TestChar_C1_AllCallersShareTheHostAndErrorOfOneLookup(t *testing.T) {
	const callers = 5
	for name, tc := range map[string]struct{ answer, want c1Result }{
		"hostname": {c1Result{"nas.lan.", nil}, c1Result{"nas.lan", nil}},
		"error":    {c1Result{"partial.lan", errC1NoPTR}, c1Result{"", errC1NoPTR}},
	} {
		t.Run(name, func(t *testing.T) {
			held := c1HoldLookup(tc.answer)
			for i := 0; i < callers; i++ {
				go held.call()
			}
			c1WaitForBlocked(t, callers-1, c1LookupFrame, c1WaitFrame)
			close(held.release)

			held.expectResults(t, callers, tc.want)
			if n := len(held.started); n != 1 {
				t.Errorf("lookups = %d, want 1 for %d callers", n, callers)
			}
		})
	}
}

func TestChar_C1_ResultIsCachedThenUnmarkedThenWaitersWake(t *testing.T) {
	held := c1HoldLookup(c1Result{"nas.lan.", nil})
	r := held.resolver
	held.startLeaderAndWaiter(t)

	r.mu.RLock()
	close(held.release)
	c1WaitForBlocked(t, 1, c1LookupFrame, c1LockFrame)
	c1ExpectWaiterStillBlocked(t, "the result was cached")

	observed, resume := make(chan c1Published), make(chan struct{})
	go c1ObserveUnderReadLock(r, observed, resume)
	c1WaitForBlocked(t, 1, c1ObserverFrame, c1ReadLockFrame)
	r.mu.RUnlock()

	if got := <-observed; got != (c1Published{cached: true, inFlight: true}) {
		t.Errorf("after the first publishing step = %+v, want the result cached and still marked in flight", got)
	}
	c1WaitForBlocked(t, 1, c1LookupFrame, c1LockFrame)
	c1ExpectWaiterStillBlocked(t, "the in-flight marker was removed")
	close(resume)

	held.expectResults(t, 2, c1Result{"nas.lan", nil})
	c1ExpectOnlyCached(t, r, "nas.lan")
}
