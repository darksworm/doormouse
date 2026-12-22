package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	i1ShuttingDown = "info: Shutting down machine server due to inactivity"
	i1ShutDown     = "info: Machine server has been shut down"
	i1SSHCall      = "ssh: host=server.local user=admin key=/home/admin/.ssh/id_rsa command=shutdown -h now"
	i1CloseIdle    = "close idle connections, healthy=false"
	i1Inactive     = "info: Machine server has been inactive for 1h0m0s (threshold: 30m0s), shutting down"
)

var i1Schemes atomic.Int64

type i1Trace struct {
	*mockHealthChecker
	machine     *Machine
	events      []string
	sshErrs     map[string]error
	status      int
	httpTimeout time.Duration
	bodyCloses  int
}

type i1Body struct {
	io.Reader
	trace *i1Trace
}

func (b i1Body) Close() error {
	b.trace.bodyCloses++
	return nil
}

func (x *i1Trace) add(event string) { x.events = append(x.events, event) }

func (x *i1Trace) Info(msg string, args ...interface{}) {
	x.add("info: " + fmt.Sprintf(msg, args...))
}

func (x *i1Trace) Error(msg string, args ...interface{}) {
	x.add("error: " + fmt.Sprintf(msg, args...))
}

func (x *i1Trace) ExecuteCommand(host, user, keyPath, command string) error {
	x.add(fmt.Sprintf("ssh: host=%s user=%s key=%s command=%s", host, user, keyPath, command))
	return x.sshErrs[host]
}

func (x *i1Trace) CloseIdleConnections() {
	x.add(fmt.Sprintf("close idle connections, healthy=%v", i1Healthy(x.machine)))
}

func (x *i1Trace) RoundTrip(req *http.Request) (*http.Response, error) {
	if deadline, ok := req.Context().Deadline(); ok {
		x.httpTimeout = time.Until(deadline)
	}
	x.add("http: " + req.Method + " " + req.URL.Host + req.URL.RequestURI())
	return &http.Response{
		StatusCode: x.status,
		Status:     fmt.Sprintf("%d from the machine", x.status),
		Header:     http.Header{},
		Body:       i1Body{Reader: strings.NewReader("bye"), trace: x},
		Request:    req,
	}, nil
}

func (x *i1Trace) serveShutdownURL(status int) string {
	x.status = status
	scheme := fmt.Sprintf("i1trace%d", i1Schemes.Add(1))
	http.DefaultTransport.(*http.Transport).RegisterProtocol(scheme, x)
	return scheme + "://nas.local/shutdown?mode=off"
}

func i1Healthy(m *Machine) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.IsHealthy
}

func i1NewProxy(t *testing.T) (*testProxy, *i1Trace) {
	t.Helper()
	tp := newTestProxy(t, nil)
	tp.machine.IsHealthy = true
	trace := &i1Trace{mockHealthChecker: tp.health, machine: tp.machine, sshErrs: map[string]error{}}
	tp.svc.logger = trace
	tp.svc.healthChecker = trace
	tp.svc.sshExecutor = trace
	return tp, trace
}

func i1WantEvents(t *testing.T, trace *i1Trace, want ...string) {
	t.Helper()
	if len(trace.events) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(trace.events, want) {
		t.Errorf("events =\n  %s\nwant\n  %s", strings.Join(trace.events, "\n  "), strings.Join(want, "\n  "))
	}
}

func i1WantHealthy(t *testing.T, m *Machine, want bool) {
	t.Helper()
	if got := i1Healthy(m); got != want {
		t.Errorf("%s: IsHealthy = %v, want %v", m.Name, got, want)
	}
}

func i1WantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestChar_I1_ShutdownMachine_UnknownMachine(t *testing.T) {
	tp, trace := i1NewProxy(t)

	err := tp.svc.shutdownMachine("ghost")

	i1WantError(t, err, "unknown machine: ghost")
	i1WantEvents(t, trace)
	i1WantHealthy(t, tp.machine, true)
}

func TestChar_I1_ShutdownMachine_IncompleteConfig(t *testing.T) {
	tests := map[string]func(*MachineConfig){
		"no ssh host":         func(c *MachineConfig) { c.SSHHost = "" },
		"no ssh user":         func(c *MachineConfig) { c.SSHUser = "" },
		"no ssh key":          func(c *MachineConfig) { c.SSHKeyPath = "" },
		"no shutdown command": func(c *MachineConfig) { c.ShutdownCommand = "" },
	}
	for name, clearField := range tests {
		t.Run(name, func(t *testing.T) {
			tp, trace := i1NewProxy(t)
			clearField(tp.machine.Config)

			err := tp.svc.shutdownMachine(testMachineName)

			i1WantError(t, err, "machine server is missing SSH configuration or shutdown command or shutdown HTTP URL")
			i1WantEvents(t, trace)
			i1WantHealthy(t, tp.machine, true)
		})
	}
}

func TestChar_I1_ShutdownMachine_SSHSuccess(t *testing.T) {
	tp, trace := i1NewProxy(t)

	if err := tp.svc.shutdownMachine(testMachineName); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	i1WantEvents(t, trace, i1ShuttingDown, i1SSHCall, i1CloseIdle, i1ShutDown)
	i1WantHealthy(t, tp.machine, false)
}

func TestChar_I1_ShutdownMachine_SSHFailureReturnsTheExecutorError(t *testing.T) {
	tp, trace := i1NewProxy(t)
	refused := errors.New("connection refused")
	trace.sshErrs["server.local"] = refused

	err := tp.svc.shutdownMachine(testMachineName)

	if err != refused {
		t.Errorf("error = %v, want the executor error unwrapped", err)
	}
	i1WantEvents(t, trace, i1ShuttingDown, i1SSHCall,
		"error: Failed to shut down machine server: connection refused")
	i1WantHealthy(t, tp.machine, true)
}

func TestChar_I1_ShutdownMachine_HTTPWinsOverSSH(t *testing.T) {
	tests := map[string]func(*MachineConfig){
		"complete ssh config": func(*MachineConfig) {},
		"partial ssh config":  func(c *MachineConfig) { c.SSHUser = "" },
		"no ssh config": func(c *MachineConfig) {
			c.SSHHost, c.SSHUser, c.SSHKeyPath, c.ShutdownCommand = "", "", "", ""
		},
	}
	for name, prepare := range tests {
		t.Run(name, func(t *testing.T) {
			tp, trace := i1NewProxy(t)
			prepare(tp.machine.Config)
			tp.machine.Config.ShutdownHTTPUrl = trace.serveShutdownURL(200)

			if err := tp.svc.shutdownMachine(testMachineName); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			i1WantEvents(t, trace, i1ShuttingDown, "http: POST nas.local/shutdown?mode=off", i1CloseIdle, i1ShutDown)
			i1WantHealthy(t, tp.machine, false)
		})
	}
}

func TestChar_I1_ShutdownMachine_HTTPMethod(t *testing.T) {
	tests := map[string]string{
		"":       "POST",
		"DELETE": "DELETE",
		"put":    "put",
	}
	for configured, sent := range tests {
		t.Run("configured "+configured, func(t *testing.T) {
			tp, trace := i1NewProxy(t)
			tp.machine.Config.ShutdownHTTPUrl = trace.serveShutdownURL(200)
			tp.machine.Config.ShutdownHTTPMethod = configured

			if err := tp.svc.shutdownMachine(testMachineName); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			i1WantEvents(t, trace, i1ShuttingDown, "http: "+sent+" nas.local/shutdown?mode=off", i1CloseIdle, i1ShutDown)
		})
	}
}

func TestChar_I1_ShutdownMachine_HTTPInvalidMethod(t *testing.T) {
	tp, trace := i1NewProxy(t)
	tp.machine.Config.ShutdownHTTPUrl = trace.serveShutdownURL(200)
	tp.machine.Config.ShutdownHTTPMethod = "BAD METHOD"

	err := tp.svc.shutdownMachine(testMachineName)

	if err == nil || !strings.HasPrefix(err.Error(), "failed to create shutdown request: ") {
		t.Fatalf("error = %v, want a request creation error", err)
	}
	if errors.Unwrap(err) == nil {
		t.Errorf("error %v does not wrap its cause", err)
	}
	i1WantEvents(t, trace, i1ShuttingDown)
	i1WantHealthy(t, tp.machine, true)
}

func TestChar_I1_ShutdownMachine_HTTPUnreachable(t *testing.T) {
	tp, trace := i1NewProxy(t)
	tp.machine.Config.ShutdownHTTPUrl = fmt.Sprintf("http://127.0.0.1:%d/shutdown", freePort(t))

	err := tp.svc.shutdownMachine(testMachineName)

	if err == nil || !strings.HasPrefix(err.Error(), "failed to send shutdown request: ") {
		t.Fatalf("error = %v, want a request send error", err)
	}
	var cause *url.Error
	if !errors.As(err, &cause) {
		t.Errorf("error %v does not wrap the client error", err)
	}
	i1WantEvents(t, trace, i1ShuttingDown)
	i1WantHealthy(t, tp.machine, true)
}

var i1StatusCases = []struct {
	name     string
	okStatus int
	status   int
	wantErr  string
}{
	{"default, below 2xx", 0, 199, "shutdown request failed with status: 199 from the machine"},
	{"default, first 2xx", 0, 200, ""},
	{"default, last 2xx", 0, 299, ""},
	{"default, above 2xx", 0, 300, "shutdown request failed with status: 300 from the machine"},
	{"default, server error", 0, 500, "shutdown request failed with status: 500 from the machine"},
	{"explicit 202 met", 202, 202, ""},
	{"explicit 202, got another 2xx", 202, 204, "shutdown request failed with status: 204 from the machine"},
	{"explicit 503 met", 503, 503, ""},
}

func TestChar_I1_ShutdownMachine_HTTPStatus(t *testing.T) {
	for _, tt := range i1StatusCases {
		t.Run(tt.name, func(t *testing.T) {
			tp, trace := i1NewProxy(t)
			tp.machine.Config.ShutdownHTTPUrl = trace.serveShutdownURL(tt.status)
			tp.machine.Config.ShutdownHTTPOKStatus = tt.okStatus

			err := tp.svc.shutdownMachine(testMachineName)

			sent := []string{i1ShuttingDown, "http: POST nas.local/shutdown?mode=off"}
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				i1WantEvents(t, trace, append(sent, i1CloseIdle, i1ShutDown)...)
			} else {
				i1WantError(t, err, tt.wantErr)
				i1WantEvents(t, trace, sent...)
			}
			i1WantHealthy(t, tp.machine, tt.wantErr != "")
			if trace.bodyCloses != 1 {
				t.Errorf("response body closed %d time(s), want 1", trace.bodyCloses)
			}
		})
	}
}

func TestChar_I1_ShutdownMachine_HTTPTimeoutIsTenSeconds(t *testing.T) {
	tp, trace := i1NewProxy(t)
	tp.machine.Config.ShutdownHTTPUrl = trace.serveShutdownURL(200)

	if err := tp.svc.shutdownMachine(testMachineName); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if trace.httpTimeout <= 5*time.Second || trace.httpTimeout > 10*time.Second {
		t.Errorf("time left for the request = %v, want just under 10s", trace.httpTimeout)
	}
}

func TestChar_I1_CheckInactiveMachines_SSHFailureIsLoggedTwice(t *testing.T) {
	tp, trace := i1NewProxy(t)
	tp.machine.Config.InactivityThreshold = 30 * time.Minute
	tp.clock.Advance(time.Hour)
	trace.sshErrs["server.local"] = errors.New("connection refused")

	tp.svc.checkInactiveMachines()

	i1WantEvents(t, trace, i1Inactive, i1ShuttingDown, i1SSHCall,
		"error: Failed to shut down machine server: connection refused",
		"error: Failed to shut down inactive machine server: connection refused")
	i1WantHealthy(t, tp.machine, true)
}

func TestChar_I1_CheckInactiveMachines_HTTPFailureIsLoggedOnce(t *testing.T) {
	tp, trace := i1NewProxy(t)
	tp.machine.Config.InactivityThreshold = 30 * time.Minute
	tp.machine.Config.ShutdownHTTPUrl = trace.serveShutdownURL(500)
	tp.clock.Advance(time.Hour)

	tp.svc.checkInactiveMachines()

	i1WantEvents(t, trace, i1Inactive, i1ShuttingDown, "http: POST nas.local/shutdown?mode=off",
		"error: Failed to shut down inactive machine server: shutdown request failed with status: 500 from the machine")
	i1WantHealthy(t, tp.machine, true)
}

const i1Threshold = 30 * time.Minute

var i1DueCases = []struct {
	name      string
	threshold time.Duration
	idle      time.Duration
	prepare   func(*Machine)
	wantLine  string
}{
	{name: "no threshold", idle: 48 * time.Hour},
	{name: "unhealthy", threshold: i1Threshold, idle: time.Hour, prepare: func(m *Machine) { m.IsHealthy = false }},
	{name: "one open connection", threshold: i1Threshold, idle: time.Hour, prepare: func(m *Machine) { m.openConns = 1 }},
	{name: "exactly at the threshold", threshold: i1Threshold, idle: i1Threshold},
	{name: "1 ns over the threshold", threshold: i1Threshold, idle: i1Threshold + 1,
		wantLine: "info: Machine server has been inactive for 30m0s (threshold: 30m0s), shutting down"},
	{name: "idle time is rounded, the threshold is not", threshold: 90500 * time.Millisecond, idle: time.Hour + 600*time.Millisecond,
		wantLine: "info: Machine server has been inactive for 1h0m1s (threshold: 1m30.5s), shutting down"},
}

func TestChar_I1_CheckInactiveMachines_WhenIsAMachineDue(t *testing.T) {
	for _, tt := range i1DueCases {
		t.Run(tt.name, func(t *testing.T) {
			tp, trace := i1NewProxy(t)
			tp.machine.Config.InactivityThreshold = tt.threshold
			if tt.prepare != nil {
				tt.prepare(tp.machine)
			}
			healthyBefore := i1Healthy(tp.machine)
			tp.clock.Advance(tt.idle)

			tp.svc.checkInactiveMachines()

			if tt.wantLine == "" {
				i1WantEvents(t, trace)
				i1WantHealthy(t, tp.machine, healthyBefore)
				return
			}
			i1WantEvents(t, trace, tt.wantLine, i1ShuttingDown, i1SSHCall, i1CloseIdle, i1ShutDown)
			i1WantHealthy(t, tp.machine, false)
		})
	}
}

type i1MachineKind struct {
	name        string
	prepare     func(*Machine)
	sshErr      error
	wantCalls   int
	wantHealthy bool
}

var i1MachineKinds = []i1MachineKind{
	{name: "nothreshold", prepare: func(m *Machine) { m.Config.InactivityThreshold = 0 }, wantHealthy: true},
	{name: "unhealthy", prepare: func(m *Machine) { m.IsHealthy = false }},
	{name: "busy", prepare: func(m *Machine) { m.openConns = 1 }, wantHealthy: true},
	{name: "active", prepare: func(m *Machine) { m.LastActivity = m.LastActivity.Add(time.Hour) }, wantHealthy: true},
	{name: "failing", prepare: func(*Machine) {}, sshErr: errors.New("connection refused"), wantCalls: 1, wantHealthy: true},
	{name: "due", prepare: func(*Machine) {}, wantCalls: 1},
}

func (k i1MachineKind) newMachine(tp *testProxy, name string) *Machine {
	cfg := *tp.machine.Config
	cfg.InactivityThreshold = i1Threshold
	cfg.SSHHost = name
	m := &Machine{Name: name, Config: &cfg, IsHealthy: true, LastActivity: tp.clock.Now()}
	k.prepare(m)
	return m
}

func (x *i1Trace) sshCallsPerHost() map[string]int {
	calls := map[string]int{}
	for _, event := range x.events {
		if rest, ok := strings.CutPrefix(event, "ssh: host="); ok {
			host, _, _ := strings.Cut(rest, " ")
			calls[host]++
		}
	}
	return calls
}

func TestChar_I1_CheckInactiveMachines_OneMachineNeverStopsTheOthers(t *testing.T) {
	const perKind = 8
	tp, trace := i1NewProxy(t)
	machines := map[string]*Machine{}
	kindOf := map[string]i1MachineKind{}
	for i := 0; i < perKind*len(i1MachineKinds); i++ {
		kind := i1MachineKinds[i%len(i1MachineKinds)]
		name := fmt.Sprintf("%s-%d", kind.name, i)
		machines[name] = kind.newMachine(tp, name)
		kindOf[name] = kind
		trace.sshErrs[name] = kind.sshErr
	}
	tp.svc.config.Machines = machines
	tp.clock.Advance(time.Hour)

	tp.svc.checkInactiveMachines()

	calls := trace.sshCallsPerHost()
	for name, kind := range kindOf {
		if calls[name] != kind.wantCalls {
			t.Errorf("%s: %d shutdown command(s), want %d", name, calls[name], kind.wantCalls)
		}
		i1WantHealthy(t, machines[name], kind.wantHealthy)
	}
}

func TestChar_I1_CheckInactiveMachines_NegativeThreshold(t *testing.T) {
	tests := map[string]struct {
		prepare     func(*Machine)
		wantEvents  []string
		wantHealthy bool
	}{
		"idle": {
			prepare: func(*Machine) {},
			wantEvents: []string{
				"info: Machine server has been inactive for 0s (threshold: -1m0s), shutting down",
				i1ShuttingDown, i1SSHCall, i1CloseIdle, i1ShutDown,
			},
		},
		"one open connection": {prepare: func(m *Machine) { m.openConns = 1 }, wantHealthy: true},
		"unhealthy":           {prepare: func(m *Machine) { m.IsHealthy = false }},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			tp, trace := i1NewProxy(t)
			tp.machine.Config.InactivityThreshold = -time.Minute
			tt.prepare(tp.machine)

			tp.svc.checkInactiveMachines()

			i1WantEvents(t, trace, tt.wantEvents...)
			i1WantHealthy(t, tp.machine, tt.wantHealthy)
		})
	}
}
