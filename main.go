package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
)

type HealthChecker interface {
	Check(ctx context.Context, endpoint, host, source string) bool
	StartBackgroundChecks(ctx context.Context, machines map[string]*Machine, routes []*Route, interval time.Duration)
	WaitForInitialChecks(ctx context.Context) error
	CloseIdleConnections()
}

type WOLSender interface {
	// SendWOL sends one magic packet. ctx bounds the send path, including any
	// DNS resolution of broadcastIP: a slow lookup must not keep the caller -
	// a shared wake that later requests join - running past its deadline.
	SendWOL(ctx context.Context, macAddr, broadcastIP string, port int) error
}

type SSHExecutor interface {
	ExecuteCommand(host, user, keyPath, command string) error
}

type Logger interface {
	Info(msg string, args ...interface{})
	Error(msg string, args ...interface{})
}

const tcpScheme = "tcp://"

var version = "dev"

const shutdownGrace = 15 * time.Second

const healthCheckTimeout = 5 * time.Second

type Ticker interface {
	C() <-chan time.Time
	Stop()
}

type Clock interface {
	Now() time.Time
	NewTicker(d time.Duration) Ticker
	After(d time.Duration) <-chan time.Time
}

type RealClock struct{}

func (RealClock) Now() time.Time                         { return time.Now() }
func (RealClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
func (RealClock) NewTicker(d time.Duration) Ticker       { return &realTicker{time.NewTicker(d)} }

type realTicker struct{ t *time.Ticker }

func (r *realTicker) C() <-chan time.Time { return r.t.C }
func (r *realTicker) Stop()               { r.t.Stop() }

// Config structs
type Config struct {
	Port                  string         `toml:"port"`
	Timeout               string         `toml:"timeout"`
	StartupTime           string         `toml:"startup_time,omitempty"`
	RequestHeaderTimeout  string         `toml:"request_header_timeout,omitempty"`
	ResponseHeaderTimeout string         `toml:"response_header_timeout,omitempty"`
	ServerReadTimeout     string         `toml:"server_read_timeout,omitempty"`
	ServerWriteTimeout    string         `toml:"server_write_timeout,omitempty"`
	ServerIdleTimeout     string         `toml:"server_idle_timeout,omitempty"`
	ClientHostnameLookup  *bool          `toml:"client_hostname_lookup,omitempty"`
	PollInterval          string         `toml:"poll_interval"`
	HealthCheckInterval   string         `toml:"health_check_interval"`
	HealthCacheDuration   string         `toml:"health_cache_duration"`
	SSLCertificate        string         `toml:"ssl_certificate,omitempty"`
	SSLCertificateKey     string         `toml:"ssl_certificate_key,omitempty"`
	Targets               []Target       `toml:"targets,omitempty"` // legacy, superseded by machines + routes
	Machines              []MachineEntry `toml:"machines,omitempty"`
	Routes                []RouteEntry   `toml:"routes,omitempty"`
}

// MachineEntry is a [[machines]] block as written in the config file.
type MachineEntry struct {
	Name                    string           `toml:"name"`
	MacAddress              string           `toml:"mac_address,omitempty"`
	BroadcastIP             string           `toml:"broadcast_ip,omitempty"`
	WolPort                 int              `toml:"wol_port,omitempty"`
	Interfaces              []InterfaceEntry `toml:"interfaces,omitempty"`
	WolBurstCount           int              `toml:"wol_burst_count,omitempty"`
	WakeTimeout             string           `toml:"wake_timeout,omitempty"`
	WakeHealthCheckInterval string           `toml:"wake_health_check_interval,omitempty"`
	HealthCheck             string           `toml:"health_check,omitempty"`
	SSHHost                 string           `toml:"ssh_host,omitempty"`
	SSHUser                 string           `toml:"ssh_user,omitempty"`
	SSHKeyPath              string           `toml:"ssh_key_path,omitempty"`
	ShutdownCommand         string           `toml:"shutdown_command,omitempty"`
	ShutdownHTTPUrl         string           `toml:"shutdown_http_url,omitempty"`
	ShutdownHTTPMethod      string           `toml:"shutdown_http_method,omitempty"`
	ShutdownHTTPOKStatus    int              `toml:"shutdown_http_ok_status,omitempty"`
	InactivityThreshold     string           `toml:"inactivity_threshold,omitempty"`
}

type InterfaceEntry struct {
	MacAddress  string `toml:"mac_address"`
	BroadcastIP string `toml:"broadcast_ip,omitempty"`
}

type RouteEntry struct {
	Machine      string `toml:"machine"`
	Hostname     string `toml:"hostname,omitempty"`
	ListenPort   int    `toml:"listen_port,omitempty"`
	Destination  string `toml:"destination,omitempty"`
	HealthCheck  string `toml:"health_check,omitempty"`
	PreserveHost bool   `toml:"preserve_host,omitempty"`
}

type Target struct {
	Name                 string `toml:"name"`
	Hostname             string `toml:"hostname"`
	Destination          string `toml:"destination"`
	HealthEndpoint       string `toml:"health_endpoint"`
	MacAddress           string `toml:"mac_address"`
	BroadcastIP          string `toml:"broadcast_ip"`
	WolPort              int    `toml:"wol_port"`
	SSHHost              string `toml:"ssh_host"`
	SSHUser              string `toml:"ssh_user"`
	SSHKeyPath           string `toml:"ssh_key_path"`
	ShutdownCommand      string `toml:"shutdown_command"`
	ShutdownHTTPUrl      string `toml:"shutdown_http_url"`
	ShutdownHTTPMethod   string `toml:"shutdown_http_method"`
	ShutdownHTTPOKStatus int    `toml:"shutdown_http_ok_status"`
	InactivityThreshold  string `toml:"inactivity_threshold"`
}

// Machine is a host that is woken, health-checked and shut down as one unit,
// however many routes point at it.
type MachineConfig struct {
	// Interfaces are the network interfaces a magic packet is sent to. Any one of
	// them may be the one that can wake the box, so every wake tries them all.
	Interfaces              []WOLInterface
	WolPort                 int
	WolBurstCount           int           // WOL packets per burst (1-10, 0 = default)
	WakeTimeout             time.Duration // per-machine wake bound (0 = global timeout)
	WakeHealthCheckInterval time.Duration // fixed wake poll (0 = adaptive halving)
	HealthCheck             string
	SSHHost                 string
	SSHUser                 string
	SSHKeyPath              string
	ShutdownCommand         string
	ShutdownHTTPUrl         string
	ShutdownHTTPMethod      string
	ShutdownHTTPOKStatus    int
	InactivityThreshold     time.Duration
}

type WOLInterface struct {
	MacAddress  string
	BroadcastIP string
}

type Route struct {
	Name         string
	Machine      *Machine
	Hostname     string
	ListenPort   int
	Destination  string
	HealthCheck  string
	PreserveHost bool

	IsReady   bool
	LastCheck time.Time
	mu        sync.RWMutex
}

func (r *Route) IsTCP() bool { return r.ListenPort != 0 }

func (r *Route) healthCheckHost() string {
	if r.PreserveHost {
		return r.Hostname
	}
	return ""
}

type routing struct {
	machines     map[string]*Machine
	routes       []*Route
	byHostname   map[string]*Route
	byListenPort map[int]*Route
}

type ProxyConfig struct {
	Port                  string
	Timeout               time.Duration
	StartupTime           time.Duration
	RequestHeaderTimeout  time.Duration
	ResponseHeaderTimeout time.Duration
	ServerReadTimeout     time.Duration
	ServerWriteTimeout    time.Duration
	ServerIdleTimeout     time.Duration
	ClientHostnameLookup  bool
	PollInterval          time.Duration
	HealthCheckInterval   time.Duration
	HealthCacheDuration   time.Duration
	Machines              map[string]*Machine
	Routes                []*Route
	RoutesByHostname      map[string]*Route
	RoutesByListenPort    map[int]*Route
	SSLCertificate        string
	SSLCertificateKey     string
}

type Machine struct {
	Name         string
	Config       *MachineConfig
	IsHealthy    bool
	LastCheck    time.Time
	IsWaking     bool
	wakeGen      int       // monotonically increasing generation counter for wake operations
	wake         *wakeInfo // in-flight (or most recently completed) wake generation
	LastActivity time.Time
	openConns    int
	// wolFailures holds the interfaces already reported as unreachable during
	// the current wake, so a dead one is logged once and not on every resend.
	wolFailures map[string]bool
	mu          sync.RWMutex
}

// wakeInfo carries the completion state of one wake generation. The error is
// published and the done channel is closed in the same critical section
// (finishWake), so a waiter that observes done always reads the result of the
// exact generation it joined - even if a new wake has already started by
// then.
type wakeInfo struct {
	gen  int
	done chan struct{}
	err  error
}

// openConnections reports how many forwarded connections are currently open. A
// long-lived idle connection — an ssh session is the motivating case — moves no
// bytes, so LastActivity alone cannot tell the machine is still in use.
func (m *Machine) openConnections() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.openConns
}

func (m *Machine) holdConnection() {
	m.mu.Lock()
	m.openConns++
	m.mu.Unlock()
}

func (m *Machine) releaseConnection(now time.Time) {
	m.mu.Lock()
	if m.openConns > 0 {
		m.openConns--
	}
	m.LastActivity = now
	m.mu.Unlock()
}

type UDPWOLSender struct {
	logger Logger
}

func NewUDPWOLSender(logger Logger) *UDPWOLSender {
	return &UDPWOLSender{logger: logger}
}

type DefaultSSHExecutor struct {
	logger     Logger
	startLimit time.Duration
}

func NewDefaultSSHExecutor(logger Logger) *DefaultSSHExecutor {
	return &DefaultSSHExecutor{logger: logger, startLimit: sshStartLimit}
}

func (s *DefaultSSHExecutor) ExecuteCommand(host, user, keyPath, command string) error {
	config, err := sshClientConfig(user, keyPath)
	if err != nil {
		return err
	}

	session, err := openSSHSession(host, config, s.startLimit)
	if err != nil {
		return err
	}
	defer session.Close()

	s.logger.Info("Executing SSH command on %s@%s: %s", user, host, command)
	output, err := session.runWithoutLimitOnceStarted(command)
	if err != nil {
		return fmt.Errorf("command execution failed: %w, output: %s", err, output)
	}

	s.logger.Info("SSH command executed successfully on %s@%s, output: %s", user, host, output)
	return nil
}

func (w *UDPWOLSender) SendWOL(ctx context.Context, macAddr, broadcastIP string, port int) error {
	// Parse MAC address
	mac, err := net.ParseMAC(macAddr)
	if err != nil {
		return fmt.Errorf("invalid MAC address: %w", err)
	}

	// Create magic packet
	packet := w.createMagicPacket(mac)

	// Send UDP packet
	addr, err := resolveUDPAddr(ctx, fmt.Sprintf("%s:%d", broadcastIP, port))
	if err != nil {
		return fmt.Errorf("failed to resolve UDP address: %w", err)
	}

	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return fmt.Errorf("failed to dial UDP: %w", err)
	}
	defer conn.Close()

	_, err = conn.Write(packet)
	if err != nil {
		return fmt.Errorf("failed to send WOL packet: %w", err)
	}

	w.logger.Info("WOL packet sent to %s via %s:%d", macAddr, broadcastIP, port)
	return nil
}

func (w *UDPWOLSender) createMagicPacket(mac net.HardwareAddr) []byte {
	var packet bytes.Buffer

	// 6 bytes of 0xFF
	for i := 0; i < 6; i++ {
		packet.WriteByte(0xFF)
	}

	// 16 repetitions of the MAC address
	for i := 0; i < 16; i++ {
		packet.Write(mac)
	}
	return packet.Bytes()
}

// resolveUDPAddr resolves an address like net.ResolveUDPAddr but honours ctx
// while doing it: a broadcast_ip that is a hostname must not be able to run
// the send past the caller's deadline. A hanging DNS lookup would otherwise
// keep the shared wake in flight, and later requests would keep joining it.
func resolveUDPAddr(ctx context.Context, address string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) == nil {
		// PreferGo makes the resolver honour the context; the cgo resolver
		// would block on the system's own DNS schedule instead.
		ips, err := (&net.Resolver{PreferGo: true}).LookupHost(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no address found for %q", host)
		}
		host = ips[0]
	}
	return net.ResolveUDPAddr("udp", net.JoinHostPort(host, port))
}

// Main proxy service
type ProxyService struct {
	config         *ProxyConfig
	healthChecker  HealthChecker
	wolSender      WOLSender
	sshExecutor    SSHExecutor
	clientResolver *clientResolver
	logger         Logger
	clock          Clock
}

func NewProxyService(
	config *ProxyConfig,
	healthChecker HealthChecker,
	wolSender WOLSender,
	sshExecutor SSHExecutor,
	logger Logger,
	clock Clock,
) *ProxyService {
	return &ProxyService{
		config:         config,
		healthChecker:  healthChecker,
		wolSender:      wolSender,
		sshExecutor:    sshExecutor,
		clientResolver: newClientResolver(config.ClientHostnameLookup),
		logger:         logger,
		clock:          clock,
	}
}

func (p *ProxyService) healthCacheStatus(machine *Machine) (cached bool, reason string) {
	machine.mu.RLock()
	defer machine.mu.RUnlock()

	if !machine.IsHealthy {
		if machine.LastCheck.IsZero() {
			return false, "no prior health check"
		}
		return false, fmt.Sprintf(
			"marked unhealthy (last check %v ago)",
			p.clock.Now().Sub(machine.LastCheck).Round(time.Second),
		)
	}

	age := p.clock.Now().Sub(machine.LastCheck)
	if age > p.config.HealthCacheDuration {
		return false, fmt.Sprintf(
			"cached health expired (last check %v ago, cache duration %v)",
			age.Round(time.Second), p.config.HealthCacheDuration,
		)
	}

	return true, ""
}

// defaultWOLBurstCount is how many magic packets a burst carries when the
// machine does not configure wol_burst_count. A single packet is easy to lose
// to a sleeping NIC or a switch that has not refreshed its ARP entry yet, so
// each wake cycle sends a short burst instead.
const defaultWOLBurstCount = 3

// wolBurstInterval is the spacing between the packets of one burst.
const wolBurstInterval = 500 * time.Millisecond

// effectiveBurstCount is how many packets a burst of this machine carries,
// after applying the configured default and the 1-10 clamp.
func effectiveBurstCount(m *Machine) int {
	count := m.Config.WolBurstCount
	if count == 0 {
		count = defaultWOLBurstCount
	}
	if count < 1 {
		count = 1
	} else if count > 10 {
		count = 10
	}
	return count
}

// initialBurstDuration is how long the first burst occupies before the
// startup_time quiet period can start: the packets go out wolBurstInterval
// apart, so a burst of N packets spans (N-1) intervals. Config validation
// reserves this much of every machine's wake budget.
func initialBurstDuration(m *Machine) time.Duration {
	return time.Duration(effectiveBurstCount(m)-1) * wolBurstInterval
}

// wakeCheckReserve is held back from the pre-wake health check so that a
// budget still leaves room for a confirmation check after the first burst:
// a probe that runs to the deadline makes the wake fail without a single
// packet ever having been sent.
const wakeCheckReserve = 2 * time.Second

// wakeAndWait makes sure a wake is in flight for the machine, then makes the
// caller wait for its outcome bounded by the caller's ctx. The wake itself is
// owned by the proxy, not by any request: it runs in its own goroutine on a
// background context (see runWake), so it keeps going even if the client that
// triggered it - or every client - times out, disconnects, or the proxy is
// asked to shut down. All requests (the one that started the wake and any
// that join it) merely wait on the shared completion channel of the same wake
// generation; a client that leaves only stops waiting, it never cancels the
// wake.
func (p *ProxyService) wakeAndWait(ctx context.Context, machine *Machine) error {
	var info *wakeInfo
	machine.mu.Lock()
	if machine.IsWaking {
		info = machine.wake
		machine.mu.Unlock()
		p.logger.Info("Machine %s wake already in progress, joining existing wait (gen=%d)",
			machine.Name, info.gen)
	} else {
		machine.wakeGen++
		machine.IsWaking = true
		machine.LastActivity = p.clock.Now()
		machine.wolFailures = nil
		info = &wakeInfo{gen: machine.wakeGen, done: make(chan struct{})}
		machine.wake = info
		machine.mu.Unlock()

		p.logger.Info("Machine %s is down, starting wake (gen=%d)", machine.Name, info.gen)
		go p.runWake(machine, info)
	}
	return p.joinWake(ctx, machine, info)
}

// runWake performs the actual wake (health check first, then WOL bursts and
// health polling) for one generation, fully detached from any request context.
// Clients routinely time out long before a machine can boot, so the wake must
// outlive them: it runs on a fresh background context bounded only by the
// (per-machine) wake timeout, and it always reaches finishWake, which releases
// every waiter and clears IsWaking. waitForWake owns all packet sending, and
// sends none at all if the machine turns out to be up already.
func (p *ProxyService) runWake(machine *Machine, info *wakeInfo) {
	p.logger.Info("WOL wake started for %s (gen=%d)", machine.Name, info.gen)

	wakeCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.finishWake(machine, info, p.waitForWake(wakeCtx, machine, info.gen))
}

// finishWake publishes the outcome of a wake generation, clears IsWaking and
// releases every waiter in one critical section, so no new wake generation
// can start in between the state update and the close of done: joiners that
// wake up on done always observe the result of the generation they joined.
func (p *ProxyService) finishWake(machine *Machine, info *wakeInfo, err error) {
	machine.mu.Lock()
	if machine.wakeGen == info.gen {
		machine.IsWaking = false
	}
	info.err = err
	machine.mu.Unlock()
	close(info.done)
}

// joinWake makes a request wait for one wake generation to finish, bounded by
// the request's ctx. A result of ctx.Err() only means "this client stopped
// waiting"; the wake itself keeps running (runWake is detached from the
// request), so the machine is still confirmed even if every client gave up.
func (p *ProxyService) joinWake(ctx context.Context, machine *Machine, info *wakeInfo) error {
	if info == nil {
		return fmt.Errorf("no in-flight wake to join for %s", machine.Name)
	}

	select {
	case <-info.done:
		// finishWake published info.err in the same critical section that
		// cleared IsWaking, before closing done: it always describes this
		// generation, even if a new wake has already started meanwhile. The
		// health cache must not second-guess that result - a background check
		// flipping IsHealthy after the wake ended would otherwise turn the
		// outcome this caller joined into something else.
		if info.err != nil {
			return info.err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// sendWOL sends a magic packet to every interface of the machine. The proxy
// cannot know which interface is able to wake the box, so one that fails must
// not stop the others: it is an error only when no packet went out at all.
// ctx bounds the send path - including DNS resolution of a hostname
// broadcastIP - with the wake deadline.
func (p *ProxyService) sendWOL(ctx context.Context, machine *Machine) error {
	interfaces := machine.Config.Interfaces
	if len(interfaces) == 0 {
		return fmt.Errorf("machine %s has no mac_address to send a WOL packet to", machine.Name)
	}

	type failure struct {
		iface WOLInterface
		err   error
	}
	var failures []failure
	for _, iface := range interfaces {
		err := p.wolSender.SendWOL(ctx, iface.MacAddress, iface.BroadcastIP, machine.Config.WolPort)
		if err != nil {
			failures = append(failures, failure{iface, err})
		}
	}

	if len(failures) == len(interfaces) {
		errs := make([]error, 0, len(failures))
		for _, f := range failures {
			errs = append(errs, fmt.Errorf("%s: %w", f.iface.MacAddress, f.err))
		}
		return errors.Join(errs...)
	}
	for _, f := range failures {
		p.reportWOLFailure(machine, f.iface, f.err)
	}
	return nil
}

// reportWOLFailure logs an interface that could not be sent a packet, once per
// wake. Packets are resent every 500ms, and an interface that is unreachable now
// will be unreachable on every one of them.
func (p *ProxyService) reportWOLFailure(machine *Machine, iface WOLInterface, err error) {
	machine.mu.Lock()
	reported := machine.wolFailures[iface.MacAddress]
	if !reported {
		if machine.wolFailures == nil {
			machine.wolFailures = make(map[string]bool)
		}
		machine.wolFailures[iface.MacAddress] = true
	}
	machine.mu.Unlock()

	if !reported {
		p.logger.Error("Failed to send WOL packet to interface %s of %s, carrying on with the others: %v",
			iface.MacAddress, machine.Name, err)
	}
}

// waitForWake brings the machine up. It first runs one health check before any
// packet is sent: a stale health cache does not mean the machine is down, and a
// machine that is already up should not pay for a burst and a startup quiet
// period. Only if that check fails does the polling loop start, and each cycle
// there is: send a burst of burstCount packets 500ms apart, THEN wait
// waitDuration, and only THEN perform a single health check. Checking health
// immediately after a burst is pointless - the machine hasn't had time to
// boot - so the check waits out the quiet period, unless waiting it all would
// run past the wake deadline, in which case the check lands at once.
//
// Every packet of a burst goes to every interface of the machine (sendWOL):
// the proxy cannot know which one wakes the box. The first burst is the
// fail-fast gate: if not one packet could be sent to not one interface,
// waiting cannot help and the wake fails at once. A burst that fails only
// later is logged and the wait goes on - packets already delivered may still
// boot the machine.
//
// The first loop wait starts at startup_time (a machine that just got its WOL
// packet cannot answer a health check yet). The interval between subsequent
// checks is either:
//   - adaptive (default): halved on every retry, floored at 500ms
//     (30s, 15s, 7.5s, ...), which converges quickly once the machine is
//     close to being up; or
//   - fixed: the machine's wake_health_check_interval (e.g. 2s), which spots
//     a booted machine within one interval (also floored at 500ms).
//
// The whole operation is bounded by the machine's wake timeout (its
// wake_timeout, or the global timeout when the machine does not override it) -
// deliberately independent of any client request's deadline. Health probes run
// on a context that expires with that budget, no burst starts once the budget
// is spent, and a quiet period that would run past the deadline is cut short
// once, so a check can still land in time.
func (p *ProxyService) waitForWake(ctx context.Context, machine *Machine, wakeGen int) error {
	wakeTimeout := p.config.Timeout
	if machine.Config.WakeTimeout > 0 {
		wakeTimeout = machine.Config.WakeTimeout
	}
	checkInterval := machine.Config.WakeHealthCheckInterval

	timeout := p.clock.After(wakeTimeout)
	wakeStartTime := p.clock.Now()
	waitDuration := p.config.StartupTime

	burstCount := effectiveBurstCount(machine)
	burstInterval := wolBurstInterval

	// Probes and sends run on a context that dies with the wake budget,
	// detached from any client: a probe still running when the budget runs out
	// must not be able to complete the wake, and a slow probe against a
	// sleeping host must not eat the budget the bursts need.
	deadlineCtx, cancelDeadline := context.WithTimeout(ctx, wakeTimeout)
	defer cancelDeadline()

	// One check before anything is sent. The health cache goes stale on
	// purpose (health_cache_duration is shorter than health_check_interval), so
	// "no fresh proof it is up" is not "it is down". Without this, a request
	// for an awake machine whose entry aged out fires a burst it does not need
	// and then waits startup_time before looking - about 31s with the defaults,
	// which is longer than most clients are willing to wait.
	//
	// The check is capped below the full budget: it has to leave room for the
	// first burst and a confirmation check inside it, or a slow probe would
	// fail the wake without a single packet ever going out. A budget too tight
	// for that skips the check and goes straight to packets.
	if preBudget := wakeTimeout - initialBurstDuration(machine) - wakeCheckReserve; preBudget > 0 {
		preCtx, cancelPre := context.WithTimeout(deadlineCtx, preBudget)
		up := p.healthChecker.Check(preCtx, machine.Config.HealthCheck, "", "wake")
		cancelPre()
		if up {
			machine.mu.Lock()
			machine.IsHealthy = true
			machine.LastCheck = p.clock.Now()
			machine.mu.Unlock()

			p.logger.Info("Machine %s answers a health check before any WOL was sent, no wake needed (gen=%d)",
				machine.Name, wakeGen)
			return nil
		}
	}

	// sendWOLBurst sends burstCount packets burstInterval apart, each one to
	// every interface of the machine (sendWOL). It fails the wake only when
	// the FIRST burst could not send a single packet to a single interface:
	// nothing went out, so waiting cannot help. It returns early (with the
	// cancellation cause) if the context is cancelled or the wake times out
	// mid-burst.
	sendWOLBurst := func(first bool) error {
		// A cancelled wake sends nothing, not even the first packet.
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		sent := 0
		var lastErr error
		for i := 0; i < burstCount; i++ {
			if err := p.sendWOL(deadlineCtx, machine); err != nil {
				lastErr = err
				p.logger.Error("Failed to send WOL packet during burst (%d/%d) to %s: %v",
					i+1, burstCount, machine.Name, err)
			} else {
				sent++
				p.logger.Info("Sent WOL burst packet %d/%d to %s",
					i+1, burstCount, machine.Name)
			}
			if i < burstCount-1 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-timeout:
					return fmt.Errorf("timeout waiting for %s to wake up after %v",
						machine.Name, wakeTimeout)
				case <-p.clock.After(burstInterval):
				}
			}
		}
		if first && sent == 0 {
			return fmt.Errorf("no WOL packet could be sent to any interface of %s: %w",
				machine.Name, lastErr)
		}
		return nil
	}

	firstBurst := true
	// skippedWait marks that the deadline already cut one quiet period short.
	// Later cycles keep the configured wait even when it no longer fits: the
	// timeout ends the wake at the deadline either way, and a fast-failing
	// check must not turn the loop into a packet-and-check storm.
	skippedWait := false
	for {
		// The budget may already be spent: a slow probe can run up to the
		// deadline itself. Starting a burst nobody can confirm inside the
		// budget only delays the timeout.
		select {
		case <-timeout:
			return fmt.Errorf("timeout waiting for %s to wake up after %v",
				machine.Name, wakeTimeout)
		default:
		}

		if err := sendWOLBurst(firstBurst); err != nil {
			return err
		}
		firstBurst = false

		// The quiet period only helps while it fits inside the budget: if
		// waiting it out would run past the deadline, check now instead - the
		// machine has already had the burst's worth of time to boot. This
		// happens at most once per wake: later cycles keep the configured
		// wait even when it no longer fits, and the timeout ends the wake.
		// The subtraction (rather than elapsed+wait) cannot overflow on an
		// enormous configured duration.
		wait := waitDuration
		if !skippedWait {
			if remaining := wakeTimeout - p.clock.Now().Sub(wakeStartTime); wait > remaining {
				wait = 0
				skippedWait = true
			}
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timeout:
				return fmt.Errorf("timeout waiting for %s to wake up after %v",
					machine.Name, wakeTimeout)
			case <-p.clock.After(wait):
			}
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timeout:
				return fmt.Errorf("timeout waiting for %s to wake up after %v",
					machine.Name, wakeTimeout)
			default:
			}
		}

		if p.healthChecker.Check(deadlineCtx, machine.Config.HealthCheck, "", "wake") {
			machine.mu.Lock()
			machine.IsHealthy = true
			machine.LastCheck = p.clock.Now()
			machine.mu.Unlock()

			// The machine answered, but if the budget ran out first this
			// generation still ends in timeout - the budget is what waiters
			// were promised. The refreshed cache serves the next request.
			select {
			case <-timeout:
				return fmt.Errorf("timeout waiting for %s to wake up after %v",
					machine.Name, wakeTimeout)
			default:
			}

			wakeDuration := p.clock.Now().Sub(wakeStartTime)
			p.logger.Info("Machine %s woke up after %v (gen=%d)",
				machine.Name, wakeDuration, wakeGen)
			return nil
		}

		if checkInterval > 0 {
			if checkInterval < 500*time.Millisecond {
				checkInterval = 500 * time.Millisecond
			}
			waitDuration = checkInterval
		} else {
			waitDuration = waitDuration / 2
			if waitDuration < 500*time.Millisecond {
				waitDuration = 500 * time.Millisecond
			}
		}
	}
}

// LoadConfig reads and validates the TOML configuration file at filename,
// filling in defaults for every optional setting, and returns the resolved
// ProxyConfig.
func LoadConfig(filename string, clock Clock) (*ProxyConfig, error) {
	var config Config
	meta, err := toml.DecodeFile(filename, &config)
	if err != nil {
		return nil, err
	}

	// A key the struct does not claim is almost always a typo, and decoding leaves
	// the field at its zero value — which is how a config ends up with, say, no
	// health check at all and no hint as to why. Refuse rather than run degraded.
	if undecoded := meta.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		hint := ""
		for _, key := range undecoded {
			keys = append(keys, key.String())
			// TOML gives every key below a [[machines.interfaces]] header to that
			// interface, so a machine key written after one lands here. The bare
			// key name alone would send the operator hunting for a typo.
			if strings.HasPrefix(key.String(), "machines.interfaces.") {
				hint = "; an interface takes only mac_address and broadcast_ip, and any key below a " +
					"[[machines.interfaces]] block belongs to that interface, so keep the machine's own keys above the first one"
			}
		}
		return nil, fmt.Errorf("unknown key(s) in %s: %s%s", filename, strings.Join(keys, ", "), hint)
	}

	// Trim whitespace and handle optional SSL certificate fields
	config.SSLCertificate = strings.TrimSpace(config.SSLCertificate)
	config.SSLCertificateKey = strings.TrimSpace(config.SSLCertificateKey)

	// Set defaults
	if config.Port == "" {
		config.Port = ":8080"
	}
	if !strings.HasPrefix(config.Port, ":") {
		config.Port = ":" + config.Port
	}

	timeout, err := time.ParseDuration(config.Timeout)
	if err != nil {
		return nil, fmt.Errorf("invalid timeout: %w", err)
	}

	// startup_time is the quiet period between the first WOL packet and the
	// first health check: a machine that was just sent a magic packet cannot
	// answer one yet. It must fit inside each machine's wake budget (its
	// wake_timeout, or the global timeout), or the wake times out before it
	// ever checks.
	//
	// Whether it was written down matters: an explicit value is held to that
	// rule strictly, while an omitted one is derived from the budgets the
	// config actually uses, so a config with a short timeout that never asked
	// for a 30s quiet period still loads.
	startupTime := 30 * time.Second
	startupTimeExplicit := config.StartupTime != ""
	if startupTimeExplicit {
		startupTime, err = time.ParseDuration(config.StartupTime)
		if err != nil {
			return nil, fmt.Errorf("invalid startup_time: %w", err)
		}
	}

	if config.RequestHeaderTimeout == "" {
		config.RequestHeaderTimeout = "30s"
	}
	requestHeaderTimeout, err := time.ParseDuration(config.RequestHeaderTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid request_header_timeout: %w", err)
	}

	if config.ResponseHeaderTimeout == "" {
		config.ResponseHeaderTimeout = "1m"
	}
	responseHeaderTimeout, err := time.ParseDuration(config.ResponseHeaderTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid response_header_timeout: %w", err)
	}

	if config.ServerReadTimeout == "" {
		config.ServerReadTimeout = "10m"
	}
	serverReadTimeout, err := time.ParseDuration(config.ServerReadTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid server_read_timeout: %w", err)
	}

	if config.ServerWriteTimeout == "" {
		config.ServerWriteTimeout = "10m"
	}
	serverWriteTimeout, err := time.ParseDuration(config.ServerWriteTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid server_write_timeout: %w", err)
	}

	if config.ServerIdleTimeout == "" {
		config.ServerIdleTimeout = "120s"
	}
	serverIdleTimeout, err := time.ParseDuration(config.ServerIdleTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid server_idle_timeout: %w", err)
	}

	pollInterval, err := time.ParseDuration(config.PollInterval)
	if err != nil {
		return nil, fmt.Errorf("invalid poll_interval: %w", err)
	}

	healthCheckInterval, err := time.ParseDuration(config.HealthCheckInterval)
	if err != nil {
		return nil, fmt.Errorf("invalid health_check_interval: %w", err)
	}

	healthCacheDuration, err := time.ParseDuration(config.HealthCacheDuration)
	if err != nil {
		return nil, fmt.Errorf("invalid health_cache_duration: %w", err)
	}

	// client_hostname_lookup is optional; unset means disabled. Enabling it is
	// an explicit opt-in because a cache miss delays the request log line and
	// the request itself by up to the lookup timeout.
	clientHostnameLookup := false
	if config.ClientHostnameLookup != nil {
		clientHostnameLookup = *config.ClientHostnameLookup
	}

	if len(config.Targets) > 0 && (len(config.Machines) > 0 || len(config.Routes) > 0) {
		return nil, fmt.Errorf("config mixes the legacy [[targets]] format with [[machines]]/[[routes]]; use one or the other")
	}

	machineEntries, routeEntries := config.Machines, config.Routes
	fromLegacy := len(config.Targets) > 0
	if fromLegacy {
		machineEntries, routeEntries = migrateLegacyTargets(config.Targets)
	}

	model, err := buildMachinesAndRoutes(machineEntries, routeEntries, clock, fromLegacy)
	if err != nil {
		return nil, err
	}

	// An omitted startup_time must not reject a config that never asked for a
	// quiet period: the initial burst occupies part of every wake budget
	// before the quiet period can start, so take the tightest effective budget
	// in use, subtract the burst, and give half of what is left - always
	// strictly inside the budget, with room for a check after the burst.
	if !startupTimeExplicit {
		for _, m := range model.machines {
			budget := timeout
			if m.Config.WakeTimeout > 0 {
				budget = m.Config.WakeTimeout
			}
			room := budget - initialBurstDuration(m)
			if room < 0 {
				room = 0
			}
			if half := room / 2; half < startupTime {
				startupTime = half
			}
		}
	}

	// An explicitly configured startup_time plus the initial burst must fit
	// inside each machine's effective wake budget: its own wake_timeout when
	// set, the global timeout otherwise. An omitted startup_time never
	// rejects: the derived value is capped by the budget above, and a budget
	// too tight for burst plus quiet period is handled at wake time (the
	// check lands right after the burst), not by refusing to start.
	if startupTimeExplicit {
		for _, m := range model.machines {
			burst := initialBurstDuration(m)
			// Compare against budget-burst instead of adding burst to
			// startupTime: an enormous explicit value would overflow the sum
			// and slip past the check.
			if m.Config.WakeTimeout > 0 {
				if m.Config.WakeTimeout <= burst || startupTime >= m.Config.WakeTimeout-burst {
					return nil, fmt.Errorf("startup_time (%v) plus the initial WOL burst (%v) must be less than wake_timeout (%v) for machine %s",
						startupTime, burst, m.Config.WakeTimeout, m.Name)
				}
			} else if timeout <= burst || startupTime >= timeout-burst {
				return nil, fmt.Errorf("startup_time (%v) plus the initial WOL burst (%v) must be less than timeout (%v)",
					startupTime, burst, timeout)
			}
		}
	}

	return &ProxyConfig{
		Port:                  config.Port,
		SSLCertificate:        config.SSLCertificate,
		SSLCertificateKey:     config.SSLCertificateKey,
		Timeout:               timeout,
		StartupTime:           startupTime,
		RequestHeaderTimeout:  requestHeaderTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ServerReadTimeout:     serverReadTimeout,
		ServerWriteTimeout:    serverWriteTimeout,
		ServerIdleTimeout:     serverIdleTimeout,
		ClientHostnameLookup:  clientHostnameLookup,
		PollInterval:          pollInterval,
		HealthCheckInterval:   healthCheckInterval,
		HealthCacheDuration:   healthCacheDuration,
		Machines:              model.machines,
		Routes:                model.routes,
		RoutesByHostname:      model.byHostname,
		RoutesByListenPort:    model.byListenPort,
	}, nil
}

func defaultHealthCheckForDestination(destination string) (string, error) {
	if !strings.Contains(destination, "://") {
		if _, _, err := net.SplitHostPort(destination); err != nil {
			return "", fmt.Errorf("destination %q must be host:port or a URL: %w", destination, err)
		}
		return tcpScheme + destination, nil
	}

	parsed, err := url.Parse(destination)
	if err != nil {
		return "", fmt.Errorf("invalid destination %q: %w", destination, err)
	}

	host, port := parsed.Hostname(), parsed.Port()
	if host == "" {
		return "", fmt.Errorf("destination %q has no host", destination)
	}
	if port == "" {
		switch parsed.Scheme {
		case "https":
			port = "443"
		default:
			port = "80"
		}
	}

	return tcpScheme + net.JoinHostPort(host, port), nil
}

func validateHealthCheck(label, value string) error {
	if address, ok := strings.CutPrefix(value, tcpScheme); ok {
		if _, _, err := net.SplitHostPort(address); err != nil {
			return fmt.Errorf("%s: health check %q must be tcp://host:port: %w", label, value, err)
		}
		return nil
	}

	parsed, err := url.Parse(value)
	if err != nil {
		return fmt.Errorf("%s: invalid health check %q: %w", label, value, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf(
			"%s: health check %q must be a tcp://, http:// or https:// URL", label, value)
	}
	if parsed.Host == "" {
		return fmt.Errorf("%s: health check %q has no host", label, value)
	}
	return nil
}

func validateDestination(name, destination string, isTCP bool) error {
	if strings.TrimSpace(destination) == "" {
		return fmt.Errorf("route %s needs a destination", name)
	}

	if isTCP {
		if _, _, err := net.SplitHostPort(destination); err != nil {
			return fmt.Errorf("route %s forwards raw TCP, so destination %q must be host:port: %w",
				name, destination, err)
		}
		return nil
	}

	parsed, err := url.Parse(destination)
	if err != nil {
		return fmt.Errorf("route %s: invalid destination %q: %w", name, destination, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("route %s proxies HTTP, so destination %q must be an http:// or https:// URL",
			name, destination)
	}
	if parsed.Host == "" {
		return fmt.Errorf("route %s: destination %q has no host", name, destination)
	}
	return nil
}

// buildMachinesAndRoutes turns the flat [[machines]] and [[routes]] entries
// into the live routing model: it validates each entry, derives a route's
// health check from its destination when none is given, and rejects duplicate
// hostnames, duplicate listen ports, unknown machines and malformed routes.
func buildMachinesAndRoutes(machineEntries []MachineEntry, routeEntries []RouteEntry, clock Clock, fromLegacy bool) (routing, error) {
	machines := make(map[string]*Machine)
	routes := make([]*Route, 0, len(routeEntries))
	routesByHostname := make(map[string]*Route)
	routesByListenPort := make(map[int]*Route)
	var err error

	for _, entry := range machineEntries {
		if entry.Name == "" {
			return routing{}, fmt.Errorf("every machine needs a name")
		}
		if _, exists := machines[entry.Name]; exists {
			return routing{}, fmt.Errorf("duplicate machine name %q", entry.Name)
		}

		// Liveness drives waking, the wake wait and the shutdown decision. Without it
		// every Check fails, the machine is permanently unhealthy, and every request
		// sprays WOL for the whole timeout before returning 503. Name the key the
		// operator actually wrote, which differs in the legacy format.
		if strings.TrimSpace(entry.HealthCheck) == "" {
			key := "health_check"
			if fromLegacy {
				key = "health_endpoint"
			}
			return routing{}, fmt.Errorf(
				"machine %s needs a %s: it is how the proxy tells whether the box is up",
				entry.Name, key)
		}
		if err := validateHealthCheck("machine "+entry.Name, entry.HealthCheck); err != nil {
			return routing{}, err
		}

		// Disallow using both SSH shutdown command and HTTP shutdown URL
		if strings.TrimSpace(entry.ShutdownHTTPUrl) != "" && strings.TrimSpace(entry.ShutdownCommand) != "" {
			return routing{}, fmt.Errorf("machine %s: cannot define both shutdown_http_url and shutdown_command; choose one", entry.Name)
		}

		// Disallow http method/ok status without URL
		if strings.TrimSpace(entry.ShutdownHTTPUrl) == "" && (strings.TrimSpace(entry.ShutdownHTTPMethod) != "" || entry.ShutdownHTTPOKStatus != 0) {
			return routing{}, fmt.Errorf("machine %s: shutdown_http_method and/or shutdown_http_ok_status require shutdown_http_url to be set", entry.Name)
		}

		var inactivityThreshold time.Duration
		if entry.InactivityThreshold != "" {
			inactivityThreshold, err = time.ParseDuration(entry.InactivityThreshold)
			if err != nil {
				return routing{}, fmt.Errorf("invalid inactivity_threshold for machine %s: %w", entry.Name, err)
			}
			if inactivityThreshold < 0 {
				return routing{}, fmt.Errorf("machine %s: inactivity_threshold must not be negative, got %q; "+
					"leave it out or set \"0s\" to never shut the machine down", entry.Name, entry.InactivityThreshold)
			}
		}

		var wakeTimeout time.Duration
		if entry.WakeTimeout != "" {
			wakeTimeout, err = time.ParseDuration(entry.WakeTimeout)
			if err != nil {
				return routing{}, fmt.Errorf("invalid wake_timeout for machine %s: %w", entry.Name, err)
			}
			if wakeTimeout <= 0 {
				return routing{}, fmt.Errorf("wake_timeout for machine %s must be positive, got %v", entry.Name, wakeTimeout)
			}
		}

		var wakeHealthCheckInterval time.Duration
		if entry.WakeHealthCheckInterval != "" {
			wakeHealthCheckInterval, err = time.ParseDuration(entry.WakeHealthCheckInterval)
			if err != nil {
				return routing{}, fmt.Errorf("invalid wake_health_check_interval for machine %s: %w", entry.Name, err)
			}
		}

		if entry.WolBurstCount != 0 && (entry.WolBurstCount < 1 || entry.WolBurstCount > 10) {
			return routing{}, fmt.Errorf("wol_burst_count for machine %s must be between 1 and 10, got %d",
				entry.Name, entry.WolBurstCount)
		}

		interfaces, err := buildWOLInterfaces(entry)
		if err != nil {
			return routing{}, err
		}

		machines[entry.Name] = &Machine{
			Name: entry.Name,
			Config: &MachineConfig{
				Interfaces:              interfaces,
				WolPort:                 entry.WolPort,
				WolBurstCount:           entry.WolBurstCount,
				WakeTimeout:             wakeTimeout,
				WakeHealthCheckInterval: wakeHealthCheckInterval,
				HealthCheck:             entry.HealthCheck,
				SSHHost:                 entry.SSHHost,
				SSHUser:                 entry.SSHUser,
				SSHKeyPath:              entry.SSHKeyPath,
				ShutdownCommand:         entry.ShutdownCommand,
				ShutdownHTTPUrl:         entry.ShutdownHTTPUrl,
				ShutdownHTTPMethod:      entry.ShutdownHTTPMethod,
				ShutdownHTTPOKStatus:    entry.ShutdownHTTPOKStatus,
				InactivityThreshold:     inactivityThreshold,
			},
			LastActivity: clock.Now(),
		}
	}

	for _, entry := range routeEntries {
		name := entry.Hostname
		if name == "" {
			name = fmt.Sprintf(":%d", entry.ListenPort)
		}

		switch {
		case entry.Hostname == "" && entry.ListenPort == 0:
			return routing{}, fmt.Errorf("route for machine %q needs either a hostname or a listen_port", entry.Machine)
		case entry.Hostname != "" && entry.ListenPort != 0:
			return routing{}, fmt.Errorf("route %s sets both hostname and listen_port; a route is reached one way or the other", name)
		case entry.ListenPort != 0 && entry.PreserveHost:
			return routing{}, fmt.Errorf("route %s sets preserve_host, but a listen_port route forwards raw TCP and has no Host header", name)
		}

		if existing, exists := routesByHostname[entry.Hostname]; exists {
			return routing{}, fmt.Errorf("duplicate hostname %s for routes to machines %s and %s",
				entry.Hostname, existing.Machine.Name, entry.Machine)
		}
		if existing, exists := routesByListenPort[entry.ListenPort]; exists {
			return routing{}, fmt.Errorf("duplicate listen_port %d for routes to machines %s and %s",
				entry.ListenPort, existing.Machine.Name, entry.Machine)
		}

		machine, exists := machines[entry.Machine]
		if !exists {
			return routing{}, fmt.Errorf("route %s references undefined machine %q", name, entry.Machine)
		}

		// Validate regardless of whether health_check was given: deriving the check
		// from the destination used to be the only thing that looked at it, so an
		// explicit health_check silently bought a pass on a broken destination.
		if err := validateDestination(name, entry.Destination, entry.ListenPort != 0); err != nil {
			return routing{}, err
		}

		healthCheck := entry.HealthCheck
		if healthCheck == "" {
			healthCheck, err = defaultHealthCheckForDestination(entry.Destination)
			if err != nil {
				return routing{}, fmt.Errorf("route %s: %w", name, err)
			}
		} else if err := validateHealthCheck("route "+name, healthCheck); err != nil {
			// Only an explicit check can be malformed; a derived one is always
			// tcp://host:port by construction.
			return routing{}, err
		}

		route := &Route{
			Name:         name,
			Machine:      machine,
			Hostname:     entry.Hostname,
			ListenPort:   entry.ListenPort,
			Destination:  entry.Destination,
			HealthCheck:  healthCheck,
			PreserveHost: entry.PreserveHost,
		}
		routes = append(routes, route)
		if route.IsTCP() {
			routesByListenPort[route.ListenPort] = route
		} else {
			routesByHostname[route.Hostname] = route
		}
	}

	return routing{machines: machines, routes: routes, byHostname: routesByHostname, byListenPort: routesByListenPort}, nil
}
