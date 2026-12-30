package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"
)

// Interfaces for dependency injection
type HealthChecker interface {
	// Check probes endpoint. A non-empty host replaces the Host header of an
	// HTTP check; TCP checks ignore it.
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

// version is replaced by the release build. Keep a useful value for local
// builds and tests that do not supply linker flags.
var version = "dev"

// shutdownGrace is how long in-flight requests get to finish on shutdown.
const shutdownGrace = 15 * time.Second

// healthCheckTimeout caps a single health check, HTTP or TCP alike. The TCP cap has
// to live on the dialer rather than relying on the caller's context: markReadyIfHealthy
// passes its caller's context through undeadlined, and a dropped SYN would otherwise
// block for the kernel's whole retry schedule. Checks issued during a wake carry a
// shorter deadline of their own (wakeCheckTimeout).
const healthCheckTimeout = 5 * time.Second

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

// InterfaceEntry is a [[machines.interfaces]] block as written in the config
// file: one network interface that can wake the machine.
type InterfaceEntry struct {
	MacAddress  string `toml:"mac_address"`
	BroadcastIP string `toml:"broadcast_ip,omitempty"`
}

// RouteEntry is a [[routes]] block as written in the config file.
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

// WOLInterface is one network interface of a machine and the broadcast address
// that reaches it.
type WOLInterface struct {
	MacAddress  string
	BroadcastIP string
}

// Route is one way in to a machine.
type Route struct {
	Name        string
	Machine     *Machine
	Hostname    string
	ListenPort  int
	Destination string
	// HealthCheck is this route's readiness check: can this route serve? It is
	// distinct from the machine's liveness check, which answers whether the box is
	// up at all. Defaults to dialing Destination.
	HealthCheck string
	// PreserveHost forwards the client's Host header instead of the
	// destination's, so a reverse proxy behind doormouse can route on it.
	PreserveHost bool

	IsReady   bool
	LastCheck time.Time
	mu        sync.RWMutex
}

// IsTCP reports whether this route is reached by its own listening socket rather
// than by Host header. A route has a hostname or a listen port, never both.
func (r *Route) IsTCP() bool { return r.ListenPort != 0 }

// healthCheckHost is the Host header this route's readiness check sends. With
// preserve_host the proxy behind doormouse routes on Host, so the check has to
// ask for this route by name; otherwise the URL's own host is right.
func (r *Route) healthCheckHost() string {
	if r.PreserveHost {
		return r.Hostname
	}
	return ""
}

// routing is the runtime routing model: machines and the routes that reach them.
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
	wake         *wakeInfo // in-flight (or most recently completed) wake
	LastActivity time.Time
	openConns    int
	// wolFailures holds the interfaces already reported as unreachable during
	// the current wake, so a dead one is logged once and not on every resend.
	wolFailures map[string]bool
	mu          sync.RWMutex
}

// wakeInfo carries the completion state of one wake. The error is published
// and the done channel is closed in the same critical section (finishWake),
// so a waiter that observes done always reads the result of the wake it
// joined - even if a new wake has already started by then.
type wakeInfo struct {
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

// releaseConnection decrements the in-flight counter and stamps LastActivity to
// now. Stamping on release is what makes the inactivity countdown start at
// disconnect: a long-running session — an ssh login left open for hours — would
// otherwise carry a stale LastActivity from when it began, and the very next
// inactivity tick after logout would exceed the threshold and shut the box down.
func (m *Machine) releaseConnection(now time.Time) {
	m.mu.Lock()
	if m.openConns > 0 {
		m.openConns--
	}
	m.LastActivity = now
	m.mu.Unlock()
}

// Health checker: dispatches on the endpoint scheme — tcp:// dials, anything else is an HTTP GET
type EndpointHealthChecker struct {
	client           *http.Client
	logger           Logger
	dialer           net.Dialer
	clock            Clock
	initialCheckDone map[string]bool
	initialCheckMu   sync.RWMutex
	initialWaitGroup sync.WaitGroup
}

func NewEndpointHealthChecker(logger Logger, clock Clock) *EndpointHealthChecker {
	transport := &http.Transport{
		DisableKeepAlives: true,
	}
	return &EndpointHealthChecker{
		client: &http.Client{
			Timeout:   healthCheckTimeout,
			Transport: transport,
		},
		dialer:           net.Dialer{Timeout: healthCheckTimeout},
		logger:           logger,
		clock:            clock,
		initialCheckDone: make(map[string]bool),
	}
}

func (h *EndpointHealthChecker) CloseIdleConnections() {
	if transport, ok := h.client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func (h *EndpointHealthChecker) Check(ctx context.Context, endpoint, host, source string) bool {
	if address, ok := strings.CutPrefix(endpoint, tcpScheme); ok {
		return h.checkTCP(ctx, address, source)
	}
	return h.checkHTTP(ctx, endpoint, host, source)
}

// logCheckFailure reports a failed health check, except during a wake: a
// machine that is still booting fails checks by design, and the wake reports
// what it did once - in the line it logs when it ends - so a line per failed
// check would only be noise.
func (h *EndpointHealthChecker) logCheckFailure(source, format string, args ...interface{}) {
	if source == "wake" {
		return
	}
	h.logger.Info(format, args...)
}

// checkTCP reports liveness by opening and immediately closing a connection. For
// anything that is not an HTTP server — sshd being the motivating case — accepting
// a connection is the only readiness signal there is.
func (h *EndpointHealthChecker) checkTCP(ctx context.Context, address string, source string) bool {
	conn, err := h.dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		h.logCheckFailure(source, "Health check (%s) failed for %s%s: %v", source, tcpScheme, address, err)
		return false
	}
	conn.Close()
	return true
}

func (h *EndpointHealthChecker) checkHTTP(ctx context.Context, endpoint, host, source string) bool {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		h.logCheckFailure(source, "Health check (%s) failed for %s: %v", source, endpoint, err)
		return false
	}
	// Empty leaves the URL's own host, which is what net/http sends by default.
	req.Host = host

	resp, err := h.client.Do(req)
	if err != nil {
		h.logCheckFailure(source, "Health check (%s) failed for %s: %v", source, endpoint, err)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		h.logCheckFailure(source, "Health check (%s) failed for %s: status %d", source, endpoint, resp.StatusCode)
		return false
	}

	return true
}

func (h *EndpointHealthChecker) StartBackgroundChecks(ctx context.Context, machines map[string]*Machine, routes []*Route, interval time.Duration) {
	for name, machine := range machines {
		h.initialWaitGroup.Add(1)
		go h.backgroundCheck(ctx, name, machine, routesTo(machine, routes), interval)
	}
}

func (h *EndpointHealthChecker) WaitForInitialChecks(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		h.initialWaitGroup.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *EndpointHealthChecker) backgroundCheck(ctx context.Context, name string, machine *Machine, routes []*Route, interval time.Duration) {
	// Perform initial check
	h.performCheck(ctx, name, machine, routes)
	h.markInitialCheckDone(name)
	h.initialWaitGroup.Done()

	ticker := h.clock.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			h.performCheck(ctx, name, machine, routes)
		}
	}
}

func (h *EndpointHealthChecker) performCheck(ctx context.Context, name string, machine *Machine, routes []*Route) {
	machine.mu.RLock()
	isWaking := machine.IsWaking
	machine.mu.RUnlock()
	if isWaking {
		h.logger.Info("Background health check for %s (%s) running while wake is in progress",
			name, machine.Config.HealthCheck)
	}

	checkStarted := h.clock.Now()
	checkCtx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	defer cancel()

	healthy := h.Check(checkCtx, machine.Config.HealthCheck, "", "background")

	machine.mu.Lock()
	previousHealth := machine.IsHealthy
	machine.IsHealthy = healthy
	machine.LastCheck = h.clock.Now()
	machine.mu.Unlock()

	if healthy != previousHealth {
		status := "DOWN"
		if healthy {
			status = "UP"
		}
		h.logger.Info("Health check for %s (%s): %s", name, machine.Config.HealthCheck, status)
	}

	if !healthy && previousHealth {
		h.logger.Info(
			"Background health check for %s (%s): downgrading healthy to unhealthy (check took %v)",
			name, machine.Config.HealthCheck, h.clock.Now().Sub(checkStarted).Round(time.Millisecond),
		)
	}

	if !healthy {
		h.CloseIdleConnections()
	}

	h.checkRoutes(ctx, machine, routes, healthy)
}

// checkRoutes polls each route's readiness, but only while its machine is live. A
// machine that is meant to be asleep most of the time would otherwise generate a
// failed connection per route per interval, forever.
func (h *EndpointHealthChecker) checkRoutes(ctx context.Context, machine *Machine, routes []*Route, machineLive bool) {
	for _, route := range routes {
		if !machineLive {
			route.mu.Lock()
			route.IsReady = false
			route.mu.Unlock()
			continue
		}

		checkCtx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
		ready := h.Check(checkCtx, route.HealthCheck, route.healthCheckHost(), "background")
		cancel()

		route.mu.Lock()
		previous := route.IsReady
		route.IsReady = ready
		route.LastCheck = h.clock.Now()
		route.mu.Unlock()

		if ready != previous {
			status := "NOT READY"
			if ready {
				status = "READY"
			}
			h.logger.Info("Route %s on machine %s: %s", route.Name, machine.Name, status)
		}
	}
}

// routesTo returns the routes that reach the given machine.
func routesTo(machine *Machine, routes []*Route) []*Route {
	matched := make([]*Route, 0, len(routes))
	for _, route := range routes {
		if route.Machine == machine {
			matched = append(matched, route)
		}
	}
	return matched
}

func (h *EndpointHealthChecker) markInitialCheckDone(name string) {
	h.initialCheckMu.Lock()
	defer h.initialCheckMu.Unlock()
	h.initialCheckDone[name] = true
}

// Wake-on-LAN sender implementation. The sender stays out of the log: the
// wake counts its packets and reports them once, in the line it logs when
// it ends, so a line per packet would only be noise.
type UDPWOLSender struct{}

func NewUDPWOLSender() *UDPWOLSender {
	return &UDPWOLSender{}
}

// SSH command executor implementation
type DefaultSSHExecutor struct {
	logger Logger
}

func NewDefaultSSHExecutor(logger Logger) *DefaultSSHExecutor {
	return &DefaultSSHExecutor{logger: logger}
}

func (s *DefaultSSHExecutor) ExecuteCommand(host, user, keyPath, command string) error {
	// Read private key
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("unable to read private key: %w", err)
	}

	// Create signer
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return fmt.Errorf("unable to parse private key: %w", err)
	}

	// Configure SSH client
	config := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signer),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}

	// Connect to SSH server
	client, err := ssh.Dial("tcp", host, config)
	if err != nil {
		return fmt.Errorf("unable to connect to SSH server: %w", err)
	}
	defer client.Close()

	// Create session
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("unable to create SSH session: %w", err)
	}
	defer session.Close()

	// Execute command
	s.logger.Info("Executing SSH command on %s@%s: %s", user, host, command)
	output, err := session.CombinedOutput(command)
	if err != nil {
		return fmt.Errorf("command execution failed: %w, output: %s", err, string(output))
	}

	s.logger.Info("SSH command executed successfully on %s@%s, output: %s", user, host, string(output))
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

	// No per-packet log line: the wake reports its packets once, in the line
	// it logs when it ends.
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

// NewProxyService wires the configuration to the health checker, WOL sender and
// SSH executor and returns the running proxy service.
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

func (p *ProxyService) shutdownMachine(machineName string) error {
	machineState, exists := p.config.Machines[machineName]
	if !exists {
		return fmt.Errorf("unknown machine: %s", machineName)
	}

	cfg := machineState.Config
	if (cfg.SSHHost == "" || cfg.SSHUser == "" || cfg.SSHKeyPath == "" || cfg.ShutdownCommand == "") && cfg.ShutdownHTTPUrl == "" {
		return fmt.Errorf("machine %s is missing SSH configuration or shutdown command or shutdown HTTP URL", machineName)
	}

	p.logger.Info("Shutting down machine %s due to inactivity", machineName)
	if cfg.ShutdownHTTPUrl != "" {
		// Attempt to shut down via HTTP request
		method := cfg.ShutdownHTTPMethod
		if method == "" {
			method = "POST" // Default to POST if not specified
		}

		req, err := http.NewRequest(method, cfg.ShutdownHTTPUrl, nil)
		if err != nil {
			return fmt.Errorf("failed to create shutdown request: %w", err)
		}

		// Send the request
		client := &http.Client{
			Timeout: 10 * time.Second,
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("failed to send shutdown request: %w", err)
		}
		defer resp.Body.Close()

		// Accept any 2xx status by default; allow explicit status override
		if cfg.ShutdownHTTPOKStatus != 0 {
			if resp.StatusCode != cfg.ShutdownHTTPOKStatus {
				return fmt.Errorf("shutdown request failed with status: %s", resp.Status)
			}
		} else if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("shutdown request failed with status: %s", resp.Status)
		}

	} else {
		err := p.sshExecutor.ExecuteCommand(cfg.SSHHost, cfg.SSHUser, cfg.SSHKeyPath, cfg.ShutdownCommand)
		if err != nil {
			p.logger.Error("Failed to shut down machine %s: %v", machineName, err)
			return err
		}
	}

	// Mark the machine as unhealthy after shutdown
	machineState.mu.Lock()
	machineState.IsHealthy = false
	machineState.mu.Unlock()
	p.healthChecker.CloseIdleConnections()

	p.logger.Info("Machine %s has been shut down", machineName)
	return nil
}

func (p *ProxyService) startInactivityMonitor(ctx context.Context) {
	// Check every 10 seconds for inactive machines
	ticker := p.clock.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			p.checkInactiveMachines()
		}
	}
}

func (p *ProxyService) checkInactiveMachines() {
	now := p.clock.Now()

	for name, machineState := range p.config.Machines {
		// Skip machines without inactivity threshold
		threshold := machineState.Config.InactivityThreshold
		if threshold == 0 {
			continue
		}

		// Skip machines that are not healthy (already down)
		machineState.mu.RLock()
		isHealthy := machineState.IsHealthy
		lastActivity := machineState.LastActivity
		openConns := machineState.openConns
		machineState.mu.RUnlock()

		if !isHealthy {
			continue
		}

		if openConns > 0 {
			continue
		}

		// Check if the machine has been inactive for too long
		inactiveDuration := now.Sub(lastActivity)
		if inactiveDuration > threshold {
			p.logger.Info("Machine %s has been inactive for %v (threshold: %v), shutting down",
				name, inactiveDuration.Round(time.Second), threshold)

			if err := p.shutdownMachine(name); err != nil {
				p.logger.Error("Failed to shut down inactive machine %s: %v", name, err)
			}
		}
	}
}

func isSecureServer(config *ProxyConfig) bool {
	return config.SSLCertificate != "" && config.SSLCertificateKey != ""
}

func (p *ProxyService) Start(ctx context.Context) error {
	// Start background health checks
	p.healthChecker.StartBackgroundChecks(
		ctx,
		p.config.Machines,
		p.config.Routes,
		p.config.HealthCheckInterval,
	)

	// Wait for initial health checks to complete
	p.logger.Info("Waiting for initial health checks to complete...")
	if err := p.healthChecker.WaitForInitialChecks(ctx); err != nil {
		return fmt.Errorf("initial health checks failed: %w", err)
	}

	// Start background inactivity monitor
	go p.startInactivityMonitor(ctx)

	p.logger.Info("Initial health checks completed, starting HTTP server")

	// Log configured routes
	for _, route := range p.config.Routes {
		p.logger.Info("Configured route: %s -> %s (%s)",
			route.Name, route.Machine.Name, route.Destination)
	}

	// A failure in any one server winds down the rest, so that the first real error
	// is what Start reports rather than whichever goroutine happens to notice the
	// shutdown first.
	ctx, cancelServers := context.WithCancel(ctx)
	defer cancelServers()

	// Bind every TCP route before serving anything, so a port clash is reported at
	// startup rather than leaving the proxy half up.
	errs := make(chan error, len(p.config.Routes)+1)
	servers := 0
	for _, route := range p.config.Routes {
		if !route.IsTCP() {
			continue
		}

		listener, err := net.Listen("tcp", fmt.Sprintf(":%d", route.ListenPort))
		if err != nil {
			return fmt.Errorf("could not listen on port %d for machine %s: %w",
				route.ListenPort, route.Machine.Name, err)
		}
		defer listener.Close()

		servers++
		go func(listener net.Listener, route *Route) {
			errs <- p.serveTCPRoute(ctx, listener, route)
		}(listener, route)
	}

	// Start HTTP/HTTPS server
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleRequest)

	server := &http.Server{
		Addr:              p.config.Port,
		Handler:           mux,
		ReadTimeout:       p.config.ServerReadTimeout,
		WriteTimeout:      p.config.ServerWriteTimeout,
		IdleTimeout:       p.config.ServerIdleTimeout,
		ReadHeaderTimeout: p.config.RequestHeaderTimeout,
		MaxHeaderBytes:    1 << 20,
	}

	httpListener, err := net.Listen("tcp", p.config.Port)
	if err != nil {
		return fmt.Errorf("could not listen on %s: %w", p.config.Port, err)
	}

	servers++
	go func() { errs <- p.serveHTTP(ctx, server, httpListener) }()

	// Wait for every server, not just the first to finish. serveTCPRoute returns nil
	// microseconds after cancellation, while serveHTTP is still draining in-flight
	// requests for up to shutdownGrace; returning on that first nil would cut every
	// response that the drain exists to protect.
	var firstErr error
	for i := 0; i < servers; i++ {
		if err := <-errs; err != nil && firstErr == nil {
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

// clientAddr describes where a request came from, for the log. RemoteAddr is the
// peer that actually opened the connection, which is the fronting reverse proxy
// when there is one, so an X-Forwarded-For it set is reported alongside RemoteAddr
// rather than in place of it. That header is written by the caller and is only as
// trustworthy as the hop that wrote it — fine for reading logs, not for decisions.
// When the network provides PTR records and client_hostname_lookup is enabled,
// the peer's reverse-DNS hostname is reported alongside the address as well.
// That lookup is synchronous: on a cache miss it runs, for up to the resolver's
// timeout, before this returns — so it delays the incoming-request log line and
// the request itself. Hence the feature is opt-in.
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

// clientIP extracts the bare IP from an "ip:port" remote address.
func clientIP(remoteAddr string) string {
	ip, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return ip
}

// clientResolver performs best-effort reverse DNS lookups for client IPs so
// that incoming requests can be logged with the client's hostname when the
// network provides PTR records. Results (including failures) are cached, so
// each unique IP triggers at most one lookup per TTL window.
//
// A lookup is synchronous: on a cache miss resolve waits for it, bounded by
// r.timeout, before returning. That wait sits in front of the incoming-request
// log line and in front of forwarding the request, which is why the feature is
// opt-in via client_hostname_lookup.
type clientResolver struct {
	enabled  bool
	ttl      time.Duration // how long a successful lookup is trusted
	negTTL   time.Duration // how long a failed lookup is remembered
	timeout  time.Duration // max wait for a single lookup
	resolver *net.Resolver // resolver used for the PTR lookups
	lookupFn func(ip string, timeout time.Duration) (string, error)

	// maxEntries is a hard ceiling on how many distinct IPs the cache holds.
	maxEntries int

	mu    sync.RWMutex
	cache map[string]clientHostEntry
	// order holds the cache keys oldest insertion first, so freeing a slot is
	// a walk from the front rather than a scan of the whole map.
	order []string
	// inFlight has at most one lookup per IP; concurrent callers share it.
	inFlight map[string]*clientLookup
}

// clientHostEntry is one remembered result for an IP.
type clientHostEntry struct {
	hostname   string // empty for failed lookups
	resolvedAt time.Time
}

// clientLookup is a single in-flight reverse lookup. Concurrent resolvers that
// ask for the same uncached IP wait on this instead of each starting their own
// DNS work.
type clientLookup struct {
	wg   sync.WaitGroup
	host string
	err  error
}

// maxClientHostCacheEntries is the default hard cap on the number of distinct
// client IPs the resolver remembers. It is a ceiling, not a target.
const maxClientHostCacheEntries = 8192
const maxClientHostLookups = 64

// newClientResolver returns a resolver honouring the configured setting; with
// enabled false it never looks anything up.
func newClientResolver(enabled bool) *clientResolver {
	r := &clientResolver{
		enabled:    enabled,
		ttl:        30 * time.Minute,
		negTTL:     2 * time.Minute,
		timeout:    time.Second,
		resolver:   net.DefaultResolver,
		maxEntries: maxClientHostCacheEntries,
		cache:      make(map[string]clientHostEntry),
		inFlight:   make(map[string]*clientLookup),
	}
	r.lookupFn = func(ip string, timeout time.Duration) (string, error) {
		return lookupClientAddr(r.resolver, ip, timeout)
	}
	return r
}

// resolve returns the reverse DNS hostname for ip, or ("", false) when no name
// is known (or when the resolver is disabled). On a cache miss it blocks while
// the lookup runs, bounded by r.timeout; concurrent calls for the same IP share
// that one lookup rather than each triggering their own.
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

// lookupOnce performs the lookup for ip, sharing one in-flight lookup between
// all concurrent callers for that IP. The caller that started the lookup caches
// its result, so the others find it cached instead of repeating it.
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

	host, err := r.lookupFn(ip, r.timeout)
	if err != nil {
		host = "" // a failed lookup is cached as "no hostname"
	} else {
		host = strings.TrimSuffix(host, ".") // drop FQDN trailing dot
	}
	call.host, call.err = host, err

	// Publish the result before releasing anything: the cache entry exists
	// before the in-flight marker disappears and before the waiters wake. In
	// the other order a request arriving between the two steps found neither a
	// cached result nor an in-flight lookup to join, and started a second DNS
	// lookup for the same IP.
	r.store(ip, host)

	r.mu.Lock()
	delete(r.inFlight, ip)
	r.mu.Unlock()

	call.wg.Done()
	return host, err
}

// cached returns the remembered result for ip, and false when nothing is
// cached for it or the entry has outlived the TTL that applies to it.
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

// entryTTL is how long an entry is trusted. Failures are remembered for less
// time than successes, so a network without PTR records is re-probed sooner
// while still not being probed on every request.
func (r *clientResolver) entryTTL(entry clientHostEntry) time.Duration {
	if entry.hostname == "" {
		return r.negTTL
	}
	return r.ttl
}

// entryExpired reports whether entry is older than the TTL that applies to it.
func (r *clientResolver) entryExpired(entry clientHostEntry, now time.Time) bool {
	return now.Sub(entry.resolvedAt) > r.entryTTL(entry)
}

// store remembers the result for ip. A new key may not push the cache past
// r.maxEntries, so room is made for it first; updating an IP that is already
// cached only replaces its value and never evicts another entry.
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
	r.order = append(r.order, ip)
}

// touchOrderLocked moves an already-cached key to the back of the insertion
// order, making it the most recently resolved entry. Caller holds r.mu.
func (r *clientResolver) touchOrderLocked(ip string) {
	for i, k := range r.order {
		if k == ip {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
	r.order = append(r.order, ip)
}

func (r *clientResolver) makeRoomLocked(now time.Time) {
	if len(r.cache) < r.maxEntries {
		return
	}
	retained := r.order[:0]
	for _, key := range r.order {
		entry, ok := r.cache[key]
		if !ok || r.entryExpired(entry, now) {
			delete(r.cache, key)
			continue
		}
		retained = append(retained, key)
	}
	clear(r.order[len(retained):])
	r.order = retained
	for len(r.cache) >= r.maxEntries && len(r.order) > 0 {
		oldest := r.order[0]
		r.order = r.order[1:]
		delete(r.cache, oldest)
	}
}

// lookupClientAddr performs a reverse DNS (PTR) lookup through resolver, with
// the deadline enforced by a context so a slow or unreachable DNS server gets
// its lookup cancelled at the timeout instead of left running. The first
// non-empty name in the answer wins; an empty answer is reported as an error.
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

// handleRequest serves one request on one route: it resolves the route, logs
// where the request came from, and either proxies straight through or wakes the
// machine first. Note that logging the client hostname can itself block on a
// reverse-DNS lookup when client_hostname_lookup is enabled and the IP is not
// cached yet.
func (p *ProxyService) handleRequest(w http.ResponseWriter, r *http.Request) {
	route := p.routeForRequest(r)

	if route == nil {
		p.logger.Error("No route found for hostname: %s", r.Host)
		http.Error(w, "No route configured for this hostname", http.StatusNotFound)
		return
	}

	machineState := route.Machine
	machineName := machineState.Name

	p.logger.Info("Incoming request for hostname: %s -> machine: %s, path: %s, client: %s",
		r.Host, machineName, r.URL.Path, p.clientAddr(r))

	// Check if we have fresh health data
	cached, reason := p.healthCacheStatus(machineState)
	if cached {
		p.logger.Info("Machine %s is healthy, proxying immediately", machineName)
		p.serveWhenReady(w, r, route)
		return
	}

	// Need to wake up the server
	p.logger.Info("Machine %s appears down (%s), waking for %s", machineName, reason, route.Name)
	p.healthChecker.CloseIdleConnections()
	if err := p.wakeAndWait(r.Context(), machineState); err != nil {
		p.logger.Error("Failed to wake machine %s: %v", machineName, err)
		http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	p.logger.Info("Machine %s is now healthy, proxying request", machineName)
	p.serveWhenReady(w, r, route)
}

// serveWhenReady gates forwarding on the route's own readiness. A machine can be
// awake seconds before the service behind a route accepts connections, and
// forwarding into that gap turns a successful wake into a 502.
func (p *ProxyService) serveWhenReady(w http.ResponseWriter, r *http.Request, route *Route) {
	cached, reason := p.readyCacheStatus(route)
	if cached {
		p.proxyRequest(w, r, route)
		return
	}

	p.logger.Info("Route %s not ready (%s), waiting", route.Name, reason)
	if err := p.waitForReady(r.Context(), route); err != nil {
		p.logger.Error("Route %s did not become ready: %v", route.Name, err)
		http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	p.proxyRequest(w, r, route)
}

func (p *ProxyService) readyCacheStatus(route *Route) (cached bool, reason string) {
	route.mu.RLock()
	defer route.mu.RUnlock()

	if !route.IsReady {
		if route.LastCheck.IsZero() {
			return false, "no prior readiness check"
		}
		return false, fmt.Sprintf("marked unready (last check %v ago)",
			p.clock.Now().Sub(route.LastCheck).Round(time.Second))
	}

	age := p.clock.Now().Sub(route.LastCheck)
	if age > p.config.HealthCacheDuration {
		return false, fmt.Sprintf("cached readiness expired (last check %v ago)", age.Round(time.Second))
	}

	return true, ""
}

func (p *ProxyService) waitForReady(ctx context.Context, route *Route) error {
	// Check before waiting on a tick. A cached readiness result expires well before
	// the next background sweep refreshes it, so most requests that land here are for
	// routes that are in fact ready and should not pay a poll interval of latency.
	if p.markReadyIfHealthy(ctx, route) {
		return nil
	}

	timeout := p.clock.After(p.config.Timeout)
	ticker := p.clock.NewTicker(p.config.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("timeout waiting for route %s to become ready after %v",
				route.Name, p.config.Timeout)
		case <-ticker.C():
			if p.markReadyIfHealthy(ctx, route) {
				return nil
			}
		}
	}
}

func (p *ProxyService) markReadyIfHealthy(ctx context.Context, route *Route) bool {
	if !p.healthChecker.Check(ctx, route.HealthCheck, route.healthCheckHost(), "readiness") {
		return false
	}

	route.mu.Lock()
	route.IsReady = true
	route.LastCheck = p.clock.Now()
	route.mu.Unlock()
	return true
}

func (p *ProxyService) routeForRequest(r *http.Request) *Route {
	// Remove port from host if present
	host := r.Host
	if colonIndex := strings.Index(host, ":"); colonIndex != -1 {
		host = host[:colonIndex]
	}

	return p.config.RoutesByHostname[host]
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

// wakeCheckTimeout caps every health check a wake issues, well below
// healthCheckTimeout. Against a sleeping host that drops probes, a 5s check
// turns each poll cycle into a 5s stall; 2s is ample for a LAN liveness
// answer and keeps cold-wake cycles short. The cap covers both the pre-wake
// probe and the in-loop checks, and nothing else: background and readiness
// checks keep the full healthCheckTimeout.
const wakeCheckTimeout = 2 * time.Second

// wakeAndWait makes sure a wake is in flight for the machine, then makes the
// caller wait for its outcome bounded by the caller's ctx. The wake itself is
// owned by the proxy, not by any request: it runs in its own goroutine on a
// background context (see runWake), so it keeps going even if the client that
// triggered it - or every client - times out, disconnects, or the proxy is
// asked to shut down. All requests (the one that started the wake and any
// that join it) merely wait on the shared completion channel of the same wake;
// a client that leaves only stops waiting, it never cancels the
// wake.
func (p *ProxyService) wakeAndWait(ctx context.Context, machine *Machine) error {
	var info *wakeInfo
	machine.mu.Lock()
	if machine.IsWaking {
		info = machine.wake
		machine.mu.Unlock()
		p.logger.Info("Machine %s wake already in progress, joining existing wait",
			machine.Name)
	} else {
		machine.IsWaking = true
		machine.LastActivity = p.clock.Now()
		machine.wolFailures = nil
		info = &wakeInfo{done: make(chan struct{})}
		machine.wake = info
		machine.mu.Unlock()

		p.logger.Info("Machine %s is down, starting wake", machine.Name)
		go p.runWake(machine, info)
	}
	return p.joinWake(ctx, machine, info)
}

// runWake performs the actual wake (health check first, then WOL bursts and
// health polling), fully detached from any request context.
// Clients routinely time out long before a machine can boot, so the wake must
// outlive them: it runs on a fresh background context bounded only by the
// (per-machine) wake timeout, and it always reaches finishWake, which releases
// every waiter and clears IsWaking. waitForWake owns all packet sending, and
// sends none at all if the machine turns out to be up already.
func (p *ProxyService) runWake(machine *Machine, info *wakeInfo) {
	p.logger.Info("WOL wake started for %s", machine.Name)

	wakeCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.finishWake(machine, info, p.waitForWake(wakeCtx, machine))
}

// finishWake publishes the outcome of a wake, clears IsWaking and releases
// every waiter in one critical section, so no new wake can start in between
// the state update and the close of done: joiners that wake up on done always
// observe the result of the wake they joined.
func (p *ProxyService) finishWake(machine *Machine, info *wakeInfo, err error) {
	machine.mu.Lock()
	machine.IsWaking = false
	info.err = err
	machine.mu.Unlock()
	close(info.done)
}

// joinWake makes a request wait for one wake to finish, bounded by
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
		// wake, even if a new wake has already started meanwhile. The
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
// deliberately independent of any client request's deadline. Every probe runs
// on a context capped at wakeCheckTimeout as well as by that budget: a host
// that drops probes fails a check in 2s instead of stalling the cycle, no
// burst starts once the budget is spent, and a quiet period that would run
// past the deadline is cut short once, so a check can still land in time.
//
// The wake logs one line when it ends: the success line above carries the
// duration and the totals, and a timeout carries them in its error - the wake
// is detached from the request, so that error is its only report. Individual
// packet sends and failed checks stay out of the log: a machine that is still
// booting fails checks by design, and the totals say everything the operator
// needs to know.
func (p *ProxyService) waitForWake(ctx context.Context, machine *Machine) error {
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

	// What the wake did, reported once when it ends. A cold wake against a
	// sleeping host fails health checks and re-sends packets by design; a log
	// line per event would be noise, so the wake counts and its end-of-wake
	// report carries the totals.
	checksRun, packetsSent := 0, 0
	timeoutErr := func() error {
		return fmt.Errorf("timeout waiting for %s to wake up after %v (%d health checks, %d WOL packets)",
			machine.Name, wakeTimeout, checksRun, packetsSent)
	}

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
	// for that skips the check and goes straight to packets. It is capped at
	// wakeCheckTimeout as well, so a host that drops probes holds up the first
	// burst for at most 2s instead of running to the budget.
	if preBudget := wakeTimeout - initialBurstDuration(machine) - wakeCheckReserve; preBudget > 0 {
		preCtx, cancelPre := context.WithTimeout(deadlineCtx, min(preBudget, wakeCheckTimeout))
		checksRun++
		up := p.healthChecker.Check(preCtx, machine.Config.HealthCheck, "", "wake")
		cancelPre()
		if up {
			machine.mu.Lock()
			machine.IsHealthy = true
			machine.LastCheck = p.clock.Now()
			machine.mu.Unlock()

			p.logger.Info("Machine %s answers a health check before any WOL was sent, no wake needed",
				machine.Name)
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
				packetsSent++
			}
			if i < burstCount-1 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-timeout:
					return timeoutErr()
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
			return timeoutErr()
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
				return timeoutErr()
			case <-p.clock.After(wait):
			}
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timeout:
				return timeoutErr()
			default:
			}
		}

		checksRun++
		// The check carries the short wake cap on top of the budget deadline:
		// a host that drops probes fails this check in 2s, so the cycle moves
		// on to the next burst instead of stalling for the full probe timeout.
		checkCtx, cancelCheck := context.WithTimeout(deadlineCtx, wakeCheckTimeout)
		up := p.healthChecker.Check(checkCtx, machine.Config.HealthCheck, "", "wake")
		cancelCheck()
		if up {
			machine.mu.Lock()
			machine.IsHealthy = true
			machine.LastCheck = p.clock.Now()
			machine.mu.Unlock()

			// The machine answered, but if the budget ran out first this
			// wake still ends in timeout - the budget is what waiters
			// were promised. The refreshed cache serves the next request.
			select {
			case <-timeout:
				return timeoutErr()
			default:
			}

			wakeDuration := p.clock.Now().Sub(wakeStartTime)
			p.logger.Info("Machine %s woke up after %v (%d health checks, %d WOL packets)",
				machine.Name, wakeDuration, checksRun, packetsSent)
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

func (p *ProxyService) proxyRequest(w http.ResponseWriter, r *http.Request, route *Route) {
	machineState := route.Machine
	machineState.mu.Lock()
	machineState.LastActivity = p.clock.Now()
	machineState.mu.Unlock()

	// A slow upload or download can outlast the inactivity threshold; hold the
	// machine for as long as the request is in flight.
	machineState.holdConnection()
	defer func() { machineState.releaseConnection(p.clock.Now()) }()

	targetURL, err := url.Parse(route.Destination)
	if err != nil {
		p.logger.Error("Invalid target URL %s: %v", route.Destination, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)

	// Create a custom transport with optimized settings for large uploads
	proxy.Transport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   60 * time.Second, // Increased timeout for slow connections
			KeepAlive: 60 * time.Second, // Increased keep-alive
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       120 * time.Second, // Increased idle timeout
		TLSHandshakeTimeout:   20 * time.Second,  // Increased TLS handshake timeout
		ExpectContinueTimeout: 5 * time.Second,   // Increased expect-continue timeout
		MaxIdleConnsPerHost:   10,
		// Disable compression to avoid issues with already compressed data
		DisableCompression:    true,
		ResponseHeaderTimeout: p.config.ResponseHeaderTimeout,
		// No timeout for reading the entire response
		ReadBufferSize:  1024 * 1024, // 1MB buffer for reading
		WriteBufferSize: 1024 * 1024, // 1MB buffer for writing
	}

	// Customize the proxy to handle errors and logging
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		// Set the Host header to the target's hostname from the URL, unless the
		// route wants the client's Host passed through to a proxy behind us
		if !route.PreserveHost {
			req.Host = targetURL.Host
		}

		// Log request details including content length for debugging
		contentLength := req.ContentLength
		contentType := req.Header.Get("Content-Type")
		p.logger.Info("Proxying %s %s to %s (Host: %s, Content-Length: %d, Content-Type: %s)",
			req.Method, req.URL.Path, targetURL, req.Host, contentLength, contentType)

		// For large uploads, add special handling
		if contentLength > 1024*1024 { // If larger than 1MB
			p.logger.Info("Large upload detected (%d bytes) for %s %s",
				contentLength, req.Method, req.URL.Path)
		}
	}

	proxy.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, err error) {
		p.logger.Error("Proxy error for %s (%s): %v", route.Machine.Name, route.Hostname, err)
		http.Error(rw, "Bad Gateway", http.StatusBadGateway)
	}

	// Disable buffering of response body for streaming uploads/downloads
	proxy.ModifyResponse = func(resp *http.Response) error {
		p.logger.Info("Response from %s: status=%d, content-length=%d",
			route.Name, resp.StatusCode, resp.ContentLength)
		return nil
	}

	proxy.ServeHTTP(w, r)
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

// defaultHealthCheckForDestination derives a route's readiness check from where it
// forwards to: dialing the destination is free, since the proxy is about to connect
// there anyway. HTTP destinations are URLs and may leave the port implicit; TCP
// destinations are already host:port.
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

// MigrateConfigFile writes the machines + routes translation of a legacy config
// next to the original, so an operator can adopt it with a single mv. The original
// is never touched: it is often bind-mounted read-only or checked into a config
// repo, and rewriting it would silently drop every comment. If the sidecar cannot
// be written, the translation is logged instead so nothing is lost.
func MigrateConfigFile(path string, logger Logger) {
	var config Config
	if _, err := toml.DecodeFile(path, &config); err != nil {
		return
	}
	if len(config.Targets) == 0 {
		return
	}

	config.Machines, config.Routes = migrateLegacyTargets(config.Targets)
	config.Targets = nil

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(config); err != nil {
		logger.Error("Could not translate the legacy config: %v", err)
		return
	}
	migrated := dropUnsetIntKeys(buf.String())

	ext := filepath.Ext(path)
	migratedPath := strings.TrimSuffix(path, ext) + ".migrated" + ext

	if err := os.WriteFile(migratedPath, []byte(migrated), 0o600); err != nil {
		logger.Info("This config uses the legacy [[targets]] format. Could not write %s (%v); "+
			"the migrated config follows — save it yourself:\n%s", migratedPath, err, migrated)
		return
	}

	logger.Info("This config uses the legacy [[targets]] format, which will be removed in a future "+
		"release. A migrated copy was written to %s — review it and replace your config with it.", migratedPath)
}

// dropUnsetIntKeys removes "key = 0" lines from encoded TOML. The toml encoder
// honours omitempty for strings but not for ints, and every int key in this config
// means "unset" at zero — emitting them would litter a migrated config with keys
// the operator never wrote.
func dropUnsetIntKeys(encoded string) string {
	lines := strings.Split(encoded, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasSuffix(strings.TrimSpace(line), "= 0") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// buildWOLInterfaces resolves the interfaces a machine is woken through. A machine
// names them one of two ways: a single top-level mac_address, or a list of
// [[machines.interfaces]] blocks. Both end up as the same list, so the wake path
// never has to tell them apart.
func buildWOLInterfaces(entry MachineEntry) ([]WOLInterface, error) {
	if len(entry.Interfaces) == 0 {
		if entry.MacAddress == "" {
			return nil, nil
		}
		if _, err := net.ParseMAC(entry.MacAddress); err != nil {
			return nil, fmt.Errorf("machine %s: invalid mac_address %q", entry.Name, entry.MacAddress)
		}
		return []WOLInterface{{MacAddress: entry.MacAddress, BroadcastIP: entry.BroadcastIP}}, nil
	}

	if entry.MacAddress != "" {
		return nil, fmt.Errorf(
			"machine %s sets both mac_address and [[machines.interfaces]]; move the mac_address into an interfaces block",
			entry.Name)
	}

	interfaces := make([]WOLInterface, 0, len(entry.Interfaces))
	seen := make(map[string]bool, len(entry.Interfaces))
	for i, iface := range entry.Interfaces {
		if iface.MacAddress == "" {
			return nil, fmt.Errorf("machine %s: interface %d needs a mac_address", entry.Name, i+1)
		}
		mac, err := net.ParseMAC(iface.MacAddress)
		if err != nil {
			return nil, fmt.Errorf("machine %s: interface %d has an invalid mac_address %q", entry.Name, i+1, iface.MacAddress)
		}
		if seen[mac.String()] {
			return nil, fmt.Errorf("machine %s lists the interface %s twice", entry.Name, iface.MacAddress)
		}
		seen[mac.String()] = true

		// The machine's broadcast_ip is the default, so interfaces on the same
		// subnet need not repeat it.
		broadcastIP := iface.BroadcastIP
		if broadcastIP == "" {
			broadcastIP = entry.BroadcastIP
		}
		if broadcastIP == "" {
			return nil, fmt.Errorf(
				"machine %s: interface %s needs a broadcast_ip, either its own or the machine's",
				entry.Name, iface.MacAddress)
		}

		interfaces = append(interfaces, WOLInterface{MacAddress: iface.MacAddress, BroadcastIP: broadcastIP})
	}
	return interfaces, nil
}

// migrateLegacyTargets translates [[targets]] blocks into the machines + routes
// form. Each legacy target was a machine and a route rolled into one, so it
// becomes exactly one of each.
func migrateLegacyTargets(targets []Target) ([]MachineEntry, []RouteEntry) {
	machines := make([]MachineEntry, 0, len(targets))
	routes := make([]RouteEntry, 0, len(targets))

	for _, target := range targets {
		machines = append(machines, MachineEntry{
			Name:                 target.Name,
			MacAddress:           target.MacAddress,
			BroadcastIP:          target.BroadcastIP,
			WolPort:              target.WolPort,
			HealthCheck:          target.HealthEndpoint,
			SSHHost:              target.SSHHost,
			SSHUser:              target.SSHUser,
			SSHKeyPath:           target.SSHKeyPath,
			ShutdownCommand:      target.ShutdownCommand,
			ShutdownHTTPUrl:      target.ShutdownHTTPUrl,
			ShutdownHTTPMethod:   target.ShutdownHTTPMethod,
			ShutdownHTTPOKStatus: target.ShutdownHTTPOKStatus,
			InactivityThreshold:  target.InactivityThreshold,
		})
		routes = append(routes, RouteEntry{
			Machine:     target.Name,
			Hostname:    target.Hostname,
			Destination: target.Destination,
			// A legacy health_endpoint gated both waking and forwarding, so it
			// becomes the machine's liveness check and this route's readiness check.
			HealthCheck: target.HealthEndpoint,
		})
	}

	return machines, routes
}

// buildMachinesAndRoutes turns the machine and route blocks of a config file into
// the runtime model: one Machine per machine block, shared by every route that
// names it.
// validateDestination rejects a destination that cannot work for its route kind, at
// load time rather than on the first connection. A TCP route dials the string
// directly, so it must be host:port. An HTTP route builds a reverse proxy from it,
// and url.Parse accepts far too much: "nas.local:2342" parses as scheme "nas.local"
// with opaque body "2342" — dots are legal in scheme names — yielding a proxy that
// 502s every request with nothing in the logs to explain it.
// validateHealthCheck rejects a check the checker cannot actually perform. Check
// dispatches on the scheme — tcp:// dials, anything else is handed to an HTTP client
// — so a bare "nas.local:22" parses as a URL with scheme "nas.local" and fails every
// time, leaving the machine permanently unhealthy exactly as an empty value would.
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

// Simple logger implementation
type StdLogger struct{}

func (l *StdLogger) Info(msg string, args ...interface{}) {
	log.Printf("[INFO] "+msg, args...)
}

func (l *StdLogger) Error(msg string, args ...interface{}) {
	log.Printf("[ERROR] "+msg, args...)
}

func logStartup(logger Logger, version string) {
	logger.Info("Starting doormouse version `%s`", version)
}

// warnUnreadableSSHKeys reports SSH keys the process cannot open. The key is
// otherwise read only when a machine has gone idle, so a permissions mistake
// stays invisible until the first shutdown silently fails, up to an
// inactivity_threshold later. Only a warning: a machine may never go idle, and
// refusing to start would take the proxy down over a path it may never use.
func warnUnreadableSSHKeys(config *ProxyConfig, logger Logger) {
	for name, machine := range config.Machines {
		path := machine.Config.SSHKeyPath
		if path == "" || machine.Config.ShutdownHTTPUrl != "" {
			continue
		}
		// Non-blocking open prevents a FIFO from hanging startup, even if the
		// path is replaced concurrently. Check the opened file, not the path.
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			var info os.FileInfo
			info, err = file.Stat()
			file.Close()
			if err == nil && !info.Mode().IsRegular() {
				err = fmt.Errorf("not a regular file")
			}
		}
		if err != nil {
			logger.Error("Machine %s: cannot read ssh_key_path %s (%v). Shutting this machine "+
				"down over SSH will fail until the file is readable by the user doormouse runs as.", name, path, err)
			continue
		}
	}
}

// Main function
func main() {
	logger := &StdLogger{}
	logStartup(logger, version)

	if len(os.Args) < 2 {
		log.Fatal("Usage: doormouse <config.toml>")
	}

	configFile := os.Args[1]

	// Load configuration
	clock := RealClock{}

	MigrateConfigFile(configFile, logger)

	config, err := LoadConfig(configFile, clock)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	warnUnreadableSSHKeys(config, logger)

	// Initialize dependencies
	healthChecker := NewEndpointHealthChecker(logger, clock)
	wolSender := NewUDPWOLSender()
	sshExecutor := NewDefaultSSHExecutor(logger)

	// Create proxy service
	proxy := NewProxyService(config, healthChecker, wolSender, sshExecutor, logger, clock)

	// Start the service, shutting down cleanly on SIGINT/SIGTERM
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := proxy.Start(ctx); err != nil {
		log.Fatalf("Failed to start proxy: %v", err)
	}

	logger.Info("Shut down cleanly")
}
