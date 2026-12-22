package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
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
	SendWOL(macAddr, broadcastIP string, port int) error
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
// to live on the dialer rather than relying on the caller's context: waitForWake and
// markReadyIfHealthy pass their caller's context through undeadlined, and a dropped
// SYN would otherwise block for the kernel's whole retry schedule.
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
	Name                 string           `toml:"name"`
	MacAddress           string           `toml:"mac_address,omitempty"`
	BroadcastIP          string           `toml:"broadcast_ip,omitempty"`
	WolPort              int              `toml:"wol_port,omitempty"`
	Interfaces           []InterfaceEntry `toml:"interfaces,omitempty"`
	HealthCheck          string           `toml:"health_check,omitempty"`
	SSHHost              string           `toml:"ssh_host,omitempty"`
	SSHUser              string           `toml:"ssh_user,omitempty"`
	SSHKeyPath           string           `toml:"ssh_key_path,omitempty"`
	ShutdownCommand      string           `toml:"shutdown_command,omitempty"`
	ShutdownHTTPUrl      string           `toml:"shutdown_http_url,omitempty"`
	ShutdownHTTPMethod   string           `toml:"shutdown_http_method,omitempty"`
	ShutdownHTTPOKStatus int              `toml:"shutdown_http_ok_status,omitempty"`
	InactivityThreshold  string           `toml:"inactivity_threshold,omitempty"`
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
	Interfaces           []WOLInterface
	WolPort              int
	HealthCheck          string
	SSHHost              string
	SSHUser              string
	SSHKeyPath           string
	ShutdownCommand      string
	ShutdownHTTPUrl      string
	ShutdownHTTPMethod   string
	ShutdownHTTPOKStatus int
	InactivityThreshold  time.Duration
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
	LastActivity time.Time
	openConns    int
	// wolFailures holds the interfaces already reported as unreachable during
	// the current wake, so a dead one is logged once and not on every resend.
	wolFailures map[string]bool
	mu          sync.RWMutex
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

// Wake-on-LAN sender implementation
type UDPWOLSender struct {
	logger Logger
}

func NewUDPWOLSender(logger Logger) *UDPWOLSender {
	return &UDPWOLSender{logger: logger}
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

func (w *UDPWOLSender) SendWOL(macAddr, broadcastIP string, port int) error {
	// Parse MAC address
	mac, err := net.ParseMAC(macAddr)
	if err != nil {
		return fmt.Errorf("invalid MAC address: %w", err)
	}

	// Create magic packet
	packet := w.createMagicPacket(mac)

	// Send UDP packet
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", broadcastIP, port))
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

func (p *ProxyService) wakeAndWait(ctx context.Context, machine *Machine) error {
	machine.mu.Lock()
	if machine.IsWaking {
		machine.mu.Unlock()
		p.logger.Info("Machine %s wake already in progress, joining existing wait",
			machine.Name)
		return p.waitForWake(ctx, machine)
	}

	machine.IsWaking = true
	machine.wolFailures = nil
	machine.mu.Unlock()

	defer func() {
		machine.mu.Lock()
		machine.IsWaking = false
		machine.mu.Unlock()
	}()

	err := p.sendWOL(machine)

	machine.mu.Lock()
	machine.LastActivity = p.clock.Now()
	machine.mu.Unlock()

	if err != nil {
		return fmt.Errorf("failed to send WOL: %w", err)
	}

	p.logger.Info("WOL packet sent to %s, waiting for server to wake",
		machine.Name)

	return p.waitForWake(ctx, machine)
}

// sendWOL sends a magic packet to every interface of the machine. The proxy
// cannot know which interface is able to wake the box, so one that fails must
// not stop the others: it is an error only when no packet went out at all.
func (p *ProxyService) sendWOL(machine *Machine) error {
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
		err := p.wolSender.SendWOL(iface.MacAddress, iface.BroadcastIP, machine.Config.WolPort)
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

func (p *ProxyService) waitForWake(ctx context.Context, machine *Machine) error {
	timeout := p.clock.After(p.config.Timeout)
	healthCheckTicker := p.clock.NewTicker(p.config.PollInterval)
	defer healthCheckTicker.Stop()

	wolTicker := p.clock.NewTicker(500 * time.Millisecond)
	defer wolTicker.Stop()

	wakeStartTime := p.clock.Now()
	p.logger.Info("Waiting for %s to wake (poll interval %v, timeout %v)",
		machine.Name, p.config.PollInterval, p.config.Timeout)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("timeout waiting for %s to wake up after %v",
				machine.Name, p.config.Timeout)
		case <-wolTicker.C():
			// Send additional WOL packets while waiting
			err := p.sendWOL(machine)
			if err != nil {
				p.logger.Error("Failed to send additional WOL packet: %v", err)
				// Continue waiting even if a packet fails to send
			} else {
				p.logger.Info("Sent additional WOL packet to %s",
					machine.Name)
			}
		case <-healthCheckTicker.C():
			if p.healthChecker.Check(ctx, machine.Config.HealthCheck, "", "wake") {
				machine.mu.Lock()
				machine.IsHealthy = true
				machine.LastCheck = p.clock.Now()
				machine.mu.Unlock()

				wakeDuration := p.clock.Now().Sub(wakeStartTime)
				p.logger.Info("Machine %s woke up after %v",
					machine.Name, wakeDuration)
				return nil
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

	return &ProxyConfig{
		Port:                  config.Port,
		SSLCertificate:        config.SSLCertificate,
		SSLCertificateKey:     config.SSLCertificateKey,
		Timeout:               timeout,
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

		interfaces, err := buildWOLInterfaces(entry)
		if err != nil {
			return routing{}, err
		}

		machines[entry.Name] = &Machine{
			Name: entry.Name,
			Config: &MachineConfig{
				Interfaces:           interfaces,
				WolPort:              entry.WolPort,
				HealthCheck:          entry.HealthCheck,
				SSHHost:              entry.SSHHost,
				SSHUser:              entry.SSHUser,
				SSHKeyPath:           entry.SSHKeyPath,
				ShutdownCommand:      entry.ShutdownCommand,
				ShutdownHTTPUrl:      entry.ShutdownHTTPUrl,
				ShutdownHTTPMethod:   entry.ShutdownHTTPMethod,
				ShutdownHTTPOKStatus: entry.ShutdownHTTPOKStatus,
				InactivityThreshold:  inactivityThreshold,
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
