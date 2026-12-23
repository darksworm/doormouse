package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	tc "github.com/testcontainers/testcontainers-go"
)

const (
	longerThanOneIdleCheck  = 11 * time.Second
	longerThanTwoIdleChecks = 25 * time.Second
)

func (s suite) connectedClientKeepsMachineAwake(t *testing.T) {
	t.Parallel()
	for name, connect := range map[string]func(*testing.T, machine, tc.Container) (disconnect func()){
		"raw_tcp":      connectRawTCP,
		"http_stream":  openHTTPStream,
		"http_upgrade": upgradeHTTPConnection,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := s.machine(t, flowConfig, 1000, 1000)
			proxy := s.proxy(t, m)

			disconnect := connect(t, m, proxy)
			eventually(t, 10*time.Second, func() bool { return m.state(t).Awake })
			throughout(t, longerThanTwoIdleChecks, func() bool {
				state := m.state(t)
				return state.Awake && state.Shutdowns == 0
			})

			disconnect()
			eventually(t, 25*time.Second, func() bool {
				state := m.state(t)
				return !state.Awake && state.Shutdowns > 0
			})
		})
	}
}

func connectRawTCP(t *testing.T, _ machine, proxy tc.Container) func() {
	t.Helper()
	address, err := proxy.PortEndpoint(context.Background(), "993/tcp", "")
	must(t, err)
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	must(t, err)
	t.Cleanup(func() { conn.Close() })
	return func() { must(t, conn.Close()) }
}

func openHTTPStream(t *testing.T, m machine, proxy tc.Container) func() {
	t.Helper()
	response := openLongResponse(t, proxy, longRequest{path: "/stream"})
	body := bufio.NewReader(response.Body)
	expectLine(t, body, "first\n")
	return func() {
		m.release(t)
		expectLine(t, body, "last\n")
		must(t, response.Body.Close())
	}
}

func upgradeHTTPConnection(t *testing.T, _ machine, proxy tc.Container) func() {
	t.Helper()
	response := openLongResponse(t, proxy, longRequest{path: "/upgrade", header: http.Header{
		"Connection": {"Upgrade"}, "Upgrade": {"e2e-echo"},
	}})
	conn, writable := response.Body.(io.ReadWriteCloser)
	if response.StatusCode != http.StatusSwitchingProtocols || !writable {
		t.Fatalf("upgrade through the proxy: status %d, writable %t", response.StatusCode, writable)
	}
	echoes := bufio.NewReader(conn)
	exchange := func(line string) {
		t.Helper()
		_, err := io.WriteString(conn, line)
		must(t, err)
		expectLine(t, echoes, line)
	}
	exchange("before the idle time\n")
	return func() {
		exchange("after the idle time\n")
		must(t, conn.Close())
	}
}

type longRequest struct {
	path   string
	header http.Header
}

func openLongResponse(t *testing.T, proxy tc.Container, long longRequest) *http.Response {
	t.Helper()
	url, err := proxy.PortEndpoint(context.Background(), "443/tcp", "http")
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url+long.path, nil)
	must(t, err)
	request.Host = "service.test"
	for name, values := range long.header {
		request.Header[name] = values
	}
	response, err := httpClient.Transport.RoundTrip(request)
	must(t, err)
	closeAlsoWhenUpgraded := func() { response.Body.Close() }
	context.AfterFunc(ctx, closeAlsoWhenUpgraded)
	return response
}

func expectLine(t *testing.T, reader *bufio.Reader, want string) {
	t.Helper()
	line, err := reader.ReadString('\n')
	must(t, err)
	if line != want {
		t.Fatalf("got line %q, want %q", line, want)
	}
}

func (s suite) clientHostnameIsLogged(t *testing.T) {
	t.Parallel()
	m := s.machine(t, "client_hostname_lookup = true\n"+flowConfig, 1000, 1000)
	proxy := s.proxy(t, m)
	client := s.client(t, m)
	inspect, err := client.Inspect(context.Background())
	must(t, err)

	execIn(t, client, "wget", "-q", "-O", "-", "--header", "Host: service.test", "http://proxy:443/health")
	want := "(hostname: " + strings.TrimPrefix(inspect.Name, "/") + "."
	if logs := containerLogs(t, proxy); !strings.Contains(logs, want) {
		t.Fatalf("request log does not name the client, want %q", want)
	}
}

func (s suite) legacyConfigAndItsMigratedCopyRunTheWholeCycle(t *testing.T) {
	t.Parallel()
	m := s.machine(t, legacyConfig+"inactivity_threshold = \"1s\"\n", 1000, 1000)
	for _, format := range []string{"targets", "migrated"} {
		before := m.state(t)
		proxy := s.proxy(t, m)
		assertHTTP(t, proxy)
		eventually(t, 25*time.Second, func() bool {
			state := m.state(t)
			return !state.Awake && state.Wakes > before.Wakes && state.Shutdowns > before.Shutdowns
		})
		if format == "targets" {
			execIn(t, proxy, "mv", "/app/config.migrated.toml", "/app/config.toml")
		} else if logs := containerLogs(t, proxy); strings.Contains(logs, "legacy") {
			t.Fatal("the migrated config is still read as legacy")
		}
		grace := 3 * time.Second
		must(t, proxy.Stop(context.Background(), &grace))
	}
}

func (s suite) idleShutdownOverHTTP(t *testing.T) {
	t.Parallel()
	m := s.machine(t, configHeader+`[[machines]]
name = "backend"
mac_address = "02:00:00:00:00:01"
broadcast_ip = "backend"
wol_port = 9009
shutdown_http_url = "http://backend:18080/shutdown"
shutdown_http_method = "PUT"
shutdown_http_ok_status = 409
`+strings.Replace(healthCheckAndThreshold, `"1s"`, `"15s"`, 1)+flowRoutes, 1000, 1000)
	proxy := s.proxy(t, m)
	assertHTTP(t, proxy)
	throughout(t, longerThanOneIdleCheck, func() bool { return m.state(t).Shutdowns == 0 })
	eventually(t, 25*time.Second, func() bool { return m.state(t).Shutdowns > 0 })
	eventually(t, 5*time.Second, func() bool {
		return strings.Contains(containerLogs(t, proxy), "Machine backend has been shut down")
	})
}

func (s suite) hostHeaderChoosesRouteAndRouteOptions(t *testing.T) {
	t.Parallel()
	m := s.machine(t, strings.Replace(flowConfig, `"1s"`, `"0s"`, 1)+`
[[routes]]
machine = "backend"
hostname = "slow.test"
destination = "http://backend:18080"
health_check = "http://backend:18080/ready"
[[routes]]
machine = "backend"
hostname = "keep.test"
destination = "http://backend:18080"
preserve_host = true
`, 1000, 1000)
	proxy := s.proxy(t, m)

	expectResponse(t, proxy, expected{host: "slow.test", path: "/ready", status: http.StatusOK, body: ""})
	expectResponse(t, proxy, expected{host: "service.test", path: "/host", status: http.StatusOK, body: "backend:18081"})
	expectResponse(t, proxy, expected{host: "keep.test", path: "/host", status: http.StatusOK, body: "keep.test"})
	expectResponse(t, proxy, expected{host: "unknown.test", path: "/host", status: http.StatusNotFound, body: "No route configured for this hostname\n"})
}

type expected struct {
	host, path string
	status     int
	body       string
}

func expectResponse(t *testing.T, proxy tc.Container, want expected) {
	t.Helper()
	url, err := proxy.PortEndpoint(context.Background(), "443/tcp", "http")
	must(t, err)
	request, err := http.NewRequest(http.MethodGet, url+want.path, nil)
	must(t, err)
	request.Host = want.host
	response, err := httpClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	must(t, err)
	if response.StatusCode != want.status || string(body) != want.body {
		t.Fatalf("got %d %q, want %+v", response.StatusCode, body, want)
	}
}

func (s suite) machineThatNeverWakesFailsTheClient(t *testing.T) {
	t.Parallel()
	alwaysReadyRoutes := strings.ReplaceAll(flowRoutes, "http://backend:18080/health", "tcp://backend:18080")
	machineWithDeadInterface := strings.Replace(machineFields, wakingInterfaceMAC, deadInterfaceMAC, 1)
	m := s.machine(t, configHeader+"[[machines]]\n"+machineWithDeadInterface+healthCheckAndThreshold+alwaysReadyRoutes, 1000, 1000)
	proxy := s.proxy(t, m)

	expectResponse(t, proxy, expected{host: "service.test", path: "/host", status: http.StatusServiceUnavailable, body: "Service temporarily unavailable\n"})
	if sent := m.state(t).Packets[deadInterfaceMAC+"@"+m.backendIP(t, "backend")]; sent < 2 {
		t.Fatalf("magic packets must be repeated while waiting, got %d", sent)
	}

	address, err := proxy.PortEndpoint(context.Background(), "993/tcp", "")
	must(t, err)
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	if data, err := io.ReadAll(conn); err != nil || len(data) != 0 {
		t.Fatalf("raw TCP client must be closed without data: %q, %v", data, err)
	}
}

func (s suite) httpsListenerServesTheConfiguredCertificate(t *testing.T) {
	t.Parallel()
	certificate, key := selfSignedCertificate(t, "service.test")
	m := s.machine(t, "ssl_certificate = \"/tls/cert.pem\"\nssl_certificate_key = \"/tls/key.pem\"\n"+flowConfig, 1000, 1000)
	proxy := startContainer(t, s.image, append(m.proxyOptions(false, 1000), tc.WithFiles(
		tc.ContainerFile{Reader: bytes.NewReader(certificate), ContainerFilePath: "/tls/cert.pem", FileMode: 0o644},
		tc.ContainerFile{Reader: bytes.NewReader(key), ContainerFilePath: "/tls/key.pem", FileMode: 0o644},
	))...)

	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(certificate)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: trusted, ServerName: "service.test"},
	}}
	url, err := proxy.PortEndpoint(context.Background(), "443/tcp", "https")
	must(t, err)
	request, err := http.NewRequest(http.MethodGet, url+"/host", nil)
	must(t, err)
	request.Host = "service.test"
	response, err := client.Do(request)
	must(t, err)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS request: status %d", response.StatusCode)
	}
}

func selfSignedCertificate(t *testing.T, host string) (certificate, key []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	must(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	must(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func (s suite) stopWaitsForTheRequestInFlight(t *testing.T) {
	t.Parallel()
	m := s.machine(t, flowConfig, 1000, 1000)
	proxy := s.proxy(t, m)
	finish := openHTTPStream(t, m, proxy)

	stopped := make(chan error, 1)
	go func() {
		grace := 20 * time.Second
		stopped <- proxy.Stop(context.Background(), &grace)
	}()
	eventually(t, 5*time.Second, func() bool {
		code, _, err := proxy.Exec(context.Background(), []string{"nc", "-z", "127.0.0.1", "443"})
		must(t, err)
		return code != 0
	})

	finish()
	must(t, <-stopped)
	state, err := proxy.State(context.Background())
	must(t, err)
	if state.ExitCode != 0 {
		t.Fatalf("exit code %d after the last request finished", state.ExitCode)
	}
}
