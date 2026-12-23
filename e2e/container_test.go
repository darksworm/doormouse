package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/docker/docker/api/types/container"
	tc "github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestContainerImage(t *testing.T) {
	suite := buildSuite(t)

	t.Run("runtime", func(t *testing.T) {
		t.Parallel()
		for _, uid := range []int{1000, 1001} {
			t.Run(strconv.Itoa(uid), func(t *testing.T) {
				t.Parallel()
				env := suite.machine(t, modernConfig, uid, uid)
				proxy := startContainer(t, suite.image, env.proxyOptions(false, uid)...)
				assertProcessUID(t, proxy, uid)
				if uid == 1000 && strings.TrimSpace(execIn(t, proxy, "id", "-un")) != "doormouse" {
					t.Fatal("UID 1000 must resolve to the dedicated doormouse account")
				}
				if state := env.state(t); state.Awake || state.Wakes != 0 {
					t.Fatalf("backend should initially be asleep: %+v", state)
				}

				if uid == 1000 {
					assertHTTP(t, proxy)
					assertTCP(t, proxy)
				} else {
					assertTCP(t, proxy)
					assertHTTP(t, proxy)
				}
				if state := env.state(t); !state.Awake || state.Wakes == 0 {
					t.Fatalf("traffic did not wake the backend: %+v", state)
				}

				eventually(t, 25*time.Second, func() bool {
					state := env.state(t)
					return !state.Awake && state.Shutdowns > 0
				})
				if logs := containerLogs(t, proxy); strings.Contains(logs, "cannot read ssh_key_path") {
					t.Fatalf("readable key was rejected: %s", logs)
				}
				grace := 3 * time.Second
				must(t, proxy.Stop(context.Background(), &grace))
				state, err := proxy.State(context.Background())
				must(t, err)
				if state.ExitCode != 0 {
					t.Fatalf("SIGTERM should shut down cleanly, exit code %d", state.ExitCode)
				}
			})
		}
	})

	t.Run("two_interfaces", func(t *testing.T) {
		t.Parallel()
		env := suite.machineOn(t, twoInterfaceConfig, 1000, 1000, "backend", "backend-wifi")
		proxy := startContainer(t, suite.image, env.proxyOptions(false, 1000)...)
		if state := env.state(t); state.Awake || len(state.Packets) != 0 {
			t.Fatalf("backend should initially be asleep and unsignalled: %+v", state)
		}

		assertHTTP(t, proxy)

		dead := deadInterfaceMAC + "@" + env.backendIP(t, "backend")
		waking := wakingInterfaceMAC + "@" + env.backendIP(t, "backend-wifi")
		state := env.state(t)
		if state.Packets[dead] == 0 || state.Packets[waking] == 0 || len(state.Packets) != 2 {
			t.Fatalf("want magic packets at exactly %s and %s, got %v", dead, waking, state.Packets)
		}
	})

	t.Run("migration", func(t *testing.T) {
		t.Parallel()
		for _, readOnly := range []bool{false, true} {
			name := "writable_directory"
			if readOnly {
				name = "read_only_file_and_unreadable_key"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				keyUID := 1000
				if readOnly {
					keyUID = 1001
				}
				env := suite.machine(t, legacyConfig, 1000, keyUID)
				proxy := startContainer(t, suite.image, env.proxyOptions(readOnly, 1000)...)
				assertHTTP(t, proxy)
				original, err := os.ReadFile(filepath.Join(env.dir, "config.toml"))
				must(t, err)
				if string(original) != legacyConfig {
					t.Fatal("migration modified the original config")
				}
				logs := containerLogs(t, proxy)
				if readOnly {
					if !strings.Contains(logs, "cannot read ssh_key_path /app/ssh_key") {
						t.Fatal("unreadable key must warn without preventing requests")
					}
					const marker = "the migrated config follows — save it yourself:\n"
					_, migrated, found := strings.Cut(logs, marker)
					if !found {
						t.Fatalf("missing migration fallback: %s", logs)
					}
					lines := strings.Split(migrated, "\n")
					for i, line := range lines {
						if len(line) >= 5 && line[4] == '/' {
							lines = lines[:i]
							break
						}
					}
					assertMigratedConfig(t, strings.Join(lines, "\n"))
					if code, _, err := proxy.Exec(context.Background(), []string{"test", "!", "-e", "/app/config.migrated.toml"}); err != nil || code != 0 {
						t.Fatalf("unexpected sidecar in read-only setup: code=%d, error=%v", code, err)
					}
					return
				}
				file := filepath.Join(env.dir, "config.migrated.toml")
				info, err := os.Stat(file)
				must(t, err)
				stat := info.Sys().(*syscall.Stat_t)
				if info.Mode().Perm() != 0o600 || stat.Uid != 1000 || stat.Gid != 1000 {
					t.Fatalf("migration permissions: mode=%o owner=%d:%d", info.Mode().Perm(), stat.Uid, stat.Gid)
				}
				assertMigratedConfig(t, execIn(t, proxy, "cat", "/app/config.migrated.toml"))
			})
		}
	})

	t.Run("connected_client_keeps_machine_awake", suite.connectedClientKeepsMachineAwake)
	t.Run("client_hostname_is_logged", suite.clientHostnameIsLogged)
	t.Run("legacy_config_and_its_migrated_copy", suite.legacyConfigAndItsMigratedCopyRunTheWholeCycle)
	t.Run("idle_shutdown_over_http", suite.idleShutdownOverHTTP)
	t.Run("host_header_chooses_route", suite.hostHeaderChoosesRouteAndRouteOptions)
	t.Run("machine_that_never_wakes", suite.machineThatNeverWakesFailsTheClient)
	t.Run("https_listener", suite.httpsListenerServesTheConfiguredCertificate)
	t.Run("stop_waits_for_request_in_flight", suite.stopWaitsForTheRequestInFlight)

	t.Run("fix_closed_tcp_client_is_released", suite.closedTCPClientIsReleased)
	t.Run("fix_half_closed_tcp_client_gets_late_reply", suite.halfClosedTCPClientGetsLateReply)
	t.Run("fix_silent_ssh_host_does_not_block_other_machines", suite.silentSSHHostDoesNotBlockOtherMachines)
	t.Run("fix_no_backend_connection_left", suite.proxiedRequestsLeaveNoBackendConnection)
	t.Run("fix_negative_threshold_stops_the_start", suite.negativeThresholdStopsTheStart)

	t.Run("capability_required", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		proxy, err := tc.Run(ctx, suite.image, tc.WithHostConfigModifier(func(h *container.HostConfig) {
			h.CapDrop = []string{"ALL"}
		}))
		tc.CleanupContainer(t, proxy)
		// why: a container runtime may report an exec failure from Start, or start the
		// container and report it through stderr and a nonzero exit.
		var failure string
		if err != nil {
			failure = err.Error()
		} else {
			must(t, wait.ForExit().WaitUntilReady(ctx, proxy))
			state, err := proxy.State(ctx)
			must(t, err)
			failure = containerLogs(t, proxy)
			if state.ExitCode == 0 {
				t.Fatalf("missing capability should cause a nonzero exit: %s", failure)
			}
		}
		if !strings.Contains(strings.ToLower(failure), "operation not permitted") {
			t.Fatalf("exec must fail specifically because the file capability was dropped, got: %s", failure)
		}
	})
}

func assertProcessUID(t *testing.T, proxy tc.Container, uid int) {
	t.Helper()
	status := execIn(t, proxy, "cat", "/proc/1/status")
	seen := 0
	for _, line := range strings.Split(status, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || (fields[0] != "Uid:" && fields[0] != "Gid:") {
			continue
		}
		seen++
		if len(fields) != 5 {
			t.Fatalf("malformed process identity: %s", line)
		}
		for _, value := range fields[1:] {
			if value != strconv.Itoa(uid) {
				t.Fatalf("process must run as %d:%d, got %s", uid, uid, line)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("missing UID/GID in process status: %s", status)
	}
}

func assertHTTP(t *testing.T, proxy tc.Container) {
	t.Helper()
	url, err := proxy.PortEndpoint(context.Background(), "443/tcp", "http")
	must(t, err)
	payload := "http request through " + t.Name()
	request, err := http.NewRequest(http.MethodPost, url+"/echo", strings.NewReader(payload))
	must(t, err)
	request.Host = "service.test"
	response, err := httpClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	must(t, err)
	if response.StatusCode != http.StatusCreated || response.Header.Get("X-Backend") != "doormouse-e2e" || string(body) != payload {
		t.Fatalf("HTTP forwarding: status=%d headers=%v body=%q", response.StatusCode, response.Header, body)
	}
}

func assertTCP(t *testing.T, proxy tc.Container) {
	t.Helper()
	address, err := proxy.PortEndpoint(context.Background(), "993/tcp", "")
	must(t, err)
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	payload := []byte("raw TCP\x00through " + t.Name())
	_, err = conn.Write(payload)
	must(t, err)
	must(t, conn.(*net.TCPConn).CloseWrite())
	body, err := io.ReadAll(conn)
	must(t, err)
	if !bytes.Equal(body, append([]byte("tcp:"), payload...)) {
		t.Fatalf("TCP forwarding after half-close: got %q", body)
	}
}

func assertMigratedConfig(t *testing.T, data string) {
	t.Helper()
	var config struct {
		Machines []struct{ Name, SSHKeyPath string }               `toml:"machines"`
		Routes   []struct{ Machine, Hostname, Destination string } `toml:"routes"`
		Targets  []any                                             `toml:"targets"`
	}
	_, err := toml.Decode(data, &config)
	must(t, err)
	if len(config.Targets) != 0 || len(config.Machines) != 1 || len(config.Routes) != 1 ||
		config.Machines[0].Name != "backend" || config.Routes[0].Machine != "backend" ||
		config.Routes[0].Hostname != "service.test" || config.Routes[0].Destination != "http://backend:18080" {
		t.Fatalf("incorrect migration: %s", data)
	}
}
