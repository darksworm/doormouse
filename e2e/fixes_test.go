package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	tc "github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const kernelForgetsClosedClientAfter = 80 * time.Second

func (s suite) closedTCPClientIsReleased(t *testing.T) {
	t.Parallel()
	m := s.machine(t, flowConfig, 1000, 1000)
	s.proxy(t, m)
	client := s.client(t, m)

	execIn(t, client, "sh", "-c", "printf hold | timeout 2 nc proxy 993 || true")
	closed := time.Now()
	eventually(t, 10*time.Second, func() bool { return m.state(t).HeldConns == 1 })

	eventually(t, 150*time.Second, func() bool { return m.state(t).Shutdowns > 0 })
	t.Logf("machine suspended %s after its silent client closed", time.Since(closed).Round(time.Second))
}

func (s suite) halfClosedTCPClientGetsLateReply(t *testing.T) {
	t.Parallel()
	m := s.machine(t, flowConfig, 1000, 1000)
	s.proxy(t, m)
	client := s.client(t, m)

	execIn(t, client, "sh", "-c", "{ printf late | nc proxy 993 | wc -c > /tmp/reply; } >/dev/null 2>&1 &")
	eventually(t, 10*time.Second, func() bool { return m.state(t).Awake })
	throughout(t, kernelForgetsClosedClientAfter+20*time.Second, func() bool { return m.state(t).Shutdowns == 0 })

	m.release(t)
	var reply string
	eventually(t, 10*time.Second, func() bool {
		reply = strings.TrimSpace(execIn(t, client, "cat", "/tmp/reply"))
		return reply != ""
	})
	if reply != "1048576" {
		t.Fatalf("half-closed client got %s bytes, want 1048576", reply)
	}
}

func (s suite) silentSSHHostDoesNotBlockOtherMachines(t *testing.T) {
	t.Parallel()
	stuckMachine := strings.NewReplacer(`"backend"`, `"stuck"`, "backend:2222", "backend:2223").Replace(machineFields)
	stuckMachine = strings.Replace(stuckMachine, `broadcast_ip = "stuck"`, `broadcast_ip = "backend"`, 1)
	stuckMachineStaysHealthy := strings.Replace(healthCheckAndThreshold, "http://backend:18080/health", "tcp://backend:18080", 1)
	m := s.machine(t, flowConfig+"[[machines]]\n"+stuckMachine+stuckMachineStaysHealthy, 1000, 1000)
	proxy := s.proxy(t, m)

	assertHTTP(t, proxy)
	eventually(t, 25*time.Second, func() bool { return m.state(t).SilentLogins > 0 })
	before := m.state(t).Shutdowns

	assertHTTP(t, proxy)
	eventually(t, 90*time.Second, func() bool { return m.state(t).Shutdowns > before })
	if logs := containerLogs(t, proxy); !strings.Contains(logs, "Failed to shut down machine stuck") {
		t.Fatal("the shutdown over a silent SSH host must be reported as failed")
	}
}

func (s suite) proxiedRequestsLeaveNoBackendConnection(t *testing.T) {
	t.Parallel()
	const requests = 20
	m := s.machine(t, strings.Replace(flowConfig, `"1s"`, `"0s"`, 1), 1000, 1000)
	proxy := s.proxy(t, m)

	for range requests {
		assertHTTP(t, proxy)
	}
	if seen := m.state(t).SeenRouteConns; seen == 0 {
		t.Fatal("the requests did not reach the counted listener")
	}
	eventually(t, 5*time.Second, func() bool {
		open := m.state(t).OpenRouteConns
		if open != 0 {
			t.Logf("%d backend connections still open", open)
			time.Sleep(time.Second)
		}
		return open == 0
	})
}

func (s suite) negativeThresholdStopsTheStart(t *testing.T) {
	t.Parallel()
	for format, config := range map[string]string{
		"machines": strings.Replace(flowConfig, `"1s"`, `"-5m"`, 1),
		"targets":  legacyConfig + "inactivity_threshold = \"-5m\"\n",
	} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			proxy := startContainer(t, s.image,
				tc.WithFiles(tc.ContainerFile{
					Reader: strings.NewReader(config), ContainerFilePath: "/app/config.toml", FileMode: 0o644,
				}),
				tc.WithWaitStrategy(wait.ForExit()),
			)
			state, err := proxy.State(context.Background())
			must(t, err)
			logs := containerLogs(t, proxy)
			if state.ExitCode == 0 || !strings.Contains(logs, `inactivity_threshold must not be negative, got "-5m"`) {
				t.Fatalf("a negative threshold must stop the start by name: exit code %d, logs %s", state.ExitCode, logs)
			}
		})
	}
}
