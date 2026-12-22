package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const legacyConfigWithoutThreshold = `
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[targets]]
name = "server"
hostname = "server.local"
destination = "http://192.0.2.1"
health_endpoint = "http://192.0.2.1/health"
mac_address = "aa:bb:cc:dd:ee:ff"
broadcast_ip = "192.0.2.255"
wol_port = 9
`

func loadConfigWithThreshold(t *testing.T, config, threshold string) (*ProxyConfig, error) {
	t.Helper()
	line := fmt.Sprintf("wol_port = 9\ninactivity_threshold = %q", threshold)
	config = strings.Replace(config, "wol_port = 9", line, 1)
	return LoadConfig(writeTempConfig(t, config), RealClock{})
}

func TestLoadConfig_NegativeInactivityThresholdIsRefused(t *testing.T) {
	for format, config := range map[string]string{"machines": validConfig, "targets": legacyConfigWithoutThreshold} {
		for _, threshold := range []string{"-5m", "-1ns"} {
			t.Run(format+" "+threshold, func(t *testing.T) {
				_, err := loadConfigWithThreshold(t, config, threshold)

				want := fmt.Sprintf("machine server: inactivity_threshold must not be negative, got %q; "+
					"leave it out or set \"0s\" to never shut the machine down", threshold)
				if err == nil || err.Error() != want {
					t.Errorf("got error %v, want %q", err, want)
				}
			})
		}
	}
}

func TestLoadConfig_ZeroOrUnsetInactivityThresholdNeverShutsDown(t *testing.T) {
	for _, threshold := range []string{"0s", "0", "-0s", ""} {
		t.Run(fmt.Sprintf("%q", threshold), func(t *testing.T) {
			config, err := loadConfigWithThreshold(t, validConfig, threshold)
			if err != nil {
				t.Fatal(err)
			}
			tp := newTestProxy(t, nil)
			tp.machine.IsHealthy = true
			tp.machine.Config.InactivityThreshold = config.Machines["server"].Config.InactivityThreshold
			tp.clock.Advance(1000 * time.Hour)

			tp.svc.checkInactiveMachines()

			if !tp.machine.IsHealthy {
				t.Error("the machine was shut down")
			}
		})
	}
}
