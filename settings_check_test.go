package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

func TestLoadConfig_RefusesAnIntervalThatIsNotLongerThanZero(t *testing.T) {
	refused := []struct{ setting, value string }{
		{"poll_interval", "0s"},
		{"poll_interval", "-1ns"},
		{"health_check_interval", "0"},
		{"health_check_interval", "-1ns"},
	}
	for format, config := range configFormats {
		for _, tc := range refused {
			t.Run(fmt.Sprintf("%s %s %s", format, tc.setting, tc.value), func(t *testing.T) {
				line := regexp.MustCompile("(?m)^" + tc.setting + " = .*$")
				broken := line.ReplaceAllString(config, fmt.Sprintf("%s = %q", tc.setting, tc.value))

				_, err := LoadConfig(writeTempConfig(t, broken), RealClock{})

				want := fmt.Sprintf("invalid %s: must be longer than 0, got %q", tc.setting, tc.value)
				if err == nil || err.Error() != want {
					t.Errorf("got error %v, want %q", err, want)
				}
			})
		}
	}
}

func errorsWithMachineSettings(t *testing.T, settings string) []string {
	t.Helper()
	return errorsAtTheStart(t, strings.Replace(machinesConfigWithoutThreshold, "wol_port = 9", "wol_port = 9\n"+settings, 1))
}

func errorsAtTheStart(t *testing.T, config string) []string {
	t.Helper()
	loaded, err := LoadConfig(writeTempConfig(t, config), RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	logger := &startupLogger{}
	logUnusableSettings(loaded, logger)
	return logger.error
}

func TestLogUnusableSettings_NamesAThresholdWithoutAShutdownMethod(t *testing.T) {
	m1MustEqual(t, errorsWithMachineSettings(t, `inactivity_threshold = "1h"`), []string{
		"Machine server: inactivity_threshold is set, but no shutdown method is. The machine will never be shut down " +
			"until you set shutdown_http_url, or ssh_host, ssh_user, ssh_key_path and shutdown_command."})
}

func TestLogUnusableSettings_AcceptsAMachineThatIsNeverShutDown(t *testing.T) {
	m1MustEqual(t, errorsWithMachineSettings(t, ""), nil)
}

const sshShutdown = `
inactivity_threshold = "1h"
ssh_host = "nas.local:22"
ssh_user = "doormouse"
ssh_key_path = "/app/ssh_key"
shutdown_command = "sudo systemctl suspend"
`

func TestLogUnusableSettings_NamesTheMissingSSHSettings(t *testing.T) {
	withoutUser := strings.Replace(sshShutdown, "ssh_user = \"doormouse\"\n", "", 1)
	m1MustEqual(t, errorsWithMachineSettings(t, withoutUser), []string{
		"Machine server: shutting this machine down over SSH also needs ssh_user. It will never be shut down until that is set."})

	onlyHost := "inactivity_threshold = \"1h\"\nssh_host = \"nas.local:22\""
	m1MustEqual(t, errorsWithMachineSettings(t, onlyHost), []string{
		"Machine server: shutting this machine down over SSH also needs ssh_user, ssh_key_path, shutdown_command. " +
			"It will never be shut down until that is set."})
}

func TestLogUnusableSettings_NamesAnSSHHostWithoutAPort(t *testing.T) {
	for _, host := range []string{"nas.local", "nas.local:", "fe80::1"} {
		m1MustEqual(t, errorsWithMachineSettings(t, strings.Replace(sshShutdown, "nas.local:22", host, 1)), []string{
			fmt.Sprintf("Machine server: ssh_host %q must be host:port, such as nas.local:22. "+
				"Shutting this machine down over SSH will fail until it is.", host)})
	}
	m1MustEqual(t, errorsWithMachineSettings(t, sshShutdown), nil)
}

func TestLogUnusableSettings_NamesAShutdownURLThatIsNotHTTP(t *testing.T) {
	for _, url := range []string{"nas.local/off", "nas.local:8080/off", "192.0.2.1:8080/off", "ftp://nas.local/off", "http:///off"} {
		m1MustEqual(t, errorsWithMachineSettings(t, fmt.Sprintf("inactivity_threshold = \"1h\"\nshutdown_http_url = %q", url)), []string{
			"Machine server: shutdown_http_url must start with http:// or https:// and name a host. " +
				"Shutting this machine down over HTTP will fail until it does."})
	}
	for _, url := range []string{"http://nas.local/off", "HTTPS://nas.local:8443/off"} {
		m1MustEqual(t, errorsWithMachineSettings(t, fmt.Sprintf("inactivity_threshold = \"1h\"\nshutdown_http_url = %q", url)), nil)
	}
}

func TestLogUnusableSettings_NamesEveryFaultOfAMachine(t *testing.T) {
	m1MustEqual(t, errorsWithMachineSettings(t, "inactivity_threshold = \"1h\"\nssh_host = \"nas.local\""), []string{
		"Machine server: shutting this machine down over SSH also needs ssh_user, ssh_key_path, shutdown_command. " +
			"It will never be shut down until that is set.",
		"Machine server: ssh_host \"nas.local\" must be host:port, such as nas.local:22. " +
			"Shutting this machine down over SSH will fail until it is."})
}

func TestLogUnusableSettings_AcceptsTheShippedExampleConfig(t *testing.T) {
	shipped, err := os.ReadFile("config.toml")
	if err != nil {
		t.Fatal(err)
	}
	m1MustEqual(t, errorsAtTheStart(t, string(shipped)), nil)
}

func TestLogUnusableSettings_NamesAMissingBroadcastIP(t *testing.T) {
	for format, config := range configFormats {
		t.Run(format, func(t *testing.T) {
			withoutBroadcastIP := regexp.MustCompile("(?m)^broadcast_ip = .*$").ReplaceAllString(config, "")
			m1MustEqual(t, errorsAtTheStart(t, withoutBroadcastIP), []string{
				"Machine server: mac_address is set, but broadcast_ip is not. doormouse cannot wake this machine until it is."})
		})
	}
}

func (b m1Binary) unusableSettingIsAnError(t *testing.T) {
	blocks := strings.Replace(m1MachineAndRoute, "ssh_key_path = \"%[2]s\"", "inactivity_threshold = \"1h\"", 1)
	p := b.start(t, m1Config{blocks: blocks, timeout: "1m"}.write(t))
	p.waitForPort(t)
	p.signal(t, syscall.SIGTERM)
	p.mustExit(t, 0, m1FirstLine,
		"[ERROR] Machine nas: inactivity_threshold is set, but no shutdown method is.",
		"[INFO] Waiting for initial health checks to complete...",
		"[INFO] Shut down cleanly")
}
