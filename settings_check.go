package main

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

func parsePositiveDuration(value string) (time.Duration, error) {
	duration, err := time.ParseDuration(value)
	if err == nil && duration <= 0 {
		err = fmt.Errorf("must be longer than 0, got %q", value)
	}
	return duration, err
}

func logUnusableSettings(config *ProxyConfig, logger Logger) {
	for _, name := range slices.Sorted(maps.Keys(config.Machines)) {
		for _, fault := range machineFaults(config.Machines[name].Config) {
			logger.Error("Machine %s: %s", name, fault)
		}
	}
}

func machineFaults(cfg *MachineConfig) []string {
	return append(wakeFaults(cfg), shutdownFaults(cfg)...)
}

func wakeFaults(cfg *MachineConfig) []string {
	for _, wolInterface := range cfg.Interfaces {
		if wolInterface.BroadcastIP == "" {
			return []string{"mac_address is set, but broadcast_ip is not. doormouse cannot wake this machine until it is."}
		}
	}
	return nil
}

func shutdownFaults(cfg *MachineConfig) []string {
	if cfg.InactivityThreshold == 0 {
		return nil
	}
	if cfg.ShutdownHTTPUrl != "" {
		return httpShutdownFaults(cfg)
	}
	return sshShutdownFaults(cfg)
}

func httpShutdownFaults(cfg *MachineConfig) []string {
	parsed, err := url.Parse(cfg.ShutdownHTTPUrl)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return []string{"shutdown_http_url must start with http:// or https:// and name a host. " +
			"Shutting this machine down over HTTP will fail until it does."}
	}
	return nil
}

func sshShutdownFaults(cfg *MachineConfig) []string {
	if cfg.SSHHost+cfg.SSHUser+cfg.SSHKeyPath+cfg.ShutdownCommand == "" {
		return []string{"inactivity_threshold is set, but no shutdown method is. The machine will never be shut down " +
			"until you set shutdown_http_url, or ssh_host, ssh_user, ssh_key_path and shutdown_command."}
	}
	var faults []string
	if missing := missingSSHSettings(cfg); len(missing) > 0 {
		faults = append(faults, fmt.Sprintf("shutting this machine down over SSH also needs %s. "+
			"It will never be shut down until that is set.", strings.Join(missing, ", ")))
	}
	if cfg.SSHHost != "" && !hasPort(cfg.SSHHost) {
		faults = append(faults, fmt.Sprintf("ssh_host %q must be host:port, such as nas.local:22. "+
			"Shutting this machine down over SSH will fail until it is.", cfg.SSHHost))
	}
	return faults
}

func missingSSHSettings(cfg *MachineConfig) []string {
	var missing []string
	for _, setting := range []struct{ name, value string }{
		{"ssh_host", cfg.SSHHost},
		{"ssh_user", cfg.SSHUser},
		{"ssh_key_path", cfg.SSHKeyPath},
		{"shutdown_command", cfg.ShutdownCommand},
	} {
		if setting.value == "" {
			missing = append(missing, setting.name)
		}
	}
	return missing
}

func hasPort(address string) bool {
	_, port, err := net.SplitHostPort(address)
	return err == nil && port != ""
}
