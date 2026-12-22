package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

func MigrateConfigFile(path string, logger Logger) {
	var config Config
	if _, err := toml.DecodeFile(path, &config); err != nil {
		return
	}
	if len(config.Targets) == 0 {
		return
	}

	migrated, err := encodeAsMachinesAndRoutes(config)
	if err != nil {
		logger.Error("Could not translate the legacy config: %v", err)
		return
	}
	writeMigratedSidecarOrLogIt(path, migrated, logger)
}

func encodeAsMachinesAndRoutes(config Config) (string, error) {
	config.Machines, config.Routes = migrateLegacyTargets(config.Targets)
	config.Targets = nil

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(config); err != nil {
		return "", err
	}
	return dropUnsetIntKeys(buf.String()), nil
}

func writeMigratedSidecarOrLogIt(path, migrated string, logger Logger) {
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

func migrateLegacyTargets(targets []Target) ([]MachineEntry, []RouteEntry) {
	machines := make([]MachineEntry, 0, len(targets))
	routes := make([]RouteEntry, 0, len(targets))

	for _, target := range targets {
		machines = append(machines, machineOfLegacyTarget(target))
		routes = append(routes, routeOfLegacyTarget(target))
	}

	return machines, routes
}

func machineOfLegacyTarget(target Target) MachineEntry {
	return MachineEntry{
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
	}
}

func routeOfLegacyTarget(target Target) RouteEntry {
	return RouteEntry{
		Machine:     target.Name,
		Hostname:    target.Hostname,
		Destination: target.Destination,
		HealthCheck: target.HealthEndpoint,
	}
}
