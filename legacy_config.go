package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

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
