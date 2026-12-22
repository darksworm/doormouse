package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const l1LegacyConfig = `# kept by hand
port = "8080"
timeout = "1m"
request_header_timeout = "11s"
client_hostname_lookup = true
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[targets]]
name = "alpha"
hostname = "alpha.local"
destination = "http://192.168.1.10:80"
health_endpoint = "http://192.168.1.10:80/health"
mac_address = "AA:BB:CC:DD:EE:01"
broadcast_ip = "192.168.1.255"
wol_port = 7
ssh_host = "alpha.ssh:22"
ssh_user = "admin"
ssh_key_path = "/keys/alpha"
shutdown_command = "poweroff"
shutdown_http_url = "http://192.168.1.10:81/off"
shutdown_http_method = "PUT"
shutdown_http_ok_status = 202
inactivity_threshold = "1h"

[[targets]]
name = "beta"
hostname = "beta.local"
destination = "http://192.168.1.20:80"
health_endpoint = "tcp://192.168.1.20:22"
`

const l1MigratedConfig = `port = "8080"
timeout = "1m"
request_header_timeout = "11s"
client_hostname_lookup = true
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[machines]]
  name = "alpha"
  mac_address = "AA:BB:CC:DD:EE:01"
  broadcast_ip = "192.168.1.255"
  wol_port = 7
  health_check = "http://192.168.1.10:80/health"
  ssh_host = "alpha.ssh:22"
  ssh_user = "admin"
  ssh_key_path = "/keys/alpha"
  shutdown_command = "poweroff"
  shutdown_http_url = "http://192.168.1.10:81/off"
  shutdown_http_method = "PUT"
  shutdown_http_ok_status = 202
  inactivity_threshold = "1h"

[[machines]]
  name = "beta"
  health_check = "tcp://192.168.1.20:22"

[[routes]]
  machine = "alpha"
  hostname = "alpha.local"
  destination = "http://192.168.1.10:80"
  health_check = "http://192.168.1.10:80/health"

[[routes]]
  machine = "beta"
  hostname = "beta.local"
  destination = "http://192.168.1.20:80"
  health_check = "tcp://192.168.1.20:22"
`

func l1WriteConfig(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func l1AssertFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s holds:\n%s\nwant:\n%s", path, got, want)
	}
}

func l1AssertDir(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s holds %q, want %q", dir, got, want)
	}
}

func l1AssertLogs(t *testing.T, logger *startupLogger, wantInfo ...string) {
	t.Helper()
	if !reflect.DeepEqual(logger.info, wantInfo) {
		t.Errorf("info lines = %q, want %q", logger.info, wantInfo)
	}
	if len(logger.error) != 0 {
		t.Errorf("error lines = %q, want none", logger.error)
	}
}

func TestChar_L1_MigrateConfigFile_NothingToMigrate(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "not TOML", content: "[[targets]\nname = "},
		{name: "broken after a complete target", content: l1LegacyConfig + "\nport ="},
		{name: "wrong type in the second target", content: "[[targets]]\nname = \"alpha\"\n\n[[targets]]\nname = 5\n"},
		{name: "empty file", content: ""},
		{name: "already machines and routes", content: l1MigratedConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := l1WriteConfig(t, "x.toml", tt.content)
			logger := &startupLogger{}

			MigrateConfigFile(path, logger)

			l1AssertLogs(t, logger)
			l1AssertDir(t, filepath.Dir(path), "x.toml")
			l1AssertFile(t, path, tt.content)
		})
	}
}

func TestChar_L1_MigrateConfigFile_MissingFileIsSilent(t *testing.T) {
	dir := t.TempDir()
	logger := &startupLogger{}

	MigrateConfigFile(filepath.Join(dir, "absent.toml"), logger)

	l1AssertLogs(t, logger)
	l1AssertDir(t, dir)
}

func TestChar_L1_MigrateConfigFile_WritesSidecarNextToUntouchedOriginal(t *testing.T) {
	tests := []struct {
		original string
		sidecar  string
	}{
		{original: "x.toml", sidecar: "x.migrated.toml"},
		{original: "x", sidecar: "x.migrated"},
		{original: "x.toml.toml", sidecar: "x.toml.migrated.toml"},
	}
	for _, tt := range tests {
		t.Run(tt.original, func(t *testing.T) {
			path := l1WriteConfig(t, tt.original, l1LegacyConfig)
			sidecar := filepath.Join(filepath.Dir(path), tt.sidecar)
			logger := &startupLogger{}

			MigrateConfigFile(path, logger)

			l1AssertFile(t, path, l1LegacyConfig)
			l1AssertFile(t, sidecar, l1MigratedConfig)
			info, err := os.Stat(sidecar)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode() != 0o600 {
				t.Errorf("sidecar mode = %v, want -rw-------", info.Mode())
			}
			l1AssertLogs(t, logger, "This config uses the legacy [[targets]] format, which will be removed in a future "+
				"release. A migrated copy was written to "+sidecar+" — review it and replace your config with it.")
		})
	}
}

func TestChar_L1_MigrateConfigFile_DropsAFalseClientHostnameLookup(t *testing.T) {
	path := l1WriteConfig(t, "x.toml",
		strings.Replace(l1LegacyConfig, "client_hostname_lookup = true", "client_hostname_lookup = false", 1))

	MigrateConfigFile(path, &startupLogger{})

	l1AssertFile(t, filepath.Join(filepath.Dir(path), "x.migrated.toml"),
		strings.Replace(l1MigratedConfig, "client_hostname_lookup = true\n", "", 1))
}

func TestChar_L1_MigrateConfigFile_ReplacesAnOlderSidecar(t *testing.T) {
	path := l1WriteConfig(t, "x.toml", l1LegacyConfig)
	sidecar := filepath.Join(filepath.Dir(path), "x.migrated.toml")
	if err := os.WriteFile(sidecar, []byte(l1MigratedConfig+l1MigratedConfig), 0o600); err != nil {
		t.Fatal(err)
	}

	MigrateConfigFile(path, &startupLogger{})

	l1AssertFile(t, sidecar, l1MigratedConfig)
}

func TestChar_L1_MigrateConfigFile_LogsTheTranslationWhenTheSidecarCannotBeWritten(t *testing.T) {
	path := l1WriteConfig(t, "x.toml", l1LegacyConfig)
	sidecar := filepath.Join(filepath.Dir(path), "x.migrated.toml")
	if err := os.Mkdir(sidecar, 0o700); err != nil {
		t.Fatal(err)
	}
	logger := &startupLogger{}

	MigrateConfigFile(path, logger)

	l1AssertLogs(t, logger, "This config uses the legacy [[targets]] format. Could not write "+sidecar+
		" (open "+sidecar+": is a directory); the migrated config follows — save it yourself:\n"+l1MigratedConfig)
	l1AssertFile(t, path, l1LegacyConfig)
	l1AssertDir(t, sidecar)
}

func TestChar_L1_MigrateLegacyTargets_MapsEveryField(t *testing.T) {
	machines, routes := migrateLegacyTargets([]Target{
		{
			Name:                 "name-1",
			Hostname:             "hostname-1",
			Destination:          "destination-1",
			HealthEndpoint:       "health-1",
			MacAddress:           "mac-1",
			BroadcastIP:          "broadcast-1",
			WolPort:              101,
			SSHHost:              "ssh-host-1",
			SSHUser:              "ssh-user-1",
			SSHKeyPath:           "ssh-key-1",
			ShutdownCommand:      "command-1",
			ShutdownHTTPUrl:      "url-1",
			ShutdownHTTPMethod:   "method-1",
			ShutdownHTTPOKStatus: 201,
			InactivityThreshold:  "threshold-1",
		},
		{Name: "name-2", Hostname: "hostname-2"},
	})

	wantMachines := []MachineEntry{
		{
			Name:                 "name-1",
			MacAddress:           "mac-1",
			BroadcastIP:          "broadcast-1",
			WolPort:              101,
			HealthCheck:          "health-1",
			SSHHost:              "ssh-host-1",
			SSHUser:              "ssh-user-1",
			SSHKeyPath:           "ssh-key-1",
			ShutdownCommand:      "command-1",
			ShutdownHTTPUrl:      "url-1",
			ShutdownHTTPMethod:   "method-1",
			ShutdownHTTPOKStatus: 201,
			InactivityThreshold:  "threshold-1",
		},
		{Name: "name-2"},
	}
	wantRoutes := []RouteEntry{
		{Machine: "name-1", Hostname: "hostname-1", Destination: "destination-1", HealthCheck: "health-1"},
		{Machine: "name-2", Hostname: "hostname-2"},
	}
	if !reflect.DeepEqual(machines, wantMachines) {
		t.Errorf("machines = %+v, want %+v", machines, wantMachines)
	}
	if !reflect.DeepEqual(routes, wantRoutes) {
		t.Errorf("routes = %+v, want %+v", routes, wantRoutes)
	}
}

func TestChar_L1_MigrateLegacyTargets_NoTargetsGivesEmptyNonNilLists(t *testing.T) {
	machines, routes := migrateLegacyTargets(nil)

	if machines == nil || len(machines) != 0 {
		t.Errorf("machines = %#v, want an empty non-nil list", machines)
	}
	if routes == nil || len(routes) != 0 {
		t.Errorf("routes = %#v, want an empty non-nil list", routes)
	}
}

func TestChar_L1_BuildWOLInterfaces_Resolves(t *testing.T) {
	tests := []struct {
		name  string
		entry MachineEntry
		want  []WOLInterface
	}{
		{
			name:  "no mac address anywhere",
			entry: MachineEntry{Name: "nas", BroadcastIP: "192.168.1.255"},
			want:  nil,
		},
		{
			name:  "top-level mac_address keeps its spelling",
			entry: MachineEntry{Name: "nas", MacAddress: "aa-bb-cc-dd-ee-01", BroadcastIP: "192.168.1.255"},
			want:  []WOLInterface{{MacAddress: "aa-bb-cc-dd-ee-01", BroadcastIP: "192.168.1.255"}},
		},
		{
			name:  "top-level mac_address without a broadcast_ip",
			entry: MachineEntry{Name: "nas", MacAddress: "AA:BB:CC:DD:EE:01"},
			want:  []WOLInterface{{MacAddress: "AA:BB:CC:DD:EE:01"}},
		},
		{
			name: "interfaces inherit or override the broadcast_ip in order",
			entry: MachineEntry{Name: "nas", BroadcastIP: "192.168.1.255", Interfaces: []InterfaceEntry{
				{MacAddress: "aa-bb-cc-dd-ee-02"},
				{MacAddress: "AA:BB:CC:DD:EE:01", BroadcastIP: "192.168.20.255"},
				{MacAddress: "AA:BB:CC:DD:EE:03"},
			}},
			want: []WOLInterface{
				{MacAddress: "aa-bb-cc-dd-ee-02", BroadcastIP: "192.168.1.255"},
				{MacAddress: "AA:BB:CC:DD:EE:01", BroadcastIP: "192.168.20.255"},
				{MacAddress: "AA:BB:CC:DD:EE:03", BroadcastIP: "192.168.1.255"},
			},
		},
		{
			name: "interfaces with their own broadcast_ip need none on the machine",
			entry: MachineEntry{Name: "nas", Interfaces: []InterfaceEntry{
				{MacAddress: "AA:BB:CC:DD:EE:01", BroadcastIP: "192.168.20.255"},
			}},
			want: []WOLInterface{{MacAddress: "AA:BB:CC:DD:EE:01", BroadcastIP: "192.168.20.255"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildWOLInterfaces(tt.entry)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("interfaces = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestChar_L1_BuildWOLInterfaces_Errors(t *testing.T) {
	good := InterfaceEntry{MacAddress: "AA:BB:CC:DD:EE:01", BroadcastIP: "192.168.1.255"}
	tests := []struct {
		name  string
		entry MachineEntry
		want  string
	}{
		{
			name:  "invalid top-level mac_address",
			entry: MachineEntry{Name: "nas", MacAddress: "not-a-mac"},
			want:  `machine nas: invalid mac_address "not-a-mac"`,
		},
		{
			name:  "both forms, reported before a bad interface",
			entry: MachineEntry{Name: "nas", MacAddress: "not-a-mac", Interfaces: []InterfaceEntry{{}}},
			want: "machine nas sets both mac_address and [[machines.interfaces]]; " +
				"move the mac_address into an interfaces block",
		},
		{
			name:  "interface without a mac_address",
			entry: MachineEntry{Name: "nas", Interfaces: []InterfaceEntry{good, {}}},
			want:  "machine nas: interface 2 needs a mac_address",
		},
		{
			name: "interface with an invalid mac_address, reported before its missing broadcast_ip",
			entry: MachineEntry{Name: "nas", Interfaces: []InterfaceEntry{
				good, {MacAddress: "AA:BB:CC:DD:EE"},
			}},
			want: `machine nas: interface 2 has an invalid mac_address "AA:BB:CC:DD:EE"`,
		},
		{
			name: "same mac_address in two spellings, reported before its missing broadcast_ip",
			entry: MachineEntry{Name: "nas", Interfaces: []InterfaceEntry{
				good, {MacAddress: "aa-bb-cc-dd-ee-01"},
			}},
			want: "machine nas lists the interface aa-bb-cc-dd-ee-01 twice",
		},
		{
			name: "no broadcast_ip on the interface or the machine",
			entry: MachineEntry{Name: "nas", Interfaces: []InterfaceEntry{
				good, {MacAddress: "aa-bb-cc-dd-ee-02"},
			}},
			want: "machine nas: interface aa-bb-cc-dd-ee-02 needs a broadcast_ip, either its own or the machine's",
		},
		{
			name: "the first bad interface wins",
			entry: MachineEntry{Name: "nas", Interfaces: []InterfaceEntry{
				{MacAddress: "AA:BB:CC:DD:EE:02"}, {},
			}},
			want: "machine nas: interface AA:BB:CC:DD:EE:02 needs a broadcast_ip, either its own or the machine's",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildWOLInterfaces(tt.entry)
			if err == nil {
				t.Fatalf("got %+v, want error %q", got, tt.want)
			}
			if err.Error() != tt.want {
				t.Errorf("error = %q, want %q", err, tt.want)
			}
			if got != nil {
				t.Errorf("interfaces = %+v, want nil with an error", got)
			}
		})
	}
}
