package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const m1Timeout = time.Minute

const m1BackendAnswer = "answer of the m1 backend"

const m1Settings = `
port = "%d"
timeout = "%s"
poll_interval = "5s"
health_check_interval = "1h"
health_cache_duration = "1h"
`

const m1MachineAndRoute = `
[[machines]]
name = "nas"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "127.0.0.1"
health_check = "%[1]s"
ssh_key_path = "%[2]s"

[[routes]]
machine = "nas"
hostname = "m1.local"
destination = "%[1]s"
health_check = "%[1]s"
`

const m1LegacyTarget = `
[[targets]]
name = "nas"
hostname = "m1.local"
destination = "%[1]s"
health_endpoint = "%[1]s"
mac_address = "AA:BB:CC:DD:EE:FF"
broadcast_ip = "127.0.0.1"
wol_port = 9
ssh_key_path = "%[2]s"
`

var (
	m1TimeStamp  = regexp.MustCompile(`(?m)^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} `)
	m1ListenLine = regexp.MustCompile(`HTTP server listening on \S+:(\d+)\n`)
)

type m1Config struct {
	blocks     string
	port       int
	timeout    string
	sshKeyPath string
}

func (c m1Config) write(t *testing.T) string {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, m1BackendAnswer)
	}))
	t.Cleanup(backend.Close)
	settings := fmt.Sprintf(m1Settings, c.port, c.timeout)
	return writeTempConfig(t, settings+fmt.Sprintf(c.blocks, backend.URL, c.sshKeyPath))
}

type m1Output struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *m1Output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *m1Output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

type m1Process struct {
	cmd    *exec.Cmd
	stderr *m1Output
	exited chan struct{}
}

func (p *m1Process) hasExited() bool {
	select {
	case <-p.exited:
		return true
	default:
		return false
	}
}

func (p *m1Process) waitForPort(t *testing.T) string {
	t.Helper()
	var match []string
	waitFor(t, m1Timeout, "doormouse to listen or to exit", func() bool {
		match = m1ListenLine.FindStringSubmatch(p.stderr.String())
		return match != nil || p.hasExited()
	})
	if match == nil {
		t.Fatalf("doormouse exited before it listened, stderr:\n%s", p.stderr)
	}
	return match[1]
}

func (p *m1Process) signal(t *testing.T, sig os.Signal) {
	t.Helper()
	if err := p.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
}

func (p *m1Process) mustExit(t *testing.T, wantCode int, wantLines ...string) {
	t.Helper()
	<-p.exited
	if code := p.cmd.ProcessState.ExitCode(); code != wantCode {
		t.Errorf("exit code = %d (%s), want %d", code, p.cmd.ProcessState, wantCode)
	}
	logged := "\n" + m1TimeStamp.ReplaceAllString(p.stderr.String(), "")
	rest := logged
	for _, line := range wantLines {
		_, after, found := strings.Cut(rest, "\n"+line)
		if !found {
			t.Fatalf("stderr has no line that starts with %q at its place in the order, stderr:%s", line, logged)
		}
		rest = after
	}
	if _, more, _ := strings.Cut(rest, "\n"); more != "" {
		t.Errorf("stderr goes on after %q, stderr:%s", wantLines[len(wantLines)-1], logged)
	}
}

type m1Binary string

func m1MakeTheTestCacheTrackTheSources(t *testing.T) {
	t.Helper()
	sources, err := filepath.Glob("*.go")
	if err != nil || len(sources) == 0 {
		t.Fatalf("sources = %v, %v", sources, err)
	}
	for _, source := range append(sources, "go.mod", "go.sum") {
		if _, err := os.ReadFile(source); err != nil {
			t.Fatal(err)
		}
	}
}

func m1Build(t *testing.T) m1Binary {
	t.Helper()
	m1MakeTheTestCacheTrackTheSources(t)
	path := filepath.Join(t.TempDir(), "doormouse")
	output, err := exec.Command("go", "build", "-cover", "-buildvcs=false", "-o", path, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	return m1Binary(path)
}

func m1CoverDir(t *testing.T) string {
	t.Helper()
	if dir := os.Getenv("GOCOVERDIR"); dir != "" {
		return dir
	}
	return t.TempDir()
}

func (b m1Binary) start(t *testing.T, args ...string) *m1Process {
	t.Helper()
	return b.startWithInput(t, nil, args...)
}

func (b m1Binary) startWithInput(t *testing.T, input io.Reader, args ...string) *m1Process {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), m1Timeout)
	p := &m1Process{
		cmd:    exec.CommandContext(ctx, string(b), args...),
		stderr: &m1Output{},
		exited: make(chan struct{}),
	}
	p.cmd.Dir = t.TempDir()
	p.cmd.Env = append(os.Environ(), "GOCOVERDIR="+m1CoverDir(t))
	p.cmd.Stderr = p.stderr
	p.cmd.Stdin = input
	if err := p.cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() {
		defer close(p.exited)
		p.cmd.Wait()
	}()
	t.Cleanup(func() {
		cancel()
		<-p.exited
	})
	return p
}

func TestChar_M1_Main(t *testing.T) {
	binary := m1Build(t)
	t.Run("NoArgumentPrintsTheUsage", binary.noArgumentPrintsTheUsage)
	t.Run("TheFirstArgumentIsThePathEvenIfItLooksLikeAFlag", binary.theFirstArgumentIsThePath)
	t.Run("MissingConfigFails", binary.missingConfigFails)
	t.Run("InvalidConfigFails", binary.invalidConfigFails)
	t.Run("ServesUntilSIGTERM", binary.servesUntilSIGTERM)
	t.Run("ServesUntilInterrupt", binary.servesUntilInterrupt)
	t.Run("TakenPortFails", binary.takenPortFails)
	t.Run("LegacyConfigIsMigratedThenServed", binary.legacyConfigIsMigratedThenServed)
	t.Run("LegacyConfigIsMigratedBeforeItIsValidated", binary.legacyConfigIsMigratedBeforeItIsValidated)
	t.Run("PipedLegacyConfigIsUsedUpByTheMigration", binary.pipedLegacyConfigIsUsedUpByTheMigration)
	t.Run("UnreadableSSHKeyIsAWarningBeforeTheStart", binary.unreadableSSHKeyIsAWarning)
	t.Run("UnusableSettingIsAnErrorBeforeTheStart", binary.unusableSettingIsAnError)
}

const m1FirstLine = "[INFO] Starting doormouse version `dev`"

func (b m1Binary) noArgumentPrintsTheUsage(t *testing.T) {
	b.start(t).mustExit(t, 1, m1FirstLine, "Usage: doormouse <config.toml>")
}

func (b m1Binary) theFirstArgumentIsThePath(t *testing.T) {
	path := m1Config{blocks: m1MachineAndRoute, timeout: "1m"}.write(t)
	b.start(t, "-config", path).mustExit(t, 1, m1FirstLine, "Failed to load config: open -config: ")
}

func (b m1Binary) missingConfigFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.toml")
	b.start(t, path).mustExit(t, 1, m1FirstLine, "Failed to load config: open "+path+": ")
}

func (b m1Binary) invalidConfigFails(t *testing.T) {
	path := m1Config{blocks: m1MachineAndRoute, timeout: "soon"}.write(t)
	b.start(t, path).mustExit(t, 1, m1FirstLine, "Failed to load config: invalid timeout: ")
}

func (b m1Binary) servesUntilSIGTERM(t *testing.T) {
	b.servesUntil(t, syscall.SIGTERM)
}

func (b m1Binary) servesUntilInterrupt(t *testing.T) {
	b.servesUntil(t, os.Interrupt)
}

func (b m1Binary) servesUntil(t *testing.T, sig os.Signal) {
	p := b.start(t, m1Config{blocks: m1MachineAndRoute, timeout: "1m"}.write(t))
	if got := m1Get(t, p.waitForPort(t)); got != m1BackendAnswer {
		t.Errorf("answer = %q, want %q", got, m1BackendAnswer)
	}
	p.signal(t, sig)
	p.mustExit(t, 0, m1FirstLine, "[INFO] HTTP server listening on ", "[INFO] Shut down cleanly")
}

func m1Get(t *testing.T, port string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "m1.local"
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func (b m1Binary) takenPortFails(t *testing.T) {
	taken, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := taken.Addr().(*net.TCPAddr).Port
	path := m1Config{blocks: m1MachineAndRoute, timeout: "1m", port: port}.write(t)
	b.start(t, path).mustExit(t, 1, m1FirstLine,
		fmt.Sprintf("Failed to start proxy: could not listen on :%d: ", port))
}

func (b m1Binary) legacyConfigIsMigratedThenServed(t *testing.T) {
	path := m1Config{blocks: m1LegacyTarget, timeout: "1m"}.write(t)
	p := b.start(t, path)
	if got := m1Get(t, p.waitForPort(t)); got != m1BackendAnswer {
		t.Errorf("answer = %q, want %q", got, m1BackendAnswer)
	}
	m1MustHaveMigrated(t, path)
	p.signal(t, syscall.SIGTERM)
	p.mustExit(t, 0, m1FirstLine,
		"[INFO] This config uses the legacy [[targets]] format",
		"[INFO] Waiting for initial health checks to complete...",
		"[INFO] HTTP server listening on ",
		"[INFO] Shut down cleanly")
}

func (b m1Binary) legacyConfigIsMigratedBeforeItIsValidated(t *testing.T) {
	path := m1Config{blocks: m1LegacyTarget, timeout: "soon"}.write(t)
	b.start(t, path).mustExit(t, 1, m1FirstLine,
		"[INFO] This config uses the legacy [[targets]] format",
		"Failed to load config: invalid timeout: ")
	m1MustHaveMigrated(t, path)
}

func (b m1Binary) pipedLegacyConfigIsUsedUpByTheMigration(t *testing.T) {
	config, err := os.ReadFile(m1Config{blocks: m1LegacyTarget, timeout: "1m"}.write(t))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "piped.toml")
	if err := os.Symlink("/dev/stdin", path); err != nil {
		t.Fatal(err)
	}
	p := b.startWithInput(t, bytes.NewReader(config), path)
	waitFor(t, m1Timeout, "doormouse to listen or to exit", func() bool {
		return p.hasExited() || m1ListenLine.MatchString(p.stderr.String())
	})
	if !p.hasExited() {
		p.signal(t, syscall.SIGTERM)
	}
	p.mustExit(t, 1, m1FirstLine,
		"[INFO] This config uses the legacy [[targets]] format",
		"Failed to load config: invalid timeout: ")
	m1MustHaveMigrated(t, path)
}

func m1MustHaveMigrated(t *testing.T, path string) {
	t.Helper()
	migrated, err := os.ReadFile(strings.TrimSuffix(path, ".toml") + ".migrated.toml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrated), "[[machines]]") {
		t.Errorf("the migrated config has no [[machines]] block:\n%s", migrated)
	}
}

func (b m1Binary) unreadableSSHKeyIsAWarning(t *testing.T) {
	key := filepath.Join(t.TempDir(), "missing-key")
	p := b.start(t, m1Config{blocks: m1MachineAndRoute, timeout: "1m", sshKeyPath: key}.write(t))
	if got := m1Get(t, p.waitForPort(t)); got != m1BackendAnswer {
		t.Errorf("answer = %q, want %q", got, m1BackendAnswer)
	}
	p.signal(t, syscall.SIGTERM)
	p.mustExit(t, 0, m1FirstLine,
		"[ERROR] "+m1KeyWarning("nas", key, "open "+key+": no such file or directory"),
		"[INFO] Waiting for initial health checks to complete...",
		"[INFO] HTTP server listening on ",
		"[INFO] Shut down cleanly")
	if warnings := strings.Count(p.stderr.String(), "cannot read ssh_key_path"); warnings != 1 {
		t.Errorf("%d warnings about 1 unreadable key, stderr:\n%s", warnings, p.stderr)
	}
}

func m1KeyWarning(machine, path, reason string) string {
	return fmt.Sprintf("Machine %s: cannot read ssh_key_path %s (%s). Shutting this machine "+
		"down over SSH will fail until the file is readable by the user doormouse runs as.", machine, path, reason)
}

func TestChar_M1_WarnUnreadableSSHKeys_LogsTheReasonAsAnError(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	reasons := map[string]string{
		missing: "open " + missing + ": no such file or directory",
		dir:     "not a regular file",
	}
	for path, reason := range reasons {
		logger := &startupLogger{}
		warnUnreadableSSHKeys(sshKeyConfig(path), logger)
		m1MustEqual(t, logger.error, []string{m1KeyWarning("nas", path, reason)})
		m1MustEqual(t, logger.info, nil)
	}
}

func TestChar_M1_WarnUnreadableSSHKeys_LogsThatPermissionIsDenied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_key")
	if err := os.WriteFile(path, []byte("not-a-real-key"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("this user can read a 0000 file")
	}
	logger := &startupLogger{}
	warnUnreadableSSHKeys(sshKeyConfig(path), logger)
	m1MustEqual(t, logger.error, []string{m1KeyWarning("nas", path, "open "+path+": permission denied")})
}

func TestChar_M1_WarnUnreadableSSHKeys_ChecksEveryMachine(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	config := &ProxyConfig{Machines: map[string]*Machine{}}
	var want []string
	for i := 0; i < 9; i++ {
		unreadable := fmt.Sprintf("unreadable-%d", i)
		want = append(want, m1KeyWarning(unreadable, missing, "open "+missing+": no such file or directory"))
		config.Machines[unreadable] = &Machine{Config: &MachineConfig{SSHKeyPath: missing}}
		config.Machines[fmt.Sprintf("keyless-%d", i)] = &Machine{Config: &MachineConfig{}}
		config.Machines[fmt.Sprintf("http-%d", i)] = &Machine{Config: &MachineConfig{
			SSHKeyPath:      missing,
			ShutdownHTTPUrl: "http://nas.local/shutdown",
		}}
	}
	logger := &startupLogger{}
	warnUnreadableSSHKeys(config, logger)
	sort.Strings(logger.error)
	m1MustEqual(t, logger.error, want)
}

func TestChar_M1_WarnUnreadableSSHKeys_ClosesWhatItOpened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_key")
	writer := m1FIFOWithOnlyAWriter(t, path)
	warnUnreadableSSHKeys(sshKeyConfig(path), noopLogger{})
	if _, err := writer.Write([]byte("x")); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("write = %v, want %v because no reader is left", err, syscall.EPIPE)
	}
}

func m1FIFOWithOnlyAWriter(t *testing.T, path string) *os.File {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	return writer
}

func m1MustEqual(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
