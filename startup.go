package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

// Simple logger implementation
type StdLogger struct{}

func (l *StdLogger) Info(msg string, args ...interface{}) {
	log.Printf("[INFO] "+msg, args...)
}

func (l *StdLogger) Error(msg string, args ...interface{}) {
	log.Printf("[ERROR] "+msg, args...)
}

func logStartup(logger Logger, version string) {
	logger.Info("Starting doormouse version `%s`", version)
}

// warnUnreadableSSHKeys reports SSH keys the process cannot open. The key is
// otherwise read only when a machine has gone idle, so a permissions mistake
// stays invisible until the first shutdown silently fails, up to an
// inactivity_threshold later. Only a warning: a machine may never go idle, and
// refusing to start would take the proxy down over a path it may never use.
func warnUnreadableSSHKeys(config *ProxyConfig, logger Logger) {
	for name, machine := range config.Machines {
		path := machine.Config.SSHKeyPath
		if path == "" || machine.Config.ShutdownHTTPUrl != "" {
			continue
		}
		// Non-blocking open prevents a FIFO from hanging startup, even if the
		// path is replaced concurrently. Check the opened file, not the path.
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			var info os.FileInfo
			info, err = file.Stat()
			file.Close()
			if err == nil && !info.Mode().IsRegular() {
				err = fmt.Errorf("not a regular file")
			}
		}
		if err != nil {
			logger.Error("Machine %s: cannot read ssh_key_path %s (%v). Shutting this machine "+
				"down over SSH will fail until the file is readable by the user doormouse runs as.", name, path, err)
			continue
		}
	}
}

// Main function
func main() {
	logger := &StdLogger{}
	logStartup(logger, version)

	if len(os.Args) < 2 {
		log.Fatal("Usage: doormouse <config.toml>")
	}

	configFile := os.Args[1]

	// Load configuration
	clock := RealClock{}

	MigrateConfigFile(configFile, logger)

	config, err := LoadConfig(configFile, clock)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	warnUnreadableSSHKeys(config, logger)

	// Initialize dependencies
	healthChecker := NewEndpointHealthChecker(logger, clock)
	wolSender := NewUDPWOLSender(logger)
	sshExecutor := NewDefaultSSHExecutor(logger)

	// Create proxy service
	proxy := NewProxyService(config, healthChecker, wolSender, sshExecutor, logger, clock)

	// Start the service, shutting down cleanly on SIGINT/SIGTERM
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := proxy.Start(ctx); err != nil {
		log.Fatalf("Failed to start proxy: %v", err)
	}

	logger.Info("Shut down cleanly")
}
