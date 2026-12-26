package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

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

func warnUnreadableSSHKeys(config *ProxyConfig, logger Logger) {
	for name, machine := range config.Machines {
		path := machine.Config.SSHKeyPath
		if path == "" || machine.Config.ShutdownHTTPUrl != "" {
			continue
		}
		if err := checkRegularFileIsReadable(path); err != nil {
			logger.Error("Machine %s: cannot read ssh_key_path %s (%v). Shutting this machine "+
				"down over SSH will fail until the file is readable by the user doormouse runs as.", name, path, err)
		}
	}
}

func checkRegularFileIsReadable(path string) error {
	// why: the kernel blocks a plain open of a FIFO until a writer comes, and the path can be
	// swapped after a check of the path, so open without blocking and check the opened file.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	file.Close()
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	return err
}

func main() {
	logger := &StdLogger{}
	logStartup(logger, version)

	if len(os.Args) < 2 {
		log.Fatal("Usage: doormouse <config.toml>")
	}

	clock := RealClock{}
	config, err := migrateThenLoadConfig(os.Args[1], logger, clock)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	warnUnreadableSSHKeys(config, logger)
	logUnusableSettings(config, logger)

	proxy := wireProxyService(config, logger, clock)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := proxy.Start(ctx); err != nil {
		log.Fatalf("Failed to start proxy: %v", err)
	}

	logger.Info("Shut down cleanly")
}

func migrateThenLoadConfig(configFile string, logger Logger, clock Clock) (*ProxyConfig, error) {
	MigrateConfigFile(configFile, logger)
	return LoadConfig(configFile, clock)
}

func wireProxyService(config *ProxyConfig, logger Logger, clock Clock) *ProxyService {
	healthChecker := NewEndpointHealthChecker(logger, clock)
	wolSender := NewUDPWOLSender(logger)
	sshExecutor := NewDefaultSSHExecutor(logger)

	return NewProxyService(config, healthChecker, wolSender, sshExecutor, logger, clock)
}
