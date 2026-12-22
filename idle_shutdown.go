package main

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

func (p *ProxyService) shutdownMachine(machineName string) error {
	machineState, exists := p.config.Machines[machineName]
	if !exists {
		return fmt.Errorf("unknown machine: %s", machineName)
	}

	cfg := machineState.Config
	if !hasShutdownMethod(cfg) {
		return fmt.Errorf("machine %s is missing SSH configuration or shutdown command or shutdown HTTP URL", machineName)
	}

	p.logger.Info("Shutting down machine %s due to inactivity", machineName)
	if err := p.sendShutdown(machineName, cfg); err != nil {
		return err
	}

	machineState.mu.Lock()
	machineState.IsHealthy = false
	machineState.mu.Unlock()
	p.healthChecker.CloseIdleConnections()

	p.logger.Info("Machine %s has been shut down", machineName)
	return nil
}

func hasShutdownMethod(cfg *MachineConfig) bool {
	hasSSH := cfg.SSHHost != "" && cfg.SSHUser != "" && cfg.SSHKeyPath != "" && cfg.ShutdownCommand != ""
	return hasSSH || cfg.ShutdownHTTPUrl != ""
}

func (p *ProxyService) sendShutdown(machineName string, cfg *MachineConfig) error {
	if cfg.ShutdownHTTPUrl != "" {
		return requestShutdownOverHTTP(cfg)
	}

	err := p.sshExecutor.ExecuteCommand(cfg.SSHHost, cfg.SSHUser, cfg.SSHKeyPath, cfg.ShutdownCommand)
	if err != nil {
		p.logger.Error("Failed to shut down machine %s: %v", machineName, err)
	}
	return err
}

func requestShutdownOverHTTP(cfg *MachineConfig) error {
	req, err := http.NewRequest(shutdownMethodOrPost(cfg), cfg.ShutdownHTTPUrl, nil)
	if err != nil {
		return fmt.Errorf("failed to create shutdown request: %w", err)
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send shutdown request: %w", err)
	}
	defer resp.Body.Close()

	return requireConfiguredStatusOr2xx(cfg, resp)
}

func shutdownMethodOrPost(cfg *MachineConfig) string {
	if cfg.ShutdownHTTPMethod == "" {
		return "POST"
	}
	return cfg.ShutdownHTTPMethod
}

func requireConfiguredStatusOr2xx(cfg *MachineConfig, resp *http.Response) error {
	accepted := resp.StatusCode >= 200 && resp.StatusCode < 300
	if cfg.ShutdownHTTPOKStatus != 0 {
		accepted = resp.StatusCode == cfg.ShutdownHTTPOKStatus
	}
	if !accepted {
		return fmt.Errorf("shutdown request failed with status: %s", resp.Status)
	}
	return nil
}

func (p *ProxyService) startInactivityMonitor(ctx context.Context) {
	// Check every 10 seconds for inactive machines
	ticker := p.clock.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			p.checkInactiveMachines()
		}
	}
}

func (p *ProxyService) checkInactiveMachines() {
	now := p.clock.Now()

	for name, machineState := range p.config.Machines {
		p.shutdownIfInactive(name, machineState, now)
	}
}

func (p *ProxyService) shutdownIfInactive(name string, machineState *Machine, now time.Time) {
	threshold := machineState.Config.InactivityThreshold
	if threshold == 0 {
		return
	}

	inactiveDuration, idle := healthyAndIdleFor(machineState, now)
	if !idle || inactiveDuration <= threshold {
		return
	}

	p.logger.Info("Machine %s has been inactive for %v (threshold: %v), shutting down",
		name, inactiveDuration.Round(time.Second), threshold)

	if err := p.shutdownMachine(name); err != nil {
		p.logger.Error("Failed to shut down inactive machine %s: %v", name, err)
	}
}

func healthyAndIdleFor(machineState *Machine, now time.Time) (time.Duration, bool) {
	machineState.mu.RLock()
	defer machineState.mu.RUnlock()

	if !machineState.IsHealthy || machineState.openConns > 0 {
		return 0, false
	}
	return now.Sub(machineState.LastActivity), true
}
