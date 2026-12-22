package main

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func sshHostThat(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			go handle(conn)
		}
	}()
	return listener.Addr().String()
}

func afterLogin(t *testing.T, handle func(<-chan ssh.NewChannel)) func(net.Conn) {
	t.Helper()
	hostKey, _ := s1Key(t)
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(hostKey)
	return func(conn net.Conn) {
		_, channels, requests, err := ssh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		handle(channels)
	}
}

func executeWithStartLimit(t *testing.T, addr string, limit time.Duration) error {
	t.Helper()
	_, keyPath := s1Key(t)
	executor := NewDefaultSSHExecutor(noopLogger{})
	executor.startLimit = limit
	result := make(chan error, 1)
	go func() { result <- executor.ExecuteCommand(addr, "operator", keyPath, "suspend now") }()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("ExecuteCommand still runs 10s after a start limit of %v", limit)
		return nil
	}
}

func TestExecuteCommand_HostThatNeverSpeaksSSHFailsAtTheStartLimit(t *testing.T) {
	silent := sshHostThat(t, func(net.Conn) {})

	err := executeWithStartLimit(t, silent, 100*time.Millisecond)

	if !errors.Is(err, os.ErrDeadlineExceeded) || !strings.HasPrefix(err.Error(), "unable to connect to SSH server: ") {
		t.Errorf("got error %v, want a connect error that wraps a timeout", err)
	}
}

func TestExecuteCommand_HostThatNeverOpensTheSessionFailsAtTheStartLimit(t *testing.T) {
	loggedIn := make(chan struct{})
	stuck := sshHostThat(t, afterLogin(t, func(<-chan ssh.NewChannel) { close(loggedIn) }))

	err := executeWithStartLimit(t, stuck, 2*time.Second)

	select {
	case <-loggedIn:
	default:
		t.Fatal("the login did not finish before the limit")
	}
	if err == nil || !strings.HasPrefix(err.Error(), "unable to create SSH session: ") {
		t.Errorf("got error %v, want a session error", err)
	}
}

func TestExecuteCommand_HostThatNeverAnswersTheCommandFailsAtTheStartLimit(t *testing.T) {
	asked := make(chan struct{})
	stuck := sshHostThat(t, afterLogin(t, func(channels <-chan ssh.NewChannel) {
		_, requests, err := (<-channels).Accept()
		if err != nil {
			return
		}
		<-requests
		close(asked)
	}))

	err := executeWithStartLimit(t, stuck, 2*time.Second)

	select {
	case <-asked:
	default:
		t.Fatal("the command was not sent before the limit")
	}
	if err == nil || !strings.HasPrefix(err.Error(), "command execution failed: ") {
		t.Errorf("got error %v, want a command error", err)
	}
}

func TestExecuteCommand_CommandMayRunLongerThanTheStartLimit(t *testing.T) {
	const limit = 2 * time.Second
	slow := sshHostThat(t, afterLogin(t, func(channels <-chan ssh.NewChannel) {
		session, requests, err := (<-channels).Accept()
		if err != nil {
			return
		}
		_ = (<-requests).Reply(true, nil)
		time.Sleep(limit + 500*time.Millisecond)
		_, _ = session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		_ = session.Close()
	}))

	if err := executeWithStartLimit(t, slow, limit); err != nil {
		t.Errorf("the command was cut: %v", err)
	}
}

func TestSSHConnect_StopsAtTheConfiguredTimeout(t *testing.T) {
	_, keyPath := s1Key(t)
	config, err := sshClientConfig("operator", keyPath)
	if err != nil {
		t.Fatal(err)
	}
	config.Timeout = time.Nanosecond
	accepting := sshHostThat(t, func(conn net.Conn) { conn.Close() })

	_, err = openSSHSession(accepting, config, time.Minute)

	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("got error %v, want a connect timeout", err)
	}
}

func TestSSHLimits_TenSecondsToConnectAndThirtyToStartTheCommand(t *testing.T) {
	_, keyPath := s1Key(t)
	config, err := sshClientConfig("operator", keyPath)
	if err != nil {
		t.Fatal(err)
	}

	if config.Timeout != 10*time.Second {
		t.Errorf("connect limit = %v, want 10s", config.Timeout)
	}
	if got := NewDefaultSSHExecutor(noopLogger{}).startLimit; got != 30*time.Second {
		t.Errorf("start limit = %v, want 30s", got)
	}
}
