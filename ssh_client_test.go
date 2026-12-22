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

func executeWithLoginLimit(t *testing.T, addr string, limit time.Duration) error {
	t.Helper()
	_, keyPath := s1Key(t)
	executor := NewDefaultSSHExecutor(noopLogger{})
	executor.loginLimit = limit
	result := make(chan error, 1)
	go func() { result <- executor.ExecuteCommand(addr, "operator", keyPath, "suspend now") }()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("ExecuteCommand still runs 10s after a login limit of %v", limit)
		return nil
	}
}

func TestExecuteCommand_HostThatNeverSpeaksSSHFailsAtTheLoginLimit(t *testing.T) {
	silent := sshHostThat(t, func(net.Conn) {})

	err := executeWithLoginLimit(t, silent, 100*time.Millisecond)

	if !errors.Is(err, os.ErrDeadlineExceeded) || !strings.HasPrefix(err.Error(), "unable to connect to SSH server: ") {
		t.Errorf("got error %v, want a connect error that wraps a timeout", err)
	}
}

func TestExecuteCommand_HostThatNeverOpensTheSessionFailsAtTheLoginLimit(t *testing.T) {
	loggedIn := make(chan struct{})
	stuck := sshHostThat(t, afterLogin(t, func(<-chan ssh.NewChannel) { close(loggedIn) }))

	err := executeWithLoginLimit(t, stuck, 2*time.Second)

	select {
	case <-loggedIn:
	default:
		t.Fatal("the login did not finish before the limit")
	}
	if err == nil || !strings.HasPrefix(err.Error(), "unable to create SSH session: ") {
		t.Errorf("got error %v, want a session error", err)
	}
}

func TestExecuteCommand_CommandMayRunLongerThanTheLoginLimit(t *testing.T) {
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

	if err := executeWithLoginLimit(t, slow, limit); err != nil {
		t.Errorf("the command was cut: %v", err)
	}
}

func TestSSHLimits_TenSecondsToConnectAndThirtyToLogIn(t *testing.T) {
	_, keyPath := s1Key(t)
	config, err := sshClientConfig("operator", keyPath)
	if err != nil {
		t.Fatal(err)
	}

	if config.Timeout != 10*time.Second {
		t.Errorf("connect limit = %v, want 10s", config.Timeout)
	}
	if got := NewDefaultSSHExecutor(noopLogger{}).loginLimit; got != 30*time.Second {
		t.Errorf("login limit = %v, want 30s", got)
	}
}
