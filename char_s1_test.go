package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestChar_S1_ExecuteCommand_RunsTheCommandAsTheUser(t *testing.T) {
	server := s1Start(t, s1Backend{stdout: "going down\n"})

	if err := server.execute(server.keyPath); err != nil {
		t.Fatalf("got error %v, want none", err)
	}

	server.mustHaveRecorded(t,
		"login operator",
		"INFO Executing SSH command on operator@"+server.addr+": suspend now",
		"exec suspend now",
		"INFO SSH command executed successfully on operator@"+server.addr+", output: going down\n",
	)
	server.mustSeeTheSessionClosed(t)
	server.mustSeeTheConnectionClosed(t)
}

func TestChar_S1_ExecuteCommand_UnusableKeyFailsBeforeConnecting(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	garbage := filepath.Join(t.TempDir(), "garbage")
	if err := os.WriteFile(garbage, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, keyPath, want string }{
		{"missing", missing, "unable to read private key: open " + missing + ": no such file or directory"},
		{"garbage", garbage, "unable to parse private key: ssh: no key found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := &s1Transcript{}
			nothingListens := fmt.Sprintf("127.0.0.1:%d", freePort(t))
			err := NewDefaultSSHExecutor(logged).ExecuteCommand(nothingListens, "operator", tc.keyPath, "suspend now")
			s1MustFail(t, err, tc.want)
			logged.mustHaveRecorded(t)
		})
	}
}

func TestChar_S1_ExecuteCommand_NothingListens(t *testing.T) {
	logged := &s1Transcript{}
	_, keyPath := s1Key(t)
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	err := NewDefaultSSHExecutor(logged).ExecuteCommand(addr, "operator", keyPath, "suspend now")

	s1MustFail(t, err, "unable to connect to SSH server: dial tcp "+addr+": connect: connection refused")
	logged.mustHaveRecorded(t)
}

func TestChar_S1_ExecuteCommand_RejectedKey(t *testing.T) {
	server := s1Start(t, s1Backend{})
	_, strangerKeyPath := s1Key(t)

	err := server.execute(strangerKeyPath)

	s1MustFail(t, err, "unable to connect to SSH server: ssh: handshake failed: ssh: unable to authenticate, "+
		"attempted methods [none publickey], no supported methods remain")
	server.mustHaveRecorded(t)
	server.mustSeeTheConnectionClosed(t)
}

func TestChar_S1_ExecuteCommand_RefusedSession(t *testing.T) {
	server := s1Start(t, s1Backend{refuseSession: true})

	err := server.execute(server.keyPath)

	s1MustFail(t, err, "unable to create SSH session: ssh: rejected: administratively prohibited (no sessions today)")
	server.mustHaveRecorded(t, "login operator")
	server.mustSeeTheConnectionClosed(t)
}

func TestChar_S1_ExecuteCommand_FailingCommand(t *testing.T) {
	server := s1Start(t, s1Backend{stderr: "not permitted\n", exitStatus: 3})

	err := server.execute(server.keyPath)

	s1MustFail(t, err, "command execution failed: Process exited with status 3, output: not permitted\n")
	server.mustHaveRecorded(t,
		"login operator",
		"INFO Executing SSH command on operator@"+server.addr+": suspend now",
		"exec suspend now",
	)
	server.mustSeeTheSessionClosed(t)
	server.mustSeeTheConnectionClosed(t)
}

func TestChar_S1_ExecuteCommand_RefusedCommandStillClosesTheSession(t *testing.T) {
	server := s1Start(t, s1Backend{refuseCommand: true})

	err := server.execute(server.keyPath)

	s1MustFail(t, err, "command execution failed: ssh: command suspend now failed, output: ")
	server.mustHaveRecorded(t,
		"login operator",
		"INFO Executing SSH command on operator@"+server.addr+": suspend now",
		"exec suspend now",
	)
	server.mustSeeTheSessionClosed(t)
	server.mustSeeTheConnectionClosed(t)
}

func s1MustFail(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("got error %v, want %q", err, want)
	}
	if errors.Unwrap(err) == nil {
		t.Errorf("error %q does not wrap its cause", err)
	}
}

type s1Transcript struct {
	mu    sync.Mutex
	lines []string
}

func (r *s1Transcript) Info(msg string, args ...interface{}) {
	r.record("INFO " + fmt.Sprintf(msg, args...))
}

func (r *s1Transcript) Error(msg string, args ...interface{}) {
	r.record("ERROR " + fmt.Sprintf(msg, args...))
}

func (r *s1Transcript) record(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line)
}

func (r *s1Transcript) mustHaveRecorded(t *testing.T, want ...string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.lines, want) {
		t.Errorf("recorded %q, want %q", r.lines, want)
	}
}

type s1Backend struct {
	refuseSession bool
	refuseCommand bool
	stdout        string
	stderr        string
	exitStatus    uint32
}

type s1Server struct {
	s1Transcript
	backend           s1Backend
	addr              string
	keyPath           string
	closedSessions    atomic.Int32
	closedConnections atomic.Int32
	testEnded         chan struct{}
}

func s1Start(t *testing.T, backend s1Backend) *s1Server {
	t.Helper()
	clientKey, keyPath := s1Key(t)
	hostKey, _ := s1Key(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &s1Server{
		backend:   backend,
		addr:      listener.Addr().String(),
		keyPath:   keyPath,
		testEnded: make(chan struct{}),
	}
	t.Cleanup(func() {
		close(server.testEnded)
		listener.Close()
	})
	go server.acceptOnly(listener, clientKey.PublicKey(), hostKey)
	return server
}

func s1Key(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return signer, keyPath
}

func (s *s1Server) execute(keyPath string) error {
	return NewDefaultSSHExecutor(s).ExecuteCommand(s.addr, "operator", keyPath, "suspend now")
}

func (s *s1Server) mustSeeTheSessionClosed(t *testing.T) {
	t.Helper()
	waitFor(t, 5*time.Second, "the client to close its session", func() bool {
		return s.closedSessions.Load() == 1
	})
}

func (s *s1Server) mustSeeTheConnectionClosed(t *testing.T) {
	t.Helper()
	waitFor(t, 5*time.Second, "the client to close its connection", func() bool {
		return s.closedConnections.Load() == 1
	})
}

func (s *s1Server) acceptOnly(listener net.Listener, allowed ssh.PublicKey, hostKey ssh.Signer) {
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(offered.Marshal(), allowed.Marshal()) {
				return nil, errors.New("unknown key")
			}
			return nil, nil
		},
	}
	config.AddHostKey(hostKey)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go s.serve(&s1HeldConn{Conn: conn, server: s}, config)
	}
}

func (s *s1Server) serve(conn net.Conn, config *ssh.ServerConfig) {
	go func() {
		<-s.testEnded
		conn.Close()
	}()
	login, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	s.record("login " + login.User())
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		s.answer(channel)
	}
}

func (s *s1Server) answer(channel ssh.NewChannel) {
	if s.backend.refuseSession {
		_ = channel.Reject(ssh.Prohibited, "no sessions today")
		return
	}
	session, requests, err := channel.Accept()
	if err != nil {
		return
	}
	for request := range requests {
		s.run(session, request)
	}
	s.closedSessions.Add(1)
}

func (s *s1Server) run(session ssh.Channel, request *ssh.Request) {
	var payload struct{ Command string }
	_ = ssh.Unmarshal(request.Payload, &payload)
	s.record(request.Type + " " + payload.Command)
	_ = request.Reply(!s.backend.refuseCommand, nil)
	if s.backend.refuseCommand {
		return
	}
	_, _ = io.WriteString(session, s.backend.stdout)
	_, _ = io.WriteString(session.Stderr(), s.backend.stderr)
	_, _ = session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{s.backend.exitStatus}))
	_ = session.Close()
}

type s1HeldConn struct {
	net.Conn
	server *s1Server
}

func (c *s1HeldConn) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	if err != nil && !errors.Is(err, net.ErrClosed) {
		c.server.closedConnections.Add(1)
		<-c.server.testEnded
	}
	return n, err
}
