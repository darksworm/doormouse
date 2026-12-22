package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const sshStartLimit = 30 * time.Second

type sshSession struct {
	*ssh.Session
	client *ssh.Client
	conn   net.Conn
}

func openSSHSession(host string, config *ssh.ClientConfig, startLimit time.Duration) (*sshSession, error) {
	conn, err := net.DialTimeout("tcp", host, config.Timeout)
	if err != nil {
		return nil, fmt.Errorf("unable to connect to SSH server: %w", err)
	}
	conn.SetDeadline(time.Now().Add(startLimit))

	login, channels, requests, err := ssh.NewClientConn(conn, host, config)
	if err != nil {
		return nil, fmt.Errorf("unable to connect to SSH server: %w", err)
	}
	client := ssh.NewClient(login, channels, requests)

	session, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("unable to create SSH session: %w", err)
	}
	return &sshSession{Session: session, client: client, conn: conn}, nil
}

func (s *sshSession) Close() {
	s.Session.Close()
	s.client.Close()
}

func (s *sshSession) runWithoutLimitOnceStarted(command string) (string, error) {
	var output lockedBuffer
	s.Stdout, s.Stderr = &output, &output
	if err := s.Start(command); err != nil {
		return output.String(), err
	}
	s.conn.SetDeadline(time.Time{})
	err := s.Wait()
	return output.String(), err
}

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

func sshClientConfig(user, keyPath string) (*ssh.ClientConfig, error) {
	signer, err := readSSHSigner(keyPath)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signer),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}, nil
}

func readSSHSigner(keyPath string) (ssh.Signer, error) {
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("unable to read private key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("unable to parse private key: %w", err)
	}
	return signer, nil
}
