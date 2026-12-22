package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

const sshLoginLimit = 30 * time.Second

func openSSHSession(host string, config *ssh.ClientConfig, loginLimit time.Duration) (*ssh.Client, *ssh.Session, error) {
	conn, err := net.DialTimeout("tcp", host, config.Timeout)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to connect to SSH server: %w", err)
	}
	conn.SetDeadline(time.Now().Add(loginLimit))

	login, channels, requests, err := ssh.NewClientConn(conn, host, config)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to connect to SSH server: %w", err)
	}
	client := ssh.NewClient(login, channels, requests)

	session, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, nil, fmt.Errorf("unable to create SSH session: %w", err)
	}
	conn.SetDeadline(time.Time{})
	return client, session, nil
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
