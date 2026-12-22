package main

import (
	"errors"
	"net"
	"syscall"
)

func waitUntilPeerIsGone(conn net.Conn) bool {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return false
	}
	errClosedByUs := raw.Read(hasNoPeer)
	return errClosedByUs == nil
}

func hasNoPeer(fd uintptr) bool {
	_, err := syscall.Getpeername(int(fd))
	return errors.Is(err, syscall.ENOTCONN)
}
