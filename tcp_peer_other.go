//go:build !linux

package main

import "net"

func waitUntilPeerIsGone(net.Conn) bool { return false }
