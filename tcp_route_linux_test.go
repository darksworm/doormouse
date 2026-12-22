package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func noticeSilentPeersWithinSeconds(t *testing.T, accepted net.Conn) {
	t.Helper()
	probing := net.KeepAliveConfig{Enable: true, Idle: time.Second, Interval: time.Second, Count: 5}
	t1Check(t, accepted.(*net.TCPConn).SetKeepAliveConfig(probing))
}

func forgetClosedConnectionAfterOneSecond(t *testing.T, client net.Conn) {
	t.Helper()
	raw, err := client.(*net.TCPConn).SyscallConn()
	t1Check(t, err)
	var optionErr error
	t1Check(t, raw.Control(func(fd uintptr) {
		optionErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_LINGER2, 1)
	}))
	t1Check(t, optionErr)
}

func mustReturnWithin(t *testing.T, returned <-chan struct{}, limit time.Duration, what string) {
	t.Helper()
	select {
	case <-returned:
	case <-time.After(limit):
		t.Fatalf("%s is still forwarded after %v", what, limit)
	}
}

func TestTCPRoute_ClosedClientIsReleasedAndHalfClosedClientGetsItsFullReply(t *testing.T) {
	rig := t1NewRig(t)
	closing, closingAccepted := t1TCPPair(t)
	halfClosing, halfClosingAccepted := t1TCPPair(t)
	noticeSilentPeersWithinSeconds(t, closingAccepted)
	noticeSilentPeersWithinSeconds(t, halfClosingAccepted)
	forgetClosedConnectionAfterOneSecond(t, closing)

	halfClosedReturned := rig.forward(context.Background(), halfClosingAccepted)
	halfClosedUpstream := rig.nextUpstream(t)
	t1Check(t, t1Carry(halfClosing, halfClosedUpstream, "request"))
	t1Check(t, halfClosing.(*net.TCPConn).CloseWrite())
	t1Check(t, t1ReadEnd(halfClosedUpstream))

	closedReturned := rig.forward(context.Background(), closingAccepted)
	silentUpstream := rig.nextUpstream(t)
	t1Check(t, t1Carry(closing, silentUpstream, "request"))
	rig.mustHaveActivity(t, 2, rig.clock.Now())
	rig.clock.Advance(time.Hour)
	closing.Close()
	t1Check(t, t1ReadEnd(silentUpstream))

	mustReturnWithin(t, closedReturned, 20*time.Second, "the closed client")
	rig.mustHaveActivity(t, 1, rig.clock.Now())

	reply := bytes.Repeat([]byte("reply "), 200_000)
	go func() {
		_, _ = halfClosedUpstream.Write(reply)
		halfClosedUpstream.Close()
	}()
	halfClosing.SetReadDeadline(time.Now().Add(t1Patience))
	got, err := io.ReadAll(halfClosing)
	t1Check(t, err)
	if !bytes.Equal(got, reply) {
		t.Errorf("the half-closed client got %d bytes, want the full reply of %d", len(got), len(reply))
	}
	t1Receive(t, halfClosedReturned, "the half-closed client to be released")
	rig.mustHaveActivity(t, 0, rig.clock.Now())
}

func TestTCPRoute_ClientThatResetsIsReleasedWhileTheDestinationStaysSilent(t *testing.T) {
	rig := t1NewRig(t)
	client, accepted := t1TCPPair(t)
	returned := rig.forward(context.Background(), accepted)
	silentUpstream := rig.nextUpstream(t)
	t1Check(t, t1Carry(client, silentUpstream, "request"))

	t1Check(t, client.(*net.TCPConn).SetLinger(0))
	client.Close()

	mustReturnWithin(t, returned, t1Patience, "the reset client")
	rig.mustHaveActivity(t, 0, rig.clock.Now())
}
