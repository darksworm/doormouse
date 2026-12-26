package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestChar_V1_Start_BrokenTCPServerWaitsForTheHTTPDrain(t *testing.T) {
	backend := v1ParkedBackend{entered: make(chan struct{}), release: make(chan struct{})}
	rig := newV1Rig(t, backend)
	releaseOnce := sync.OnceFunc(func() { close(backend.release) })
	t.Cleanup(releaseOnce)
	ports := v1FreePorts(t, 2)
	rig.addTCPRoutes(ports...)

	result := rig.startInBackground(v1Context(t))
	addr := v1Await(t, rig.rec.httpAddr, "the HTTP server")
	response := v1GetInBackground(addr)
	v1Await(t, backend.entered, "the request to reach the backend")
	v1BreakListener(t, ports[0])
	v1RequireNoReturnDuringDrain(t, addr, result)

	releaseOnce()
	if got := v1Await(t, response, "the response"); !strings.HasSuffix(got, "drained") {
		t.Errorf("response = %q, want the whole body", got)
	}
	err := v1Await(t, result, "Start to return")
	v1RequirePortsFree(t, ports)
	if !errors.Is(err, syscall.EINVAL) || !strings.Contains(err.Error(), fmt.Sprintf(":%d failed: ", ports[0])) {
		t.Errorf("Start returned %v, want the accept error of port %d", err, ports[0])
	}
}

func v1BreakListener(t *testing.T, port int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || v1ListeningSocketPort(fd) != port {
			continue
		}
		if err := syscall.Shutdown(fd, syscall.SHUT_RDWR); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("no listening socket on port %d", port)
}

func v1ListeningSocketPort(fd int) int {
	accepting, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if err != nil || accepting == 0 {
		return 0
	}
	addr, err := syscall.Getsockname(fd)
	if err != nil {
		return 0
	}
	switch addr := addr.(type) {
	case *syscall.SockaddrInet4:
		return addr.Port
	case *syscall.SockaddrInet6:
		return addr.Port
	}
	return 0
}
