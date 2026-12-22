package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	readyDelay    = 2 * time.Second
	lateReplySize = 1 << 20
)

var (
	wokenAt                        atomic.Int64
	heldConns, silentLogins        atomic.Int32
	openRouteConns, seenRouteConns atomic.Int32
	released                       = make(chan struct{})
	releaseOnce                    sync.Once
)

func wake() {
	wakes.Add(1)
	if !awake.Load() {
		wokenAt.Store(time.Now().UnixNano())
		awake.Store(true)
	}
}

func handleFlows() {
	http.HandleFunc("/release", func(http.ResponseWriter, *http.Request) {
		releaseOnce.Do(func() { close(released) })
	})
	http.HandleFunc("/stream", streamUntilReleased)
	http.HandleFunc("/upgrade", echoAfterUpgrade)
	http.HandleFunc("/host", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host)
	})
	http.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !serviceIsReady() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	http.HandleFunc("/shutdown", suspendOnPut)
}

func streamUntilReleased(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, "first\n")
	_ = http.NewResponseController(w).Flush()
	select {
	case <-released:
		_, _ = io.WriteString(w, "last\n")
	case <-r.Context().Done():
	}
}

func serviceIsReady() bool {
	return awake.Load() && time.Since(time.Unix(0, wokenAt.Load())) >= readyDelay
}

func suspendOnPut(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	suspend()
	w.WriteHeader(http.StatusConflict)
}

func suspend() {
	awake.Store(false)
	shutdowns.Add(1)
}

func echoAfterUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "e2e-echo" {
		w.WriteHeader(http.StatusUpgradeRequired)
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: e2e-echo\r\n\r\n")
	_, _ = io.Copy(conn, buffered)
}

func serveRouteOnly() {
	server := &http.Server{
		Addr:              ":18081",
		ReadHeaderTimeout: 5 * time.Second,
		ConnState: func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				openRouteConns.Add(1)
				seenRouteConns.Add(1)
			case http.StateClosed, http.StateHijacked:
				openRouteConns.Add(-1)
			}
		},
	}
	must(server.ListenAndServe())
}

func acceptEach(address string, handle func(net.Conn)) {
	listener, err := net.Listen("tcp", address)
	must(err)
	for {
		conn, err := listener.Accept()
		must(err)
		go handle(conn)
	}
}

func holdOrReplyLate(conn net.Conn) {
	defer conn.Close()
	body, err := io.ReadAll(conn)
	if err != nil {
		return
	}
	switch string(body) {
	case "hold":
		heldConns.Add(1)
		select {}
	case "late":
		<-released
		_, _ = conn.Write(bytes.Repeat([]byte("z"), lateReplySize))
	}
}

func acceptLoginButStaySilent(conn net.Conn) {
	defer conn.Close()
	silentLogins.Add(1)
	_, _ = io.Copy(io.Discard, conn)
}
