//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWarnUnreadableSSHKeys_DoesNotBlockOnFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_key")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	logger := &recordingLogger{}
	done := make(chan struct{})
	go func() {
		warnUnreadableSSHKeys(sshKeyConfig(path), logger)
		close(done)
	}()
	select {
	case <-done:
		if !strings.Contains(logger.all(), "not a regular file") {
			t.Errorf("a FIFO should be reported, got: %s", logger.all())
		}
	case <-time.After(time.Second):
		// why: releases a blocked open before failing, so a regression leaves no
		// goroutine behind and does not hang the suite.
		file, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		<-done
		t.Fatal("checking a FIFO blocked startup")
	}
}

func TestChar_M1_WarnUnreadableSSHKeys_ClosesWhatItOpened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_key")
	writer := m1FIFOWithOnlyAWriter(t, path)
	warnUnreadableSSHKeys(sshKeyConfig(path), noopLogger{})
	if _, err := writer.Write([]byte("x")); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("write = %v, want %v because no reader is left", err, syscall.EPIPE)
	}
}

func m1FIFOWithOnlyAWriter(t *testing.T, path string) *os.File {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	return writer
}
