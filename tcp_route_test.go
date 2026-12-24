package main

import (
	"context"
	"syscall"
	"testing"
)

func TestServeTCPRoute_KeepsServingWhenTheSystemRunsOutOfFilesOrMemory(t *testing.T) {
	for _, shortage := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM} {
		t.Run(shortage.Error(), func(t *testing.T) {
			rig := t1NewRig(t)
			listener := newScriptedListener(shortage)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			result := rig.serve(ctx, listener)
			rig.clock.Advance(rig.mustBackOff(t, 1, "5ms"))
			waitFor(t, t1Patience, "the next Accept", func() bool { return listener.acceptCalls() == 2 })
			cancel()

			t1Check(t, t1Receive(t, result, "serveTCPRoute to return"))
		})
	}
}
