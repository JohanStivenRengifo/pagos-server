package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"pagos/internal/config"
)

func TestWaitForWorkerReportsWhetherGracefulShutdownFinished(t *testing.T) {
	done := make(chan struct{})
	close(done)
	if err := waitForWorker(done, time.Second); err != nil {
		t.Fatalf("closed worker wait = %v", err)
	}
	neverDone := make(chan struct{})
	if err := waitForWorker(neverDone, 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unfinished worker wait = %v, want deadline exceeded", err)
	}
}

func TestRunHonorsCanceledContextBeforeOpeningDatabase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := run(ctx, config.Config{DatabaseURL: "not-a-database", AdminToken: "unused"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run() error = %v, want context.Canceled", err)
	}
}
