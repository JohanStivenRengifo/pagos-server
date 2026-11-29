package main

import (
	"context"
	"errors"
	"testing"

	"pagos/internal/config"
)

func TestRunHonorsCanceledContextBeforeOpeningDatabase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := run(ctx, config.Config{DatabaseURL: "not-a-database", AdminToken: "unused"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run() error = %v, want context.Canceled", err)
	}
}
