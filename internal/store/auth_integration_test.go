package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/testutil"
)

func TestRegisterFailedOTPAttemptIsAtomic(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("store_auth_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	testURL := databaseURL + separator + "search_path=" + schema
	repo, err := New(ctx, testURL, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	now := time.Now().UTC()
	ch, err := repo.CreateOTPChallenge(ctx, "user@example.com", strings.Repeat("ab", 32), now.Add(10*time.Minute), now, "127.0.0.1", 5)
	if err != nil {
		t.Fatalf("CreateOTPChallenge: %v", err)
	}

	const workers = 20
	var wg sync.WaitGroup
	applied := make(chan bool, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := repo.RegisterFailedOTPAttempt(ctx, ch.ID, time.Now().UTC())
			if err != nil {
				t.Errorf("RegisterFailedOTPAttempt: %v", err)
				return
			}
			applied <- ok
		}()
	}
	wg.Wait()
	close(applied)
	var appliedCount int
	for ok := range applied {
		if ok {
			appliedCount++
		}
	}
	if appliedCount > 5 {
		t.Fatalf("appliedCount=%d, want <=5", appliedCount)
	}
	if appliedCount != 5 {
		t.Fatalf("appliedCount=%d, want 5", appliedCount)
	}
}
