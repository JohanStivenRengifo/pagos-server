package store

import (
	"context"
	"testing"
	"time"

	"pagos/internal/domain"
)

func TestMailOutboxRetriesAfterTransientFailure(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "mailretry@example.com")
	message, err := repo.EnqueueMail(ctx, domain.MailOutboxMessage{
		TenantID: tenant.ID, ToEmail: "someone@example.com", Subject: "Resumen", BodyText: "Resumen diario",
	})
	if err != nil {
		t.Fatalf("EnqueueMail() error = %v", err)
	}
	now := time.Now().UTC()
	find := func(claims []domain.MailOutboxMessage) bool {
		for _, claim := range claims {
			if claim.ID == message.ID {
				return true
			}
		}
		return false
	}
	claims, err := repo.ClaimPendingMail(ctx, now, 100)
	if err != nil || !find(claims) {
		t.Fatalf("first claim contains message = %t, error = %v", find(claims), err)
	}
	if err := repo.MarkMailFailed(ctx, message.ID, now, now.Add(10*time.Second), "smtp timeout", false); err != nil {
		t.Fatalf("MarkMailFailed() error = %v", err)
	}
	early, _ := repo.ClaimPendingMail(ctx, now.Add(5*time.Second), 100)
	if find(early) {
		t.Fatal("backed-off mail claimed before its next attempt")
	}
	retry, _ := repo.ClaimPendingMail(ctx, now.Add(11*time.Second), 100)
	if !find(retry) {
		t.Fatal("transiently failed mail was never retried")
	}
}
