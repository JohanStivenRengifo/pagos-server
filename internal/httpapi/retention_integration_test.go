package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestHTTPPayerDeletionWithRealStore(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	schema := fmt.Sprintf("httpapi_retention_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	repo, err := store.New(ctx, databaseURL+separator+"search_path="+schema, testutil.RawMailCipher(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	admin := "retention-integration-admin-token-1234567890"
	handler := New(repo, admin)
	response := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"retention-http@example.com","account_suffix":"4321","account_key":"3000000000","inbound_domain":"in.example.com"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("create tenant status = %d, body=%s", response.Code, response.Body.String())
	}
	var tenant tenantResponse
	if err := json.Unmarshal(response.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: alice@example.com\r\n\r\nsensitive payer evidence")
	if err := repo.RecordReview(ctx, store.ReviewMessage{
		TenantID: tenant.ID, Source: "bancolombia", MessageID: "<http-payer@example.com>",
		BodyHash: sha256.Sum256(raw), Status: "REVIEW", PayerName: "Alice Payer",
		AccountKey: "sharedpayer", FromAddress: "alice@example.com", ToAddresses: []string{"retention-http@example.com"}, Raw: raw,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `UPDATE `+pgx.Identifier{schema, "inbound_messages"}.Sanitize()+` SET account_suffix=$1 WHERE tenant_id=$2 AND message_id=$3`, "4321", tenant.ID, "<http-payer@example.com>"); err != nil {
		t.Fatal(err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "", 10, 0)
	if err != nil || len(messages) != 1 || len(messages[0].PayerID) != 64 {
		t.Fatalf("inbound messages = %+v, %v", messages, err)
	}
	messageID, payerID := messages[0].ID, messages[0].PayerID
	path := "/v1/payers/" + payerID
	response = request(t, handler, http.MethodDelete, path, tenant.APIKey, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"deleted_messages":1`) {
		t.Fatalf("delete payer status = %d, body=%s", response.Code, response.Body.String())
	}
	response = request(t, handler, http.MethodGet, "/v1/inbound-messages/"+messageID, tenant.APIKey, "")
	if response.Code != http.StatusOK {
		t.Fatalf("deleted message detail status = %d, body=%s", response.Code, response.Body.String())
	}
	for _, forbidden := range []string{"raw_message", "payer_name", "account_key", "account_suffix", "4321", "alice@example.com", "Alice Payer", string(raw)} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("deleted message response leaked %q: %s", forbidden, response.Body.String())
		}
	}
	if !strings.Contains(response.Body.String(), payerID) {
		t.Fatalf("deleted message response omitted deletion tombstone: %s", response.Body.String())
	}
	response = request(t, handler, http.MethodDelete, path, tenant.APIKey, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"deleted_messages":0`) {
		t.Fatalf("repeated delete status = %d, body=%s", response.Code, response.Body.String())
	}
	entries, err := repo.ListAudit(ctx, tenant.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, entry := range entries {
		if entry.Action == "payer.delete" {
			found = true
			if entry.ActorKeyID == "" || entry.TargetID != payerID {
				t.Fatalf("payer deletion audit actor/target = %+v", entry)
			}
			diff := fmt.Sprint(entry.Diff)
			if strings.Contains(diff, "Alice Payer") || strings.Contains(diff, "sharedpayer") || strings.Contains(diff, string(raw)) {
				t.Fatalf("payer deletion audit leaked personal data: %+v", entry.Diff)
			}
		}
	}
	if !found {
		t.Fatal("payer deletion was not audited")
	}
}
