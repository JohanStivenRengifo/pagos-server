package httpapi

import (
	"bufio"
	"context"
	"crypto/sha256"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func TestUIRealStoreIntentDetailsShareAndPublicPageLeak(t *testing.T) {
	repo, handler, _, admin := setupAuthTest(t)
	ctx := context.Background()
	tenantID, _ := createTenantAndOwner(t, repo, handler, admin, "daily-owner@example.com")
	if _, err := repo.SaveOnboardingBusiness(ctx, tenantID, "Tienda Doña Ana", domain.DocumentTypeNIT, "900123456", "", nil); err != nil {
		t.Fatalf("save business branding: %v", err)
	}
	tenantB, _ := createTenantAndOwner(t, repo, handler, admin, "daily-owner-b@example.com")
	if _, err := repo.SaveOnboardingBusiness(ctx, tenantB, "Tienda B", domain.DocumentTypeNIT, "900654321", "", nil); err != nil {
		t.Fatalf("save tenant B branding: %v", err)
	}
	if _, err := repo.CreatePaymentIntentDetailed(ctx, domain.NewPaymentIntent{
		TenantID: tenantB, IdempotencyKey: "b-intent", BaseAmountCents: 70000, TTL: time.Hour, Concept: "Cobro de B",
	}); err != nil {
		t.Fatalf("create tenant B intent: %v", err)
	}
	cookie, csrf := seedUISession(t, repo, tenantID, "daily-cashier@example.com", domain.RoleCashier)

	form := "csrf_token=" + csrf + "&_csrf=" + csrf +
		"&monto=50000&concept=Camisa+talla+M&customer_name=Ana+Secreta&customer_phone=3001234567"
	req := httptest.NewRequest(http.MethodPost, "/intents", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create intent status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	amountMatch := regexp.MustCompile(`<p class="amount">([^<]+)</p>`).FindStringSubmatch(body)
	if len(amountMatch) < 2 {
		t.Fatalf("no amount in result:\n%s", body)
	}
	amount := strings.TrimSpace(amountMatch[1])
	tokenMatch := regexp.MustCompile(`href="/p/([^"]+)"`).FindStringSubmatch(body)
	if len(tokenMatch) < 2 {
		t.Fatalf("no public link in result:\n%s", body)
	}
	token := tokenMatch[1]

	waMatch := regexp.MustCompile(`href="(https://wa\.me/\?text=[^"]+)"`).FindStringSubmatch(body)
	if len(waMatch) < 2 {
		t.Fatalf("no WhatsApp link:\n%s", body)
	}
	link := html.UnescapeString(waMatch[1])
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse WhatsApp link: %v", err)
	}
	text := parsed.Query().Get("text")
	for _, want := range []string{amount, "3000000000", "/p/" + token, "No envíes pantallazo, el pago se confirma solo."} {
		if !strings.Contains(text, want) {
			t.Fatalf("WhatsApp text missing %q: %q", want, text)
		}
	}

	publicReq := httptest.NewRequest(http.MethodGet, "/p/"+token, nil)
	publicRec := httptest.NewRecorder()
	handler.ServeHTTP(publicRec, publicReq)
	if publicRec.Code != http.StatusOK {
		t.Fatalf("public page status=%d body=%s", publicRec.Code, publicRec.Body.String())
	}
	public := publicRec.Body.String()
	for _, want := range []string{"Tienda Doña Ana", amount, "Camisa talla M", `data-copy="public-bank-key"`} {
		if !strings.Contains(public, want) {
			t.Fatalf("public page missing %q:\n%s", want, public)
		}
	}
	for _, leak := range []string{tenantID, tenantB, "Ana Secreta", "3001234567", "Tienda B", "Cobro de B", "customer_name", "payer_name"} {
		if strings.Contains(public, leak) {
			t.Fatalf("public page leaked %q:\n%s", leak, public)
		}
	}
	if tag := publicRec.Header().Get("X-Robots-Tag"); !strings.Contains(tag, "noindex") {
		t.Fatalf("X-Robots-Tag = %q", tag)
	}
}

func TestUIIntentsSSEReflectsReconciliationWithRealStore(t *testing.T) {
	repo, handler, _, admin := setupAuthTest(t)
	ctx := context.Background()
	tenantID, _ := createTenantAndOwner(t, repo, handler, admin, "sse-real-owner@example.com")
	accounts, err := repo.ListTenantAccounts(ctx, tenantID)
	if err != nil || len(accounts) == 0 {
		t.Fatalf("accounts = %+v, %v", accounts, err)
	}
	challenge, err := repo.CreateAccountVerificationChallenge(ctx, tenantID, accounts[0].ID, 100100, 109900)
	if err != nil {
		t.Fatalf("create verification challenge: %v", err)
	}
	ingest := func(messageID string, amount int64, payer string) store.IngestResult {
		t.Helper()
		body := []byte("transfer " + messageID)
		result, err := repo.IngestBankMessage(ctx, store.BankMessage{
			TenantID: tenantID, Source: "bancolombia", ParserVersion: "bancolombia/recibida-llave/v1",
			MessageID: messageID, DKIMDomain: "notificacionesbancolombia.com", BodyHash: sha256.Sum256(body),
			SignedHeaders: []string{"From", "To", "Date", "Message-ID"},
			FromAddress:   "alertasynotificaciones@notificacionesbancolombia.com", ToAddresses: []string{"owner@example.com"},
			Payment: domain.ParsedTransfer{
				PayerName: payer, AmountCents: amount, AccountSuffix: "4321", AccountKey: "3000000000",
				Date: time.Now(), MessageID: messageID, NormalizedBody: body, Classification: domain.ReceivedTransfer,
			},
			Raw: append([]byte("From: bank\r\nTo: owner@example.com\r\n\r\n"), body...),
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", messageID, err)
		}
		return result
	}
	ingest("<verify-sse@example.com>", challenge.AmountCents, "Juan Perez")
	accounts, _ = repo.ListTenantAccounts(ctx, tenantID)
	if !accounts[0].Verified {
		t.Fatal("test account was not verified by the challenge transfer")
	}

	intent, err := repo.CreatePaymentIntent(ctx, tenantID, "sse-real-intent", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ingest("<unmatched-sse@example.com>", 12345, "Pedro Gomez")
	all, err := repo.ListInboundMessages(ctx, tenantID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	inbound := domain.InboundMessage{}
	for _, message := range all {
		if message.MessageID == "<unmatched-sse@example.com>" {
			inbound = message
		}
	}
	if inbound.ID == "" {
		t.Fatalf("unmatched transfer not stored: %+v", all)
	}
	if inbound.Status != "UNMATCHED" && inbound.Status != "REVIEW" {
		t.Fatalf("transfer status = %q, want UNMATCHED or REVIEW", inbound.Status)
	}

	tenantB, _ := createTenantAndOwner(t, repo, handler, admin, "sse-real-owner-b@example.com")
	intentB, err := repo.CreatePaymentIntent(ctx, tenantB, "sse-real-b-intent", 100000, time.Hour)
	if err != nil {
		t.Fatalf("create tenant B intent: %v", err)
	}

	cookie, _ := seedUISession(t, repo, tenantID, "sse-reader@example.com", domain.RoleOwner)
	server := httptest.NewServer(handler)
	defer server.Close()
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, server.URL+"/intents/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer resp.Body.Close()
	events := make(chan string, 16)
	go func() {
		defer close(events)
		scanner := bufio.NewScanner(resp.Body)
		var block strings.Builder
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				if block.Len() > 0 {
					events <- block.String()
					block.Reset()
				}
				continue
			}
			block.WriteString(line)
			block.WriteString("\n")
		}
	}()

	waitFor := func(needle string) string {
		t.Helper()
		deadline := time.After(8 * time.Second)
		for {
			select {
			case event, ok := <-events:
				if !ok {
					t.Fatalf("SSE closed before %q", needle)
				}
				if strings.Contains(event, needle) {
					return event
				}
			case <-deadline:
				t.Fatalf("SSE did not emit %q", needle)
			}
		}
	}
	first := waitFor("event: intents")
	if !strings.Contains(first, `"Status":"PENDING"`) {
		t.Fatalf("first event = %s", first)
	}
	if strings.Contains(first, intentB.ID) {
		t.Fatalf("tenant A SSE leaked tenant B intent %s: %s", intentB.ID, first)
	}
	if _, err := repo.ReconcilePaymentIntent(ctx, tenantID, intent.ID, inbound.ID, "prueba de conciliación"); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	paid := waitFor(`"Status":"PAID"`)
	if !strings.Contains(paid, intent.ID) {
		t.Fatalf("paid event = %s", paid)
	}
}

func TestUIReviewPageShowsRiskRulesForReviewIntentWithRealStore(t *testing.T) {
	repo, handler, _, admin := setupAuthTest(t)
	ctx := context.Background()
	tenantID, _ := createTenantAndOwner(t, repo, handler, admin, "risk-review-ui@example.com")
	intent, err := repo.CreatePaymentIntent(ctx, tenantID, "risk-review-ui-intent", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	policy := domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}
	// Repeated wrong-amount checks reach both AMOUNT_MISMATCH and the velocity
	// threshold, which is a real risk-driven review (nothing is seeded by hand).
	for i := 0; i < 10; i++ {
		if _, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
			PaymentIntentID: intent.ID, AmountCents: intent.ExpectedAmountCents + 1,
			PayerName: "Ana Perez", TransferAt: time.Now().UTC(),
		}, policy); err != nil {
			t.Fatalf("verification %d: %v", i, err)
		}
	}
	reviewed, ok, err := repo.GetPaymentIntent(ctx, tenantID, intent.ID)
	if err != nil || !ok || !reviewed.ReviewRequired {
		t.Fatalf("intent after risk flow = %+v, %v, %v; want review_required", reviewed, ok, err)
	}

	cookie, _ := seedUISession(t, repo, tenantID, "risk-review-reader@example.com", domain.RoleOwner)
	req := httptest.NewRequest(http.MethodGet, "/review", nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("review status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{intent.ID, "AMOUNT_MISMATCH", "ANOMALOUS_VELOCITY", "Las reglas de riesgo piden revisi"} {
		if !strings.Contains(body, want) {
			t.Fatalf("review page missing %q:\n%s", want, body)
		}
	}
}
