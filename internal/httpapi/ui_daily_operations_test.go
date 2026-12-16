package httpapi

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/ui"
)

func postIntent(t *testing.T, handler http.Handler, cookie, csrf, body string) *httptest.ResponseRecorder {
	t.Helper()
	form := "csrf_token=" + csrf + "&_csrf=" + csrf + "&" + body
	req := httptest.NewRequest(http.MethodPost, "/intents", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestNewIntentResultShowsExactAmountExplanationWhatsAppAndCopy(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, csrf := uiLogin(t, fake, "key-cashier")

	page := httptest.NewRecorder()
	pageReq := httptest.NewRequest(http.MethodGet, "/intents", nil)
	pageReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(page, pageReq)
	keyMatch := regexp.MustCompile(`name="idempotency_key" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if len(keyMatch) < 2 {
		t.Fatalf("form has no idempotency key:\n%s", page.Body.String())
	}
	idempotencyKey := keyMatch[1]

	rec := postIntent(t, handler, cookie, csrf, "idempotency_key="+idempotencyKey+"&base_amount_cents=50036&concept=Camisa+talla+M&customer_name=Ana")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if fake.lastIntentInput.IdempotencyKey != idempotencyKey {
		t.Fatalf("submitted idempotency key = %q, want %q", fake.lastIntentInput.IdempotencyKey, idempotencyKey)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Tu cobro está listo",
		"$500,37",
		"no es redondo",
		"Camisa talla M",
		"https://wa.me/?text=",
		`data-copy="share-text"`,
		`data-copy="share-link"`,
		"No envíes pantallazo, el pago se confirma solo.",
		"intent-new",
		`href="/verifier?intent_id=intent-new"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("result missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "/intents/events") && !strings.Contains(body, `data-estado=""`) {
		t.Fatalf("live list should be present without a filter: %s", body)
	}
}

func TestWhatsAppTextDecodesToExactAmountKeyLinkAndPhrase(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, csrf := uiLogin(t, fake, "key-cashier")

	rec := postIntent(t, handler, cookie, csrf, "base_amount_cents=50036&concept=Camisa")
	body := rec.Body.String()
	m := regexp.MustCompile(`href="(https://wa\.me/\?text=[^"]+)"`).FindStringSubmatch(body)
	if len(m) < 2 {
		t.Fatalf("no WhatsApp link in body:\n%s", body)
	}
	link := html.UnescapeString(m[1])
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse WhatsApp link %q: %v", link, err)
	}
	text := parsed.Query().Get("text")
	if text == "" {
		t.Fatalf("empty text parameter in %q", link)
	}
	for _, want := range []string{
		ui.FormatCOP(50037),
		"3000000000",
		"/p/",
		"No envíes pantallazo, el pago se confirma solo.",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("WhatsApp text missing %q: %q (link %q)", want, text, link)
		}
	}
	if strings.Contains(text, "+") && strings.Contains(parsed.RawQuery, "text=Hola+") == false {
		t.Fatalf("text does not look URL-encoded: %q", parsed.RawQuery)
	}
}

func TestIntentsListFiltersBySpanishState(t *testing.T) {
	fake := newFakeStore()
	fake.intents["44444444-4444-4444-8444-444444444444"] = domain.PaymentIntent{
		ID: "44444444-4444-4444-8444-444444444444", TenantID: "11111111-1111-4111-8111-111111111111",
		ExpectedAmountCents: 70007, Status: "PENDING", ReviewRequired: true, ReviewReason: "RISK_THRESHOLD",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		Concept: "Cobro en revisión",
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, fake, "key-a")

	req := httptest.NewRequest(http.MethodGet, "/intents?estado=revisar", nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Cobro en revisión") {
		t.Fatalf("review intent missing:\n%s", body)
	}
	if strings.Contains(body, "$1.000,01") {
		t.Fatalf("waiting intent leaked into review filter:\n%s", body)
	}
	if !strings.Contains(body, `aria-current="page"`) {
		t.Fatal("active filter is not marked")
	}
}

func TestIntentsSSEFilterAndReflectsStateChange(t *testing.T) {
	fake := newFakeStore()
	fake.intentListSequence = [][]domain.PaymentIntent{
		{{ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111", ExpectedAmountCents: 100001, Status: "PENDING"}},
		{{ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111", ExpectedAmountCents: 100001, Status: "PAID"}},
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, fake, "key-a")

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/intents/events?estado=pagado", nil).WithContext(ctx)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, `"Status":"PENDING"`) || !strings.Contains(body, `"Status":"PAID"`) {
		t.Fatalf("SSE did not emit the state change: %s", body)
	}
	if fake.lastIntentState != domain.IntentStatePaid {
		t.Fatalf("SSE filter = %q, want pagado", fake.lastIntentState)
	}
}

func TestIntentsListShowsIntentIDAndVerifierLink(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, fake, "key-cashier")

	const intentID = "33333333-3333-4333-8333-333333333333"
	req := httptest.NewRequest(http.MethodGet, "/intents", nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, intentID) {
		t.Fatalf("list does not show the intent id:\n%s", body)
	}
	if !strings.Contains(body, `href="/verifier?intent_id=`+intentID+`"`) {
		t.Fatalf("list has no per-cobro verifier link:\n%s", body)
	}

	vreq := httptest.NewRequest(http.MethodGet, "/verifier?intent_id="+intentID, nil)
	vreq.Header.Set("Cookie", cookie)
	vrec := httptest.NewRecorder()
	handler.ServeHTTP(vrec, vreq)
	if vrec.Code != http.StatusOK {
		t.Fatalf("verifier status=%d", vrec.Code)
	}
	if !strings.Contains(vrec.Body.String(), `value="`+intentID+`"`) {
		t.Fatalf("verifier did not prefill the intent id:\n%s", vrec.Body.String())
	}
}
