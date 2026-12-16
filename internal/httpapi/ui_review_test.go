package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pagos/internal/domain"
)

func TestReviewPageShowsRiskRulesAndIntentSuggestion(t *testing.T) {
	fake := newFakeStore()
	suggested := "33333333-3333-4333-8333-333333333333"
	message := fake.inbound["44444444-4444-4444-8444-444444444444"]
	message.ReviewSuggestion = "Authentic transfer of 90000 cents differs from expected 100001 cents for pending intent " + suggested + "; review before manual reconciliation."
	message.Reason = domain.ReviewReasonPartialPayment
	message.PayerName = "María López"
	message.AmountCents = int64PtrForTest(90000)
	fake.inbound[message.ID] = message
	fake.riskRulesByIntent[suggested] = []domain.TriggeredRiskRule{{
		RuleID: domain.RiskRuleAmountMismatch, Weight: 30, Explanation: "declared amount does not match the payment intent",
	}}
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, fake, "key-owner")

	req := httptest.NewRequest(http.MethodGet, "/review", nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"AMOUNT_MISMATCH",
		"El monto de la transferencia no coincide con el del cobro.",
		suggested,
		"María López",
		"$900",
		"El monto recibido es menor al del cobro.",
		`name="inbound_id" value="44444444-4444-4444-8444-444444444444"`,
		`name="reason"`,
		"Motivo",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("review page missing %q:\n%s", want, body)
		}
	}
}

func TestReviewReconcileRequiresReasonAndAuditsIt(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, csrf := uiLogin(t, fake, "key-owner")

	post := func(reason string) *httptest.ResponseRecorder {
		form := "csrf_token=" + csrf + "&_csrf=" + csrf +
			"&action=reconcile&intent_id=33333333-3333-4333-8333-333333333333&inbound_id=44444444-4444-4444-8444-444444444444&reason=" + reason
		req := httptest.NewRequest(http.MethodPost, "/review", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := post("")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty reason status=%d body=%s", rec.Code, rec.Body.String())
	}
	if fake.lastReconciliationReason != "" {
		t.Fatalf("empty reason reached the store: %q", fake.lastReconciliationReason)
	}
	if !strings.Contains(rec.Body.String(), "El motivo es obligatorio") {
		t.Fatalf("missing reason error: %s", rec.Body.String())
	}

	rec = post("Cliente+pag%C3%B3+de+m%C3%A1s")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("valid reason status=%d body=%s", rec.Code, rec.Body.String())
	}
	if fake.lastReconciliationReason != "Cliente pagó de más" {
		t.Fatalf("reason not passed to store: %q", fake.lastReconciliationReason)
	}
}

func int64PtrForTest(value int64) *int64 { return &value }

func TestParseMoneyToCents(t *testing.T) {
	cases := []struct {
		raw  string
		want int64
		ok   bool
	}{
		{"50000", 5000000, true},
		{"$50.037", 5003700, true},
		{"500,37", 50037, true},
		{"500.37", 50037, true},
		{"1.234.567", 123456700, true},
		{" $ 1.000,01 ", 100001, true},
		{"", 0, false},
		{"abc", 0, false},
		{"-500", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseMoneyToCents(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseMoneyToCents(%q) = %d, %t; want %d, %t", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}
