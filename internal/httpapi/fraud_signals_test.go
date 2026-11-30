package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func (f *fakeStore) GetFraudSignalStatus(_ context.Context, tenantID string) (domain.FraudSignalNetworkStatus, error) {
	f.lastFraudTenant = tenantID
	return f.fraudStatus, f.fraudStatusErr
}

func (f *fakeStore) AcceptFraudSignalTerms(_ context.Context, tenantID, termsVersion string) (domain.FraudSignalConsent, error) {
	f.lastFraudTenant = tenantID
	f.lastFraudTerms = termsVersion
	if f.fraudConsentErr != nil {
		return domain.FraudSignalConsent{}, f.fraudConsentErr
	}
	f.fraudConsent = domain.FraudSignalConsent{Accepted: true, TermsVersion: termsVersion, AcceptedAt: time.Now().UTC()}
	return f.fraudConsent, nil
}

func (f *fakeStore) WithdrawFraudSignalConsent(_ context.Context, tenantID, reason string) error {
	f.lastFraudTenant = tenantID
	f.lastFraudReason = reason
	f.lastFraudAction = "consent.withdraw"
	return f.fraudConsentErr
}

func (f *fakeStore) ReportFraudSignal(_ context.Context, tenantID string, input domain.FraudSignalReport) (domain.FraudSignal, error) {
	f.lastFraudTenant = tenantID
	f.lastFraudReport = input
	if f.fraudReportErr != nil {
		return domain.FraudSignal{}, f.fraudReportErr
	}
	f.fraudReport = domain.FraudSignal{
		ID: "77777777-7777-4777-8777-777777777777", VerificationRequestID: input.VerificationRequestID,
		Kind: input.Kind, Status: domain.FraudSignalActive, ReportedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(domain.DefaultFraudSignalExpiry),
	}
	return f.fraudReport, nil
}

func (f *fakeStore) LookupFraudSignal(_ context.Context, tenantID string, kind domain.FraudSignalKind, identifier string, now time.Time) (*domain.FraudSignalSummary, error) {
	f.lastFraudTenant = tenantID
	f.lastFraudKind = kind
	f.lastFraudIdentifier = identifier
	return f.fraudSummary, f.fraudLookupErr
}

func (f *fakeStore) DisputeFraudSignal(_ context.Context, tenantID, signalID, reason string) (domain.FraudSignal, error) {
	return f.changeFraudSignal(tenantID, signalID, reason, "dispute")
}

func (f *fakeStore) WithdrawFraudSignal(_ context.Context, tenantID, signalID, reason string) (domain.FraudSignal, error) {
	return f.changeFraudSignal(tenantID, signalID, reason, "withdraw")
}

func (f *fakeStore) changeFraudSignal(tenantID, signalID, reason, action string) (domain.FraudSignal, error) {
	f.lastFraudTenant = tenantID
	f.lastFraudSignalID = signalID
	f.lastFraudReason = reason
	f.lastFraudAction = action
	if f.fraudChangeErr != nil {
		return domain.FraudSignal{}, f.fraudChangeErr
	}
	status := domain.FraudSignalDisputed
	if action == "withdraw" {
		status = domain.FraudSignalWithdrawn
	}
	f.fraudChange = domain.FraudSignal{ID: signalID, Status: status}
	return f.fraudChange, nil
}

func TestFraudSignalStatusRequiresTenantAdmin(t *testing.T) {
	fake := newFakeStore()
	fake.fraudStatus = domain.FraudSignalNetworkStatus{Enabled: false, TermsVersion: "2026-11-30"}
	handler := New(fake, "admin-token-1234567890123456789012")
	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{name: "unauthenticated", want: http.StatusUnauthorized},
		{name: "read scope", token: "key-read", want: http.StatusForbidden},
		{name: "cashier", token: "key-cashier", want: http.StatusForbidden},
		{name: "admin", token: "key-admin", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := request(t, handler, http.MethodGet, "/v1/fraud-signals/status", tc.token, "")
			if response.Code != tc.want {
				t.Fatalf("status = %d, want %d, body=%s", response.Code, tc.want, response.Body.String())
			}
		})
	}
}

func TestFraudSignalConsentValidatesTermsAndWithdrawalReason(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	response := request(t, handler, http.MethodPut, "/v1/fraud-signals/consent", "key-admin", `{"terms_version":"2026-11-30"}`)
	if response.Code != http.StatusOK || !fake.fraudConsent.Accepted || fake.lastFraudTerms != "2026-11-30" {
		t.Fatalf("accept consent = %d %+v terms=%q", response.Code, fake.fraudConsent, fake.lastFraudTerms)
	}
	if got := request(t, handler, http.MethodDelete, "/v1/fraud-signals/consent", "key-admin", `{"reason":""}`).Code; got != http.StatusBadRequest {
		t.Fatalf("empty withdrawal reason status = %d, want 400", got)
	}
	response = request(t, handler, http.MethodDelete, "/v1/fraud-signals/consent", "key-admin", `{"reason":"customer requested withdrawal"}`)
	if response.Code != http.StatusNoContent || fake.lastFraudAction != "consent.withdraw" || fake.lastFraudReason != "customer requested withdrawal" {
		t.Fatalf("withdraw consent = %d action=%q reason=%q", response.Code, fake.lastFraudAction, fake.lastFraudReason)
	}

	fake.fraudConsentErr = store.ErrFraudSignalTermsMismatch
	if got := request(t, handler, http.MethodPut, "/v1/fraud-signals/consent", "key-admin", `{"terms_version":"old"}`).Code; got != http.StatusConflict {
		t.Fatalf("outdated terms status = %d, want 409", got)
	}
}

func TestFraudSignalReportAndLookupExposeNoPlaintextOrVerdict(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	verificationID := "33333333-3333-4333-8333-333333333333"
	validBody := `{"verification_request_id":"` + verificationID + `","kind":"PHONE","identifier":"+57 (300) 123-4567"}`
	if got := request(t, handler, http.MethodPost, "/v1/fraud-signals", "key-admin", `{"verification_request_id":"`+verificationID+`","kind":"NAME","identifier":"Juan Garcia"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("name signal status = %d, want 400", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/fraud-signals", "key-admin", `{"verification_request_id":"`+verificationID+`","kind":"PHONE","identifier":"Juan Garcia"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("plaintext name in phone status = %d, want 400", got)
	}
	response := request(t, handler, http.MethodPost, "/v1/fraud-signals", "key-admin", validBody)
	if response.Code != http.StatusCreated {
		t.Fatalf("report status = %d, body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "+573001234567") || strings.Contains(response.Body.String(), "3001234567") || strings.Contains(response.Body.String(), "signal_hash") {
		t.Fatalf("report response exposed an identifier or hash: %s", response.Body.String())
	}

	response = request(t, handler, http.MethodPost, "/v1/fraud-signals/lookup", "key-admin", `{"kind":"PHONE","identifier":"+573001234567"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"visible":false`) {
		t.Fatalf("below-threshold lookup = %d %s", response.Code, response.Body.String())
	}
	now := time.Now().UTC()
	fake.fraudSummary = &domain.FraudSignalSummary{
		Kind: domain.FraudSignalPhone, ReportingTenants: 3, FirstReportedAt: now.Add(-time.Hour), LastReportedAt: now.Add(-time.Minute), AgeSeconds: 3600,
	}
	response = request(t, handler, http.MethodPost, "/v1/fraud-signals/lookup", "key-admin", `{"kind":"PHONE","identifier":"+573001234567"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("visible lookup status = %d, body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"signal_hash", "verdict", "tenant_ids", "identifier", "first_reported_at", "last_reported_at"} {
		if _, ok := payload[forbidden]; ok {
			t.Fatalf("lookup response exposed %q: %s", forbidden, response.Body.String())
		}
	}
	if payload["visible"] != true {
		t.Fatalf("visible lookup payload = %+v", payload)
	}
}

func TestFraudSignalDisputeAndWithdrawalAreScopedAndAuditedByStore(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	signalID := "77777777-7777-4777-8777-777777777777"
	body := `{"reason":"incorrect allegation"}`
	if got := request(t, handler, http.MethodPost, "/v1/fraud-signals/"+signalID+"/dispute", "key-cashier", body).Code; got != http.StatusForbidden {
		t.Fatalf("cashier dispute status = %d, want 403", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/fraud-signals/not-a-uuid/dispute", "key-admin", body).Code; got != http.StatusBadRequest {
		t.Fatalf("invalid signal UUID status = %d, want 400", got)
	}
	if got := request(t, handler, http.MethodDelete, "/v1/fraud-signals/"+signalID, "key-admin", `{"reason":""}`).Code; got != http.StatusBadRequest {
		t.Fatalf("empty signal withdrawal reason status = %d, want 400", got)
	}
	response := request(t, handler, http.MethodPost, "/v1/fraud-signals/"+signalID+"/dispute", "key-admin", body)
	if response.Code != http.StatusOK || fake.lastFraudAction != "dispute" || fake.lastFraudSignalID != signalID || fake.lastFraudReason != "incorrect allegation" {
		t.Fatalf("dispute = %d action=%q id=%q reason=%q", response.Code, fake.lastFraudAction, fake.lastFraudSignalID, fake.lastFraudReason)
	}
	response = request(t, handler, http.MethodDelete, "/v1/fraud-signals/"+signalID, "key-admin", body)
	if response.Code != http.StatusOK || fake.lastFraudAction != "withdraw" {
		t.Fatalf("withdraw = %d action=%q", response.Code, fake.lastFraudAction)
	}

	fake.fraudChangeErr = store.ErrFraudSignalNotFound
	if got := request(t, handler, http.MethodPost, "/v1/fraud-signals/"+signalID+"/dispute", "key-admin", body).Code; got != http.StatusNotFound {
		t.Fatalf("missing signal status = %d, want 404", got)
	}
	fake.fraudLookupErr = store.ErrFraudSignalConsentRequired
	if got := request(t, handler, http.MethodPost, "/v1/fraud-signals/lookup", "key-admin", `{"kind":"PHONE","identifier":"+573001234567"}`).Code; got != http.StatusForbidden {
		t.Fatalf("lookup without consent status = %d, want 403", got)
	}
}

func TestFraudSignalReportMapsMissingVerificationAndDisabledNetwork(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	body := `{"verification_request_id":"33333333-3333-4333-8333-333333333333","kind":"PHONE","identifier":"+573001234567"}`
	fake.fraudReportErr = store.ErrFraudSignalVerificationNotFound
	if got := request(t, handler, http.MethodPost, "/v1/fraud-signals", "key-admin", body).Code; got != http.StatusNotFound {
		t.Fatalf("missing verification status = %d, want 404", got)
	}
	fake.fraudReportErr = store.ErrFraudSignalDisabled
	response := request(t, handler, http.MethodPost, "/v1/fraud-signals", "key-admin", body)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "disabled") {
		t.Fatalf("disabled report = %d %s", response.Code, response.Body.String())
	}
}
