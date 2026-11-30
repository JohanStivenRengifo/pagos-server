package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func TestCreateVerificationRequiresIntentWriteScope(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	body := `{"payment_intent_id":"33333333-3333-4333-8333-333333333333","amount_cents":100001,"payer_name":"Juan Garcia","transfer_at":"2026-11-29T12:00:00Z"}`
	if got := request(t, handler, http.MethodPost, "/v1/verifications", "", body).Code; got != http.StatusUnauthorized {
		t.Fatalf("missing API key status = %d", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/verifications", "key-read", body).Code; got != http.StatusForbidden {
		t.Fatalf("read-only key status = %d", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/verifications", "key-write", body).Code; got != http.StatusCreated {
		t.Fatalf("write key status = %d", got)
	}
}

func TestCreateVerificationRejectsInvalidRequests(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	valid := `{"payment_intent_id":"33333333-3333-4333-8333-333333333333","amount_cents":100001,"payer_name":"Juan Garcia","transfer_at":"2026-11-29T12:00:00Z"}`
	for name, body := range map[string]string{
		"malformed":          `{`,
		"unknown field":      strings.TrimSuffix(valid, "}") + `,"unknown":true}`,
		"invalid UUID":       strings.Replace(valid, "33333333-3333-4333-8333-333333333333", "not-a-uuid", 1),
		"zero amount":        strings.Replace(valid, "100001", "0", 1),
		"empty payer":        strings.Replace(valid, "Juan Garcia", " !!! ", 1),
		"zero transfer time": strings.Replace(valid, "2026-11-29T12:00:00Z", "0001-01-01T00:00:00Z", 1),
		"invalid base64":     strings.TrimSuffix(valid, "}") + `,"receipt_image_base64":"%%%"}`,
		"invalid image":      strings.TrimSuffix(valid, "}") + `,"receipt_image_base64":"bm90IGFuIGltYWdl"}`,
		"oversized image":    strings.TrimSuffix(valid, "}") + `,"receipt_image_base64":"` + strings.Repeat("A", maxReceiptEncodedBytes+4) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := request(t, handler, http.MethodPost, "/v1/verifications", "key-write", body).Code; got != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", got, body[:min(len(body), 200)])
			}
		})
	}
}

func TestCreateVerificationHashesReceiptAndReturnsDomainResult(t *testing.T) {
	fake := newFakeStore()
	fake.verificationResult = domain.VerificationResult{
		ID: "55555555-5555-4555-8555-555555555555", PaymentIntentID: "33333333-3333-4333-8333-333333333333",
		Status: domain.VerificationMismatch, MismatchFields: []domain.VerificationMismatchField{domain.VerificationMismatchPayerName},
		ReviewRequired: true, Reason: domain.VerificationReasonReceiptReused, CreatedAt: time.Now().UTC(),
	}
	handler := NewWithVerificationWindow(fake, "admin-token-1234567890123456789012", 100, 9999, 7*time.Minute)
	body := verificationRequestBody(t, "33333333-3333-4333-8333-333333333333", 100001, "Juan Garcia", time.Now().UTC(), verificationImage(t))

	response := request(t, handler, http.MethodPost, "/v1/verifications", "key-write", body)
	if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d cache = %q body = %s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	if fake.lastVerificationTenant != "11111111-1111-4111-8111-111111111111" || fake.lastVerificationPolicy.TransferWindow != 7*time.Minute ||
		fake.lastVerificationPolicy.ReceiptDistanceThreshold != 6 || fake.lastVerificationRequest.Receipt == nil {
		t.Fatalf("store input = tenant %q request %+v policy %+v", fake.lastVerificationTenant, fake.lastVerificationRequest, fake.lastVerificationPolicy)
	}
	var payload verificationResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ID != fake.verificationResult.ID || payload.Status != domain.VerificationMismatch || !payload.ReviewRequired ||
		payload.Reason != domain.VerificationReasonReceiptReused || len(payload.MismatchFields) != 1 || payload.MismatchFields[0] != domain.VerificationMismatchPayerName {
		t.Fatalf("response = %+v", payload)
	}
	if strings.Contains(response.Body.String(), "receipt_image") || strings.Contains(response.Body.String(), "sha256") || strings.Contains(response.Body.String(), "dhash") {
		t.Fatalf("response leaked receipt material: %s", response.Body.String())
	}
}

func TestCreateVerificationMapsStoreErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"invalid", store.ErrInvalidInput, http.StatusBadRequest},
		{"missing order", store.ErrPaymentIntentNotFound, http.StatusNotFound},
		{"suspended", store.ErrTenantSuspended, http.StatusForbidden},
		{"database", errors.New("database down"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeStore()
			fake.verificationErr = tc.err
			handler := New(fake, "admin-token-1234567890123456789012")
			body := `{"payment_intent_id":"33333333-3333-4333-8333-333333333333","amount_cents":100001,"payer_name":"Juan Garcia","transfer_at":"2026-11-29T12:00:00Z"}`
			if got := request(t, handler, http.MethodPost, "/v1/verifications", "key-write", body).Code; got != tc.want {
				t.Fatalf("status = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCreateVerificationReturnsEveryStatus(t *testing.T) {
	for _, status := range []domain.VerificationStatus{
		domain.VerificationVerified, domain.VerificationPending, domain.VerificationNotFound,
		domain.VerificationAlreadyUsed, domain.VerificationMismatch,
	} {
		t.Run(string(status), func(t *testing.T) {
			fake := newFakeStore()
			fake.verificationResult = domain.VerificationResult{ID: "55555555-5555-4555-8555-555555555555", Status: status, CreatedAt: time.Now().UTC()}
			handler := New(fake, "admin-token-1234567890123456789012")
			body := `{"payment_intent_id":"33333333-3333-4333-8333-333333333333","amount_cents":100001,"payer_name":"Juan Garcia","transfer_at":"2026-11-29T12:00:00Z"}`
			response := request(t, handler, http.MethodPost, "/v1/verifications", "key-write", body)
			var payload verificationResponse
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusCreated || payload.Status != status || payload.MismatchFields == nil {
				t.Fatalf("status = %d payload = %+v", response.Code, payload)
			}
		})
	}
}

func verificationRequestBody(t *testing.T, intentID string, amount int64, payer string, at time.Time, image []byte) string {
	t.Helper()
	body, err := json.Marshal(createVerificationRequest{
		PaymentIntentID: intentID, AmountCents: amount, PayerName: payer, TransferAt: at,
		ReceiptImageBase64: base64.StdEncoding.EncodeToString(image),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func verificationImage(t *testing.T) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 9, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 9; x++ {
			img.SetGray(x, y, color.Gray{Y: uint8(255 - x*32)})
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, img); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}
