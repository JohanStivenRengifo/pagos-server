package httpapi

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pagos/internal/domain"
)

func TestVerifierMapsResultsToSpanish(t *testing.T) {
	cases := []struct {
		name   string
		result domain.VerificationResult
		want   []string
	}{
		{name: "verified", result: domain.VerificationResult{Status: domain.VerificationVerified}, want: []string{"VERIFICADO", "Entrega el producto."}},
		{name: "pending", result: domain.VerificationResult{Status: domain.VerificationPending}, want: []string{"AÚN NO LLEGA", "No entregues todavía"}},
		{name: "not found", result: domain.VerificationResult{Status: domain.VerificationNotFound}, want: []string{"NO EXISTE", "No entregues el producto"}},
		{name: "already used", result: domain.VerificationResult{Status: domain.VerificationAlreadyUsed}, want: []string{"YA USADO", "No entregues el producto"}},
		{name: "mismatch", result: domain.VerificationResult{Status: domain.VerificationMismatch, MismatchFields: []domain.VerificationMismatchField{domain.VerificationMismatchAmount, domain.VerificationMismatchPayerName}}, want: []string{"NO COINCIDE: monto, nombre", "No entregues el producto"}},
		{name: "risk review", result: domain.VerificationResult{Status: domain.VerificationVerified, ReviewRequired: true}, want: []string{"VERIFICADO", "No entregues el producto hasta que un administrador revise.", "result-warn"}},
		{name: "risk object review", result: domain.VerificationResult{Status: domain.VerificationVerified, Risk: &domain.RiskAssessment{ReviewRequired: true}}, want: []string{"VERIFICADO", "No entregues el producto hasta que un administrador revise.", "result-warn"}},
		{name: "receipt reused", result: domain.VerificationResult{Status: domain.VerificationVerified, ReviewRequired: true, Reason: domain.VerificationReasonReceiptReused}, want: []string{"VERIFICADO", "No entregues el producto hasta que un administrador revise."}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeStore()
			fake.verificationResult = tc.result
			handler := New(fake, "admin-token-1234567890123456789012")
			cookie, csrf := uiLogin(t, fake, "key-cashier")
			form := "csrf_token=" + csrf + "&_csrf=" + csrf +
				"&payment_intent_id=33333333-3333-4333-8333-333333333333&amount_cents=100001&payer_name=Ana&transfer_at=2026-01-01T12:30"
			req := httptest.NewRequest(http.MethodPost, "/verifier", strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Cookie", cookie)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Fatalf("verifier body missing %q:\n%s", want, body)
				}
			}
		})
	}
}

func TestVerifierAcceptsReceiptUpload(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, csrf := uiLogin(t, fake, "key-cashier")

	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	for name, value := range map[string]string{
		"csrf_token":        csrf,
		"_csrf":             csrf,
		"payment_intent_id": "33333333-3333-4333-8333-333333333333",
		"amount_cents":      "100001",
		"payer_name":        "Ana",
		"transfer_at":       "2026-01-01T12:30",
	} {
		if err := writer.WriteField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := writer.CreateFormFile("receipt", "comprobante.png")
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for x := 0; x < 4; x++ {
		img.Set(x, 0, color.RGBA{R: 255, A: 255})
	}
	if err := png.Encode(part, img); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/verifier", &buf)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if fake.lastVerificationRequest.Receipt == nil {
		t.Fatalf("receipt hashes were not passed to the store: %+v", fake.lastVerificationRequest)
	}
	if fake.lastVerificationRequest.TransferAt.IsZero() {
		t.Fatal("datetime-local transfer time was not parsed")
	}
}
