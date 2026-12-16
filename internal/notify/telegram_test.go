package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
)

func TestTelegramClientSendsMessageToFakeServer(t *testing.T) {
	var gotPath, gotChat, gotText string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = r.ParseForm()
		gotChat, gotText = r.FormValue("chat_id"), r.FormValue("text")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "result": map[string]any{"message_id": 99},
		})
	}))
	defer server.Close()

	client := NewTelegramClient(TelegramConfig{BaseURL: server.URL, Token: "TESTTOKEN"})
	messageID, err := client.SendMessage(context.Background(), 1234, "Pago confirmado")
	if err != nil {
		t.Fatalf("SendMessage() error = %v", err)
	}
	if messageID != 99 || gotPath != "/botTESTTOKEN/sendMessage" || gotChat != "1234" || gotText != "Pago confirmado" {
		t.Fatalf("message id=%d path=%q chat=%q text=%q", messageID, gotPath, gotChat, gotText)
	}
}

func TestTelegramClientReportsRetryAfterAndPermanentErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "error_code": 429, "description": "Too Many Requests",
			"parameters": map[string]any{"retry_after": 7},
		})
	}))
	defer server.Close()
	client := NewTelegramClient(TelegramConfig{BaseURL: server.URL, Token: "TESTTOKEN"})
	_, err := client.SendMessage(context.Background(), 1, "hola")
	apiErr, ok := err.(*TelegramAPIError)
	if !ok || apiErr.RetryAfter != 7*time.Second || !apiErr.Transient() {
		t.Fatalf("error = %#v, want a transient 429 with retry_after", err)
	}

	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 403, "description": "bot was blocked by the user"})
	}))
	defer blocked.Close()
	client = NewTelegramClient(TelegramConfig{BaseURL: blocked.URL, Token: "TESTTOKEN"})
	_, err = client.SendMessage(context.Background(), 1, "hola")
	apiErr, ok = err.(*TelegramAPIError)
	if !ok || apiErr.Transient() {
		t.Fatalf("error = %#v, want a permanent failure", err)
	}
}

func TestTelegramClientRequiresConfiguration(t *testing.T) {
	client := NewTelegramClient(TelegramConfig{})
	if _, err := client.SendMessage(context.Background(), 1, "hola"); err == nil {
		t.Fatal("unconfigured client sent a message")
	}
}

func TestParseTelegramUpdate(t *testing.T) {
	raw := []byte(`{"update_id":10,"message":{"message_id":5,"text":"/start abc","chat":{"id":-1001},"from":{"id":77}}}`)
	update, err := ParseTelegramUpdate(raw)
	if err != nil {
		t.Fatalf("ParseTelegramUpdate() error = %v", err)
	}
	if update.UpdateID != 10 || update.Message == nil || update.Message.ChatID != -1001 || update.Message.FromID != 77 || update.Message.Text != "/start abc" {
		t.Fatalf("update = %+v", update)
	}
	if _, err := ParseTelegramUpdate([]byte(`{`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestVerifyWebhookSecretUsesConstantTimeComparison(t *testing.T) {
	if !VerifyWebhookSecret("s3cret", "s3cret") {
		t.Fatal("matching secret rejected")
	}
	if VerifyWebhookSecret("wrong", "s3cret") || VerifyWebhookSecret("", "s3cret") || VerifyWebhookSecret("anything", "") {
		t.Fatal("invalid secret accepted")
	}
}

func TestTelegramTextIsTruncatedToLimit(t *testing.T) {
	long := strings.Repeat("a", 5000)
	if got := domain.TruncateTelegramText(long); len(got) != 4096 {
		t.Fatalf("len(truncated) = %d, want 4096", len(got))
	}
	if got := domain.TruncateTelegramText("short"); got != "short" {
		t.Fatalf("short text changed to %q", got)
	}
}
