package notify

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"pagos/internal/domain"
)

const defaultTelegramBaseURL = "https://api.telegram.org"

type TelegramConfig struct {
	// BaseURL is overridden with an httptest server in tests; production uses
	// the real Bot API.
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

type TelegramClient struct {
	baseURL string
	token   string
	client  *http.Client
}

func NewTelegramClient(cfg TelegramConfig) *TelegramClient {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultTelegramBaseURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &TelegramClient{baseURL: baseURL, token: strings.TrimSpace(cfg.Token), client: client}
}

// TelegramAPIError keeps the Bot API's own classification so the worker can
// retry transient failures, honour retry_after and dead-letter permanent ones.
type TelegramAPIError struct {
	Code        int
	Description string
	RetryAfter  time.Duration
}

func (e *TelegramAPIError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("telegram: %s (code %d)", e.Description, e.Code)
	}
	return fmt.Sprintf("telegram: request failed (code %d)", e.Code)
}

func (e *TelegramAPIError) Transient() bool {
	return e.Code == http.StatusTooManyRequests || e.Code >= 500
}

type TelegramSender interface {
	SendMessage(ctx context.Context, chatID int64, text string) (int64, error)
}

func (c *TelegramClient) SendMessage(ctx context.Context, chatID int64, text string) (int64, error) {
	if c == nil || c.token == "" {
		return 0, domain.ErrTelegramNotConfigured
	}
	form := url.Values{}
	form.Set("chat_id", strconv.FormatInt(chatID, 10))
	form.Set("text", domain.TruncateTelegramText(text))
	form.Set("disable_web_page_preview", "true")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/bot"+c.token+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := c.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return 0, err
	}
	var payload struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		ErrorCode   int    `json:"error_code"`
		Result      struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return 0, &TelegramAPIError{Code: response.StatusCode, Description: "invalid Bot API response"}
	}
	if !payload.OK {
		code := payload.ErrorCode
		if code == 0 {
			code = response.StatusCode
		}
		return 0, &TelegramAPIError{Code: code, Description: payload.Description, RetryAfter: time.Duration(payload.Parameters.RetryAfter) * time.Second}
	}
	return payload.Result.MessageID, nil
}

func ParseTelegramUpdate(raw []byte) (domain.TelegramUpdate, error) {
	var payload struct {
		UpdateID int64 `json:"update_id"`
		Message  *struct {
			MessageID int64  `json:"message_id"`
			Text      string `json:"text"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
			From struct {
				ID int64 `json:"id"`
			} `json:"from"`
		} `json:"message"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return domain.TelegramUpdate{}, err
	}
	update := domain.TelegramUpdate{UpdateID: payload.UpdateID}
	if payload.Message != nil {
		update.Message = &domain.TelegramMessage{
			MessageID: payload.Message.MessageID,
			ChatID:    payload.Message.Chat.ID,
			FromID:    payload.Message.From.ID,
			Text:      payload.Message.Text,
		}
	}
	return update, nil
}

// VerifyWebhookSecret compares the Telegram secret header in constant time.
// An unset expected secret never verifies, so a misconfiguration fails closed.
func VerifyWebhookSecret(got, want string) bool {
	if want == "" {
		return false
	}
	gotHash, wantHash := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func telegramCommand(text string) (string, []string) {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) == 0 {
		return "", nil
	}
	command := fields[0]
	if at := strings.Index(command, "@"); at > 0 {
		command = command[:at]
	}
	return strings.ToLower(command), fields[1:]
}
