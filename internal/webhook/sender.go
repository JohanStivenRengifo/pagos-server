package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"pagos/internal/domain"
)

type OutboundWebhook struct {
	Event  domain.WebhookEvent
	URL    string
	Secret string
	Body   []byte
}

type SendResult struct {
	StatusCode int
	RetryAfter time.Duration
}

type Sender interface {
	Send(ctx context.Context, request OutboundWebhook) (SendResult, error)
}

type HTTPSender struct {
	client *http.Client
	now    func() time.Time
}

func NewHTTPSender(client *http.Client) *HTTPSender {
	if client == nil {
		client = http.DefaultClient
	}
	clone := *client
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &HTTPSender{client: &clone, now: time.Now}
}

func (s *HTTPSender) Send(ctx context.Context, request OutboundWebhook) (SendResult, error) {
	body := request.Body
	if body == nil {
		var err error
		body, err = json.Marshal(request.Event)
		if err != nil {
			return SendResult{}, fmt.Errorf("encode webhook envelope: %w", err)
		}
	}
	timestamp := s.now().UTC().Unix()
	timestampText := strconv.FormatInt(timestamp, 10)
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, request.URL, bytes.NewReader(body))
	if err != nil {
		return SendResult{}, fmt.Errorf("create webhook request: %w", err)
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set(domain.HeaderWebhookEventID, request.Event.EventID)
	httpRequest.Header.Set(domain.HeaderWebhookTimestamp, timestampText)
	httpRequest.Header.Set(domain.HeaderWebhookSignature, domain.SignWebhook(timestamp, body, request.Secret))
	httpRequest.Header.Set("User-Agent", "pagos-webhook/1")
	response, err := s.client.Do(httpRequest)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return SendResult{}, fmt.Errorf("send webhook request: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	return SendResult{StatusCode: response.StatusCode, RetryAfter: retryAfter(response.Header.Get("Retry-After"), s.now())}, nil
}

func retryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil && when.After(now) {
		return when.Sub(now)
	}
	return 0
}

func transientHTTPStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500
}

func randomJitter() float64 { return 0.8 + rand.Float64()*0.4 }
