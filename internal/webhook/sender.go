package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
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

type IPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type SenderOptions struct {
	AllowLoopback bool
	Resolver      IPResolver
}

type HTTPSender struct {
	client *http.Client
	now    func() time.Time
}

func NewHTTPSender(client *http.Client) *HTTPSender {
	return NewHTTPSenderWithOptions(client, SenderOptions{})
}

func NewHTTPSenderWithOptions(client *http.Client, options SenderOptions) *HTTPSender {
	if client == nil {
		client = http.DefaultClient
	}
	clone := *client
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if configured, ok := client.Transport.(*http.Transport); ok {
		transport = configured.Clone()
	}
	transport.Proxy = nil
	transport.DialTLSContext = nil
	transport.DialContext = restrictedDialContext(options)
	clone.Transport = transport
	return &HTTPSender{client: &clone, now: time.Now}
}

func restrictedDialContext(options SenderOptions) func(context.Context, string, string) (net.Conn, error) {
	resolver := options.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("resolve webhook address: %w", err)
		}
		ips, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve webhook host: %w", err)
		}
		if len(ips) == 0 {
			return nil, errors.New("webhook host resolved no addresses")
		}
		for _, ip := range ips {
			if reason := blockedWebhookIP(ip.IP, options.AllowLoopback); reason != "" {
				return nil, fmt.Errorf("webhook destination %s is blocked: %s", ip.IP, reason)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func blockedWebhookIP(ip net.IP, allowLoopback bool) string {
	if ip == nil {
		return "invalid address"
	}
	if ip.IsLoopback() {
		if allowLoopback {
			return ""
		}
		return "loopback"
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.ParseIP("100.100.100.200")) {
		return "private, link-local, or metadata address"
	}
	return ""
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
	timestamp := s.now().UTC().UnixNano()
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
