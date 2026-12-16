package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DatabaseURL                     string
	MigrationDatabaseURL            string
	AdminToken                      string
	HTTPAddr                        string
	SMTPAddr                        string
	SMTPDomain                      string
	VerificationMinCents            int64
	VerificationMaxCents            int64
	VerificationWindowMinutes       int64
	WebhookMaxAttempts              int
	WebhookRetryBase                time.Duration
	WebhookRetryMax                 time.Duration
	WebhookPollInterval             time.Duration
	WebhookRequestTimeout           time.Duration
	SilentTenantHours               int64
	SilentTenantParseFailurePercent float64
	SilentTenantPollInterval        time.Duration
	RawMailKey                      []byte
	RawMailKeyVersion               string
	RawMailPreviousKeys             map[string][]byte
	RetentionPollInterval           time.Duration
	PublicTokenKey                  []byte
	MailSMTPHost                    string
	MailSMTPPort                    int
	MailSMTPUsername                string
	MailSMTPPassword                string
	MailFrom                        string
	TelegramBotToken                string
	TelegramBotUsername             string
	TelegramWebhookSecret           string
	TelegramAPIBaseURL              string
	PanelBaseURL                    string
}

func Load() (Config, error) {
	cfg := Config{
		DatabaseURL:                     strings.TrimSpace(os.Getenv("DATABASE_URL")),
		MigrationDatabaseURL:            strings.TrimSpace(os.Getenv("MIGRATION_DATABASE_URL")),
		AdminToken:                      strings.TrimSpace(os.Getenv("ADMIN_TOKEN")),
		HTTPAddr:                        envOrDefault("HTTP_ADDR", ":8080"),
		SMTPAddr:                        envOrDefault("SMTP_ADDR", ":25"),
		SMTPDomain:                      envOrDefault("SMTP_DOMAIN", "in.tudominio.co"),
		VerificationMinCents:            100,
		VerificationMaxCents:            9999,
		VerificationWindowMinutes:       15,
		WebhookMaxAttempts:              5,
		WebhookRetryBase:                time.Second,
		WebhookRetryMax:                 time.Minute,
		WebhookPollInterval:             time.Second,
		WebhookRequestTimeout:           10 * time.Second,
		SilentTenantHours:               24,
		SilentTenantParseFailurePercent: 20,
		SilentTenantPollInterval:        5 * time.Minute,
		RawMailKeyVersion:               "v1",
		RawMailPreviousKeys:             make(map[string][]byte),
		RetentionPollInterval:           time.Hour,
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	if cfg.MigrationDatabaseURL == "" {
		return Config{}, errors.New("MIGRATION_DATABASE_URL is required")
	}
	if len(cfg.AdminToken) < 32 {
		return Config{}, errors.New("ADMIN_TOKEN must contain at least 32 bytes")
	}
	var err error
	if cfg.VerificationMinCents, err = envInt64("VERIFICATION_MIN_CENTS", cfg.VerificationMinCents); err != nil {
		return Config{}, err
	}
	if cfg.VerificationMaxCents, err = envInt64("VERIFICATION_MAX_CENTS", cfg.VerificationMaxCents); err != nil {
		return Config{}, err
	}
	if cfg.VerificationMinCents < 1 || cfg.VerificationMaxCents < cfg.VerificationMinCents {
		return Config{}, errors.New("VERIFICATION_MIN_CENTS and VERIFICATION_MAX_CENTS must define a positive range")
	}
	if cfg.VerificationWindowMinutes, err = envInt64("VERIFICATION_WINDOW_MINUTES", cfg.VerificationWindowMinutes); err != nil {
		return Config{}, err
	}
	if cfg.VerificationWindowMinutes < 1 || cfg.VerificationWindowMinutes > 1440 {
		return Config{}, errors.New("VERIFICATION_WINDOW_MINUTES must be between 1 and 1440")
	}
	maxAttempts, err := envInt64("WEBHOOK_MAX_ATTEMPTS", int64(cfg.WebhookMaxAttempts))
	if err != nil {
		return Config{}, err
	}
	cfg.WebhookMaxAttempts = int(maxAttempts)
	if cfg.WebhookRetryBase, err = envDuration("WEBHOOK_RETRY_BASE", cfg.WebhookRetryBase); err != nil {
		return Config{}, err
	}
	if cfg.WebhookRetryMax, err = envDuration("WEBHOOK_RETRY_MAX", cfg.WebhookRetryMax); err != nil {
		return Config{}, err
	}
	if cfg.WebhookPollInterval, err = envDuration("WEBHOOK_POLL_INTERVAL", cfg.WebhookPollInterval); err != nil {
		return Config{}, err
	}
	if cfg.WebhookRequestTimeout, err = envDuration("WEBHOOK_REQUEST_TIMEOUT", cfg.WebhookRequestTimeout); err != nil {
		return Config{}, err
	}
	if cfg.WebhookMaxAttempts < 1 || cfg.WebhookMaxAttempts > 100 {
		return Config{}, errors.New("WEBHOOK_MAX_ATTEMPTS must be between 1 and 100")
	}
	if cfg.WebhookRetryBase <= 0 || cfg.WebhookRetryMax < cfg.WebhookRetryBase {
		return Config{}, errors.New("WEBHOOK_RETRY_BASE must be positive and WEBHOOK_RETRY_MAX must be at least the base")
	}
	if cfg.WebhookPollInterval <= 0 || cfg.WebhookRequestTimeout <= 0 {
		return Config{}, errors.New("WEBHOOK_POLL_INTERVAL and WEBHOOK_REQUEST_TIMEOUT must be positive")
	}
	if cfg.SilentTenantHours, err = envInt64("SILENT_TENANT_HOURS", cfg.SilentTenantHours); err != nil {
		return Config{}, err
	}
	if cfg.SilentTenantParseFailurePercent, err = envFloat("SILENT_TENANT_PARSE_FAILURE_PERCENT", cfg.SilentTenantParseFailurePercent); err != nil {
		return Config{}, err
	}
	if cfg.SilentTenantPollInterval, err = envDuration("SILENT_TENANT_POLL_INTERVAL", cfg.SilentTenantPollInterval); err != nil {
		return Config{}, err
	}
	if cfg.SilentTenantHours < 1 || cfg.SilentTenantHours > 8760 {
		return Config{}, errors.New("SILENT_TENANT_HOURS must be between 1 and 8760")
	}
	if math.IsNaN(cfg.SilentTenantParseFailurePercent) || math.IsInf(cfg.SilentTenantParseFailurePercent, 0) ||
		cfg.SilentTenantParseFailurePercent <= 0 || cfg.SilentTenantParseFailurePercent > 100 {
		return Config{}, errors.New("SILENT_TENANT_PARSE_FAILURE_PERCENT must be greater than 0 and at most 100")
	}
	if cfg.SilentTenantPollInterval <= 0 {
		return Config{}, errors.New("SILENT_TENANT_POLL_INTERVAL must be positive")
	}

	cfg.RawMailKey = []byte(os.Getenv("RAW_MAIL_KEY"))
	if len(cfg.RawMailKey) != 32 {
		return Config{}, errors.New("RAW_MAIL_KEY must contain exactly 32 bytes")
	}
	cfg.RawMailKeyVersion = envOrDefault("RAW_MAIL_KEY_VERSION", "v1")
	if !validRawMailKeyVersion(cfg.RawMailKeyVersion) {
		return Config{}, errors.New("RAW_MAIL_KEY_VERSION must contain 1-64 letters, digits, hyphens or underscores")
	}
	if encoded := strings.TrimSpace(os.Getenv("RAW_MAIL_PREVIOUS_KEYS")); encoded != "" {
		var previous map[string]string
		if err := json.Unmarshal([]byte(encoded), &previous); err != nil {
			return Config{}, fmt.Errorf("RAW_MAIL_PREVIOUS_KEYS must be a JSON object: %w", err)
		}
		for version, value := range previous {
			if !validRawMailKeyVersion(version) || version == cfg.RawMailKeyVersion {
				return Config{}, errors.New("RAW_MAIL_PREVIOUS_KEYS contains an invalid or duplicate key version")
			}
			key, err := base64.StdEncoding.DecodeString(value)
			if err != nil || len(key) != 32 {
				return Config{}, fmt.Errorf("RAW_MAIL_PREVIOUS_KEYS version %q must be base64-encoded 32 bytes", version)
			}
			cfg.RawMailPreviousKeys[version] = key
		}
	}
	if cfg.RetentionPollInterval, err = envDuration("RETENTION_POLL_INTERVAL", cfg.RetentionPollInterval); err != nil {
		return Config{}, err
	}
	if cfg.RetentionPollInterval <= 0 {
		return Config{}, errors.New("RETENTION_POLL_INTERVAL must be positive")
	}
	cfg.PublicTokenKey = []byte(os.Getenv("PUBLIC_TOKEN_KEY"))
	if len(cfg.PublicTokenKey) != 32 {
		return Config{}, errors.New("PUBLIC_TOKEN_KEY must contain exactly 32 bytes")
	}
	cfg.MailSMTPHost = strings.TrimSpace(os.Getenv("MAIL_SMTP_HOST"))
	mailPort, err := envInt64("MAIL_SMTP_PORT", 587)
	if err != nil {
		return Config{}, err
	}
	cfg.MailSMTPPort = int(mailPort)
	cfg.MailSMTPUsername = os.Getenv("MAIL_SMTP_USERNAME")
	cfg.MailSMTPPassword = os.Getenv("MAIL_SMTP_PASSWORD")
	cfg.MailFrom = strings.TrimSpace(os.Getenv("MAIL_FROM"))
	if cfg.MailSMTPPort < 1 || cfg.MailSMTPPort > 65535 {
		return Config{}, errors.New("MAIL_SMTP_PORT must be between 1 and 65535")
	}
	cfg.TelegramBotToken = strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN"))
	cfg.TelegramBotUsername = strings.TrimPrefix(strings.TrimSpace(os.Getenv("TELEGRAM_BOT_USERNAME")), "@")
	cfg.TelegramWebhookSecret = strings.TrimSpace(os.Getenv("TELEGRAM_WEBHOOK_SECRET"))
	cfg.TelegramAPIBaseURL = envOrDefault("TELEGRAM_API_BASE_URL", "https://api.telegram.org")
	cfg.PanelBaseURL = strings.TrimRight(strings.TrimSpace(os.Getenv("PANEL_BASE_URL")), "/")
	if cfg.PanelBaseURL != "" && !strings.HasPrefix(cfg.PanelBaseURL, "https://") && !strings.HasPrefix(cfg.PanelBaseURL, "http://") {
		return Config{}, errors.New("PANEL_BASE_URL must start with http:// or https://")
	}
	if cfg.TelegramBotToken != "" && cfg.TelegramWebhookSecret == "" {
		return Config{}, errors.New("TELEGRAM_WEBHOOK_SECRET is required when TELEGRAM_BOT_TOKEN is set")
	}
	return cfg, nil
}

func envInt64(name string, fallback int64) (int64, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", name, err)
	}
	return parsed, nil
}

func envFloat(name string, fallback float64) (float64, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be a number: %w", name, err)
	}
	return parsed, nil
}

func envDuration(name string, fallback time.Duration) (time.Duration, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration: %w", name, err)
	}
	return parsed, nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func validRawMailKeyVersion(version string) bool {
	if len(version) < 1 || len(version) > 64 {
		return false
	}
	for _, r := range version {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}
