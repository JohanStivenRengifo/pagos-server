package config

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://pagos:test@localhost:5432/pagos_test")
	t.Setenv("MIGRATION_DATABASE_URL", "postgres://pagos_owner:test@localhost:5432/pagos_test")
	t.Setenv("ADMIN_TOKEN", strings.Repeat("a", 32))
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("SMTP_ADDR", "")
	t.Setenv("SMTP_DOMAIN", "")
	t.Setenv("VERIFICATION_MIN_CENTS", "")
	t.Setenv("VERIFICATION_MAX_CENTS", "")
	t.Setenv("VERIFICATION_WINDOW_MINUTES", "")
	t.Setenv("WEBHOOK_MAX_ATTEMPTS", "")
	t.Setenv("WEBHOOK_RETRY_BASE", "")
	t.Setenv("WEBHOOK_RETRY_MAX", "")
	t.Setenv("WEBHOOK_POLL_INTERVAL", "")
	t.Setenv("WEBHOOK_REQUEST_TIMEOUT", "")
	t.Setenv("SILENT_TENANT_HOURS", "")
	t.Setenv("SILENT_TENANT_PARSE_FAILURE_PERCENT", "")
	t.Setenv("SILENT_TENANT_POLL_INTERVAL", "")
	t.Setenv("RAW_MAIL_KEY", strings.Repeat("k", 32))
	t.Setenv("RAW_MAIL_KEY_VERSION", "")
	t.Setenv("RAW_MAIL_PREVIOUS_KEYS", "")
	t.Setenv("RETENTION_POLL_INTERVAL", "")
	t.Setenv("PUBLIC_TOKEN_KEY", strings.Repeat("p", 32))
	t.Setenv("TELEGRAM_BOT_TOKEN", "")
	t.Setenv("TELEGRAM_BOT_USERNAME", "")
	t.Setenv("TELEGRAM_WEBHOOK_SECRET", "")
	t.Setenv("TELEGRAM_API_BASE_URL", "")
	t.Setenv("PANEL_BASE_URL", "")
}

func TestLoadUsesSafeDefaults(t *testing.T) {
	setRequiredEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.HTTPAddr != ":8080" || cfg.SMTPAddr != ":25" || cfg.SMTPDomain != "in.tudominio.co" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadConfiguresPanelBaseURL(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.PanelBaseURL != "" {
		t.Fatalf("PanelBaseURL default = %q, want empty", cfg.PanelBaseURL)
	}
	t.Setenv("PANEL_BASE_URL", "https://panel.example.com/")
	cfg, err = Load()
	if err != nil || cfg.PanelBaseURL != "https://panel.example.com" {
		t.Fatalf("PanelBaseURL = %q, %v", cfg.PanelBaseURL, err)
	}
	t.Setenv("PANEL_BASE_URL", "panel.example.com")
	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted a PANEL_BASE_URL without scheme")
	}
}

func TestLoadConfiguresVerificationAmountRange(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.VerificationMinCents != 100 || cfg.VerificationMaxCents != 9999 {
		t.Fatalf("verification defaults = %d..%d", cfg.VerificationMinCents, cfg.VerificationMaxCents)
	}
	t.Setenv("VERIFICATION_MIN_CENTS", "250")
	t.Setenv("VERIFICATION_MAX_CENTS", "750")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() configured error = %v", err)
	}
	if cfg.VerificationMinCents != 250 || cfg.VerificationMaxCents != 750 {
		t.Fatalf("configured verification range = %d..%d", cfg.VerificationMinCents, cfg.VerificationMaxCents)
	}
}

func TestLoadRejectsInvalidVerificationAmountRange(t *testing.T) {
	for _, values := range [][2]string{{"0", "100"}, {"200", "100"}, {"abc", "100"}, {"100", "abc"}} {
		t.Run(values[0]+".."+values[1], func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("VERIFICATION_MIN_CENTS", values[0])
			t.Setenv("VERIFICATION_MAX_CENTS", values[1])
			if _, err := Load(); err == nil {
				t.Fatal("Load() accepted an invalid verification amount range")
			}
		})
	}
}

func TestLoadConfiguresVerificationWindow(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.VerificationWindowMinutes != 15 {
		t.Fatalf("verification window = %d, want 15", cfg.VerificationWindowMinutes)
	}
	t.Setenv("VERIFICATION_WINDOW_MINUTES", "30")
	cfg, err = Load()
	if err != nil || cfg.VerificationWindowMinutes != 30 {
		t.Fatalf("configured verification window = %d, %v", cfg.VerificationWindowMinutes, err)
	}
}

func TestLoadRejectsInvalidVerificationWindow(t *testing.T) {
	for _, value := range []string{"0", "1441", "invalid"} {
		t.Run(value, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("VERIFICATION_WINDOW_MINUTES", value)
			if _, err := Load(); err == nil {
				t.Fatalf("Load() accepted VERIFICATION_WINDOW_MINUTES=%q", value)
			}
		})
	}
}

func TestLoadConfiguresBoundedWebhookRetries(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebhookMaxAttempts != 5 || cfg.WebhookRetryBase != time.Second ||
		cfg.WebhookRetryMax != time.Minute || cfg.WebhookPollInterval != time.Second || cfg.WebhookRequestTimeout != 10*time.Second {
		t.Fatalf("webhook defaults = %+v", cfg)
	}
	t.Setenv("WEBHOOK_MAX_ATTEMPTS", "8")
	t.Setenv("WEBHOOK_RETRY_BASE", "250ms")
	t.Setenv("WEBHOOK_RETRY_MAX", "2m")
	t.Setenv("WEBHOOK_POLL_INTERVAL", "5s")
	t.Setenv("WEBHOOK_REQUEST_TIMEOUT", "15s")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebhookMaxAttempts != 8 || cfg.WebhookRetryBase != 250*time.Millisecond ||
		cfg.WebhookRetryMax != 2*time.Minute || cfg.WebhookPollInterval != 5*time.Second || cfg.WebhookRequestTimeout != 15*time.Second {
		t.Fatalf("configured webhook policy = %+v", cfg)
	}
}

func TestLoadRejectsUnboundedOrInvalidWebhookPolicy(t *testing.T) {
	for _, values := range [][2]string{
		{"WEBHOOK_MAX_ATTEMPTS", "0"}, {"WEBHOOK_MAX_ATTEMPTS", "101"},
		{"WEBHOOK_RETRY_BASE", "0s"}, {"WEBHOOK_RETRY_BASE", "invalid"},
		{"WEBHOOK_POLL_INTERVAL", "0s"}, {"WEBHOOK_REQUEST_TIMEOUT", "0s"},
	} {
		t.Run(values[0]+"="+values[1], func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv(values[0], values[1])
			if _, err := Load(); err == nil {
				t.Fatal("Load() accepted an invalid webhook policy")
			}
		})
	}
	t.Run("max below base", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("WEBHOOK_RETRY_BASE", "2s")
		t.Setenv("WEBHOOK_RETRY_MAX", "1s")
		if _, err := Load(); err == nil {
			t.Fatal("Load() accepted max backoff below initial backoff")
		}
	})
}

func TestLoadConfiguresSilentTenantDetection(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SilentTenantHours != 24 || cfg.SilentTenantParseFailurePercent != 20 || cfg.SilentTenantPollInterval != 5*time.Minute {
		t.Fatalf("silent tenant defaults = %+v", cfg)
	}
	t.Setenv("SILENT_TENANT_HOURS", "48")
	t.Setenv("SILENT_TENANT_PARSE_FAILURE_PERCENT", "12.5")
	t.Setenv("SILENT_TENANT_POLL_INTERVAL", "30s")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SilentTenantHours != 48 || cfg.SilentTenantParseFailurePercent != 12.5 || cfg.SilentTenantPollInterval != 30*time.Second {
		t.Fatalf("configured silent tenant policy = %+v", cfg)
	}
}

func TestLoadRejectsInvalidSilentTenantConfiguration(t *testing.T) {
	for _, values := range [][2]string{
		{"SILENT_TENANT_HOURS", "0"}, {"SILENT_TENANT_HOURS", "8761"}, {"SILENT_TENANT_HOURS", "invalid"},
		{"SILENT_TENANT_PARSE_FAILURE_PERCENT", "0"}, {"SILENT_TENANT_PARSE_FAILURE_PERCENT", "101"},
		{"SILENT_TENANT_PARSE_FAILURE_PERCENT", "NaN"}, {"SILENT_TENANT_PARSE_FAILURE_PERCENT", "invalid"},
		{"SILENT_TENANT_POLL_INTERVAL", "0s"}, {"SILENT_TENANT_POLL_INTERVAL", "invalid"},
	} {
		t.Run(values[0]+"="+values[1], func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv(values[0], values[1])
			if _, err := Load(); err == nil {
				t.Fatal("Load() accepted invalid silent tenant configuration")
			}
		})
	}
}

func TestLoadConfiguresRawMailEncryptionAndRetention(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if string(cfg.RawMailKey) != strings.Repeat("k", 32) || cfg.RawMailKeyVersion != "v1" || cfg.RetentionPollInterval != time.Hour {
		t.Fatalf("raw mail defaults = key length %d, version %q, poll %s", len(cfg.RawMailKey), cfg.RawMailKeyVersion, cfg.RetentionPollInterval)
	}

	oldKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("o", 32)))
	t.Setenv("RAW_MAIL_KEY_VERSION", "v2")
	t.Setenv("RAW_MAIL_PREVIOUS_KEYS", `{"v1":"`+oldKey+`"}`)
	t.Setenv("RETENTION_POLL_INTERVAL", "15m")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("configured Load() error = %v", err)
	}
	if cfg.RawMailKeyVersion != "v2" || string(cfg.RawMailPreviousKeys["v1"]) != strings.Repeat("o", 32) || cfg.RetentionPollInterval != 15*time.Minute {
		t.Fatalf("configured raw mail policy = version %q, previous versions %d, poll %s", cfg.RawMailKeyVersion, len(cfg.RawMailPreviousKeys), cfg.RetentionPollInterval)
	}
}

func TestLoadRejectsInvalidRawMailConfiguration(t *testing.T) {
	for _, value := range []string{"", strings.Repeat("k", 31), strings.Repeat("k", 33)} {
		t.Run("key-length-"+string(rune('a'+len(value))), func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("RAW_MAIL_KEY", value)
			if _, err := Load(); err == nil {
				t.Fatal("Load() accepted a raw-mail key that is not exactly 32 bytes")
			}
		})
	}
	for name, value := range map[string]string{
		"malformed JSON":        `not-json`,
		"invalid base64":        `{"v1":"%%%"}`,
		"wrong previous length": `{"v1":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}`,
		"active duplicated":     `{"v1":"` + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("o", 32))) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("RAW_MAIL_PREVIOUS_KEYS", value)
			if _, err := Load(); err == nil {
				t.Fatal("Load() accepted invalid previous raw-mail keys")
			}
		})
	}
	t.Run("poll interval", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("RETENTION_POLL_INTERVAL", "0s")
		if _, err := Load(); err == nil {
			t.Fatal("Load() accepted a non-positive retention poll interval")
		}
	})
}

func TestLoadRequiresDatabaseURL(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("DATABASE_URL", "")

	if _, err := Load(); err == nil {
		t.Fatal("Load() succeeded without DATABASE_URL")
	}
}

func TestLoadRequiresMigrationDatabaseURL(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("MIGRATION_DATABASE_URL", "")

	if _, err := Load(); err == nil {
		t.Fatal("Load() succeeded without MIGRATION_DATABASE_URL")
	}
}

func TestLoadRequiresStrongAdminToken(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("ADMIN_TOKEN", "too-short")

	if _, err := Load(); err == nil {
		t.Fatal("Load() succeeded with a short ADMIN_TOKEN")
	}
}

func TestLoadRequiresPublicTokenKey(t *testing.T) {
	for _, value := range []string{"", strings.Repeat("p", 31), strings.Repeat("p", 33)} {
		t.Run("len-"+string(rune('0'+len(value)%10)), func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("PUBLIC_TOKEN_KEY", value)
			if _, err := Load(); err == nil {
				t.Fatal("Load() accepted invalid PUBLIC_TOKEN_KEY")
			}
		})
	}
}

func TestLoadReadsPublicTokenKey(t *testing.T) {
	setRequiredEnv(t)
	want := strings.Repeat("x", 32)
	t.Setenv("PUBLIC_TOKEN_KEY", want)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if string(cfg.PublicTokenKey) != want {
		t.Fatalf("PublicTokenKey = %q", string(cfg.PublicTokenKey))
	}
}

func TestLoadRequiresTelegramWebhookSecretWithBotToken(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("TELEGRAM_BOT_TOKEN", "123:token")
	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted a bot token without a webhook secret")
	}
	t.Setenv("TELEGRAM_WEBHOOK_SECRET", "webhook-secret")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.TelegramBotToken != "123:token" || cfg.TelegramWebhookSecret != "webhook-secret" {
		t.Fatalf("telegram config = %+v", cfg)
	}
}
