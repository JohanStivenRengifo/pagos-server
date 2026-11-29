package config

import (
	"strings"
	"testing"
)

func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://pagos:test@localhost:5432/pagos_test")
	t.Setenv("ADMIN_TOKEN", strings.Repeat("a", 32))
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("SMTP_ADDR", "")
	t.Setenv("SMTP_DOMAIN", "")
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

func TestLoadRequiresDatabaseURL(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("DATABASE_URL", "")

	if _, err := Load(); err == nil {
		t.Fatal("Load() succeeded without DATABASE_URL")
	}
}

func TestLoadRequiresStrongAdminToken(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("ADMIN_TOKEN", "too-short")

	if _, err := Load(); err == nil {
		t.Fatal("Load() succeeded with a short ADMIN_TOKEN")
	}
}
