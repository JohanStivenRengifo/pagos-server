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
	t.Setenv("VERIFICATION_MIN_CENTS", "")
	t.Setenv("VERIFICATION_MAX_CENTS", "")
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
