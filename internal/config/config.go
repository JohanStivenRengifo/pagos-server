package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	DatabaseURL          string
	AdminToken           string
	HTTPAddr             string
	SMTPAddr             string
	SMTPDomain           string
	VerificationMinCents int64
	VerificationMaxCents int64
}

func Load() (Config, error) {
	cfg := Config{
		DatabaseURL:          strings.TrimSpace(os.Getenv("DATABASE_URL")),
		AdminToken:           strings.TrimSpace(os.Getenv("ADMIN_TOKEN")),
		HTTPAddr:             envOrDefault("HTTP_ADDR", ":8080"),
		SMTPAddr:             envOrDefault("SMTP_ADDR", ":25"),
		SMTPDomain:           envOrDefault("SMTP_DOMAIN", "in.tudominio.co"),
		VerificationMinCents: 100,
		VerificationMaxCents: 9999,
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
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

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
