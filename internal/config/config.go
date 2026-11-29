package config

import (
	"errors"
	"os"
	"strings"
)

type Config struct {
	DatabaseURL string
	AdminToken  string
	HTTPAddr    string
	SMTPAddr    string
	SMTPDomain  string
}

func Load() (Config, error) {
	cfg := Config{
		DatabaseURL: strings.TrimSpace(os.Getenv("DATABASE_URL")),
		AdminToken:  strings.TrimSpace(os.Getenv("ADMIN_TOKEN")),
		HTTPAddr:    envOrDefault("HTTP_ADDR", ":8080"),
		SMTPAddr:    envOrDefault("SMTP_ADDR", ":25"),
		SMTPDomain:  envOrDefault("SMTP_DOMAIN", "in.tudominio.co"),
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	if len(cfg.AdminToken) < 32 {
		return Config{}, errors.New("ADMIN_TOKEN must contain at least 32 bytes")
	}
	return cfg, nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
