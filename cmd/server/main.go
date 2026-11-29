package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/emersion/go-smtp"
	"pagos/internal/config"
	"pagos/internal/httpapi"
	"pagos/internal/inbound"
	"pagos/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, cfg config.Config) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	repo, err := store.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer repo.Close()
	if err := repo.ValidateRuntimeRole(ctx); err != nil {
		return err
	}

	service := inbound.NewServiceWithResolver(repo)
	smtpServer := smtp.NewServer(inbound.NewBackendWithContext(ctx, tenantResolver{repo: repo}, service))
	smtpServer.Addr = cfg.SMTPAddr
	smtpServer.Domain = cfg.SMTPDomain
	smtpServer.MaxMessageBytes = 1 << 20
	smtpServer.MaxRecipients = 1
	smtpServer.ReadTimeout = 30 * time.Second
	smtpServer.WriteTimeout = 30 * time.Second
	smtpServer.ErrorLog = log.Default()

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           httpapi.NewWithVerificationRange(repo, cfg.AdminToken, cfg.VerificationMinCents, cfg.VerificationMaxCents, service.Metrics()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() { errCh <- httpServer.ListenAndServe() }()
	go func() { errCh <- smtpServer.ListenAndServe() }()

	select {
	case <-ctx.Done():
		shutdown(context.Background(), httpServer, smtpServer)
		return ctx.Err()
	case err := <-errCh:
		shutdown(context.Background(), httpServer, smtpServer)
		return err
	}
}

type tenantResolver struct{ repo *store.Store }

func (r tenantResolver) ByInboundAddress(ctx context.Context, address string) (store.Tenant, bool, error) {
	return r.repo.TenantByInboundAddress(ctx, address)
}

func shutdown(ctx context.Context, httpServer *http.Server, smtpServer *smtp.Server) {
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	_ = smtpServer.Shutdown(shutdownCtx)
}
