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
	"pagos/internal/domain"
	"pagos/internal/httpapi"
	"pagos/internal/inbound"
	mailpkg "pagos/internal/mail"
	"pagos/internal/retention"
	"pagos/internal/silent"
	"pagos/internal/store"
	webhookworker "pagos/internal/webhook"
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
	keys := make(map[string][]byte, len(cfg.RawMailPreviousKeys)+1)
	keys[cfg.RawMailKeyVersion] = cfg.RawMailKey
	for version, key := range cfg.RawMailPreviousKeys {
		keys[version] = key
	}
	cipher, err := retention.NewAESGCM(cfg.RawMailKeyVersion, keys)
	if err != nil {
		return err
	}
	if err := store.MigrateAndBackfill(ctx, cfg.MigrationDatabaseURL, cipher, cfg.PublicTokenKey); err != nil {
		return err
	}
	repo, err := store.NewRuntime(ctx, cfg.DatabaseURL, cipher, cfg.PublicTokenKey)
	if err != nil {
		return err
	}
	defer repo.Close()

	errCh := make(chan error, 5)
	worker, err := webhookworker.New(repo, webhookworker.NewHTTPSender(&http.Client{Timeout: cfg.WebhookRequestTimeout}), webhookworker.Config{
		RetryPolicy:  domain.RetryPolicy{MaxAttempts: cfg.WebhookMaxAttempts, InitialBackoff: cfg.WebhookRetryBase, MaxBackoff: cfg.WebhookRetryMax},
		PollInterval: cfg.WebhookPollInterval,
		BatchSize:    50,
		TenantLimit:  100,
		Lease:        2 * time.Minute,
	})
	if err != nil {
		return err
	}
	workerCtx, cancelWorker := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	defer func() {
		cancelWorker()
		if err := waitForWorker(workerDone, 5*time.Second); err != nil {
			log.Printf("webhook worker did not stop gracefully: %v", err)
		}
	}()
	go func() {
		defer close(workerDone)
		if err := worker.Run(workerCtx); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- err
		}
	}()

	detector, err := silent.New(repo, silent.Config{
		Policy: domain.SilentTenantPolicy{
			SilenceHours: cfg.SilentTenantHours, ParseFailurePercent: cfg.SilentTenantParseFailurePercent,
			MinParseAttempts: 20,
		},
		PollInterval: cfg.SilentTenantPollInterval,
		TenantLimit:  100,
	})
	if err != nil {
		cancelWorker()
		return err
	}
	detectorCtx, cancelDetector := context.WithCancel(ctx)
	detectorDone := make(chan struct{})
	defer func() {
		cancelDetector()
		if err := waitForWorker(detectorDone, 5*time.Second); err != nil {
			log.Printf("silent tenant detector did not stop gracefully: %v", err)
		}
	}()
	go func() {
		defer close(detectorDone)
		if err := detector.Run(detectorCtx); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- err
		}
	}()

	retentionJob, err := retention.NewJob(repo, retention.Config{
		PollInterval: cfg.RetentionPollInterval,
		BatchSize:    100,
		TenantLimit:  100,
	})
	if err != nil {
		cancelDetector()
		return err
	}
	retentionCtx, cancelRetention := context.WithCancel(ctx)
	retentionDone := make(chan struct{})
	defer func() {
		cancelRetention()
		if err := waitForWorker(retentionDone, 5*time.Second); err != nil {
			log.Printf("raw-mail retention job did not stop gracefully: %v", err)
		}
	}()
	go func() {
		defer close(retentionDone)
		if err := retentionJob.Run(retentionCtx); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- err
		}
	}()

	service := inbound.NewServiceWithResolver(repo)
	smtpServer := smtp.NewServer(inbound.NewBackendWithContext(ctx, tenantResolver{repo: repo}, service))
	smtpServer.Addr = cfg.SMTPAddr
	smtpServer.Domain = cfg.SMTPDomain
	smtpServer.MaxMessageBytes = 1 << 20
	smtpServer.MaxRecipients = 1
	smtpServer.ReadTimeout = 30 * time.Second
	smtpServer.WriteTimeout = 30 * time.Second
	smtpServer.ErrorLog = log.Default()

	var mailer domain.Mailer
	if cfg.MailSMTPHost != "" && cfg.MailFrom != "" {
		mailer = mailpkg.NewSMTPMailer(mailpkg.SMTPConfig{
			Host:     cfg.MailSMTPHost,
			Port:     cfg.MailSMTPPort,
			Username: cfg.MailSMTPUsername,
			Password: cfg.MailSMTPPassword,
			From:     cfg.MailFrom,
		})
	}
	mailWorker := mailpkg.NewWorker(repo, mailer)
	mailCtx, cancelMail := context.WithCancel(ctx)
	mailDone := make(chan struct{})
	defer func() {
		cancelMail()
		if err := waitForWorker(mailDone, 5*time.Second); err != nil {
			log.Printf("mail worker did not stop gracefully: %v", err)
		}
	}()
	go func() {
		defer close(mailDone)
		if err := mailWorker.Run(mailCtx); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- err
		}
	}()
	httpServer := &http.Server{
		Addr: cfg.HTTPAddr,
		Handler: httpapi.NewWithOperationalMetrics(repo, cfg.AdminToken, cfg.VerificationMinCents,
			cfg.VerificationMaxCents, service.Metrics(), repo, detector.Policy(), mailer,
			time.Duration(cfg.VerificationWindowMinutes)*time.Minute),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() { errCh <- httpServer.ListenAndServe() }()
	go func() { errCh <- smtpServer.ListenAndServe() }()

	select {
	case <-ctx.Done():
		cancelWorker()
		cancelDetector()
		cancelRetention()
		cancelMail()
		shutdown(context.Background(), httpServer, smtpServer)
		return ctx.Err()
	case err := <-errCh:
		cancelWorker()
		cancelDetector()
		cancelRetention()
		cancelMail()
		shutdown(context.Background(), httpServer, smtpServer)
		return err
	}
}

type tenantResolver struct{ repo *store.Store }

func (r tenantResolver) ByInboundAddress(ctx context.Context, address string) (store.Tenant, bool, error) {
	return r.repo.TenantByInboundAddress(ctx, address)
}

func waitForWorker(done <-chan struct{}, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

func shutdown(ctx context.Context, httpServer *http.Server, smtpServer *smtp.Server) {
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	_ = smtpServer.Shutdown(shutdownCtx)
}
