package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

func TestValidateRuntimeRoleRejectsApplicationTableOwnership(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	fixture := newRuntimeRoleFixture(t, admin)
	if _, err := fixture.pool.Exec(ctx, `CREATE TABLE outbox_events (id uuid PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}

	repo := &Store{pool: fixture.pool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	err := repo.ValidateRuntimeRole(ctx)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "owns application tables") {
		t.Fatalf("ValidateRuntimeRole() error = %v, want application table ownership rejection", err)
	}
}

func TestValidateRuntimeRoleRejectsInheritedTableOwnerPrivileges(t *testing.T) {
	for _, transitive := range []bool{false, true} {
		name := "direct"
		if transitive {
			name = "transitive"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			admin := openTestPool(t)
			fixture := newRuntimeRoleFixture(t, admin)
			owner := fmt.Sprintf("pagos_table_owner_%d", time.Now().UnixNano())
			quotedOwner := pgx.Identifier{owner}.Sanitize()
			if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedOwner+` NOLOGIN NOSUPERUSER NOBYPASSRLS`); err != nil {
				t.Fatal(err)
			}
			fixture.extraRoles = append(fixture.extraRoles, owner)
			quotedSchema := pgx.Identifier{fixture.schema}.Sanitize()
			if _, err := admin.Exec(ctx, `ALTER SCHEMA `+quotedSchema+` OWNER TO `+quotedOwner); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec(ctx, `CREATE TABLE `+quotedSchema+`.outbox_events (id uuid PRIMARY KEY)`); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec(ctx, `ALTER TABLE `+quotedSchema+`.outbox_events OWNER TO `+quotedOwner); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec(ctx, `GRANT USAGE ON SCHEMA `+quotedSchema+` TO `+pgx.Identifier{fixture.role}.Sanitize()); err != nil {
				t.Fatal(err)
			}

			if transitive {
				group := fmt.Sprintf("pagos_owner_group_%d", time.Now().UnixNano())
				quotedGroup := pgx.Identifier{group}.Sanitize()
				if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedGroup+` NOLOGIN INHERIT NOSUPERUSER NOBYPASSRLS`); err != nil {
					t.Fatal(err)
				}
				fixture.extraRoles = append(fixture.extraRoles, group)
				if _, err := admin.Exec(ctx, `GRANT `+quotedOwner+` TO `+quotedGroup); err != nil {
					t.Fatal(err)
				}
				if _, err := admin.Exec(ctx, `GRANT `+quotedGroup+` TO `+pgx.Identifier{fixture.role}.Sanitize()); err != nil {
					t.Fatal(err)
				}
			} else if _, err := admin.Exec(ctx, `GRANT `+quotedOwner+` TO `+pgx.Identifier{fixture.role}.Sanitize()); err != nil {
				t.Fatal(err)
			}

			repo := &Store{pool: fixture.pool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
			err := repo.ValidateRuntimeRole(ctx)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "cannot inherit application table owner privileges") {
				t.Fatalf("ValidateRuntimeRole() error = %v, want inherited owner privilege rejection", err)
			}
		})
	}
}

func TestValidateRuntimeRoleRejectsRoleOrDatabaseCreationEscalation(t *testing.T) {
	for _, attribute := range []string{"CREATEROLE", "CREATEDB"} {
		t.Run(attribute, func(t *testing.T) {
			ctx := context.Background()
			admin := openTestPool(t)
			role := fmt.Sprintf("pagos_escalation_runtime_%d", time.Now().UnixNano())
			password := role + "_password"
			quotedRole := pgx.Identifier{role}.Sanitize()
			if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+quotedRole) })
			privileged := fmt.Sprintf("pagos_escalation_%s_%d", strings.ToLower(attribute), time.Now().UnixNano())
			quotedPrivileged := pgx.Identifier{privileged}.Sanitize()
			if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedPrivileged+` NOLOGIN `+attribute); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = admin.Exec(context.Background(), `REVOKE `+quotedPrivileged+` FROM `+quotedRole)
				_, _ = admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+quotedPrivileged)
			})
			if _, err := admin.Exec(ctx, `GRANT `+quotedPrivileged+` TO `+quotedRole); err != nil {
				t.Fatal(err)
			}
			pool := connectLoginRolePool(t, role, password)
			repo := &Store{pool: pool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
			err := repo.ValidateRuntimeRole(ctx)
			if err == nil || !strings.Contains(strings.ToUpper(err.Error()), "CANNOT INHERIT "+attribute) {
				t.Fatalf("ValidateRuntimeRole() error = %v, want inherited %s rejection", err, attribute)
			}
		})
	}
}

func TestProductionStartupMigratesWithOwnerAndServesWithRestrictedRuntime(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	suffix := time.Now().UnixNano()
	owner := fmt.Sprintf("pagos_migration_owner_%d", suffix)
	runtime := fmt.Sprintf("pagos_runtime_%d", suffix)
	password := owner + "_password"
	quotedOwner := pgx.Identifier{owner}.Sanitize()
	quotedRuntime := pgx.Identifier{runtime}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedOwner+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRuntime+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT`); err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("runtime_split_%d", suffix)
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema+` AUTHORIZATION `+quotedOwner); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
		_, _ = admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+quotedRuntime)
		_, _ = admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+quotedOwner)
	})
	ownerURL, err := runtimeRoleDatabaseURL(owner, password, schema)
	if err != nil {
		t.Fatal(err)
	}
	runtimeURL, err := runtimeRoleDatabaseURL(runtime, password, schema)
	if err != nil {
		t.Fatal(err)
	}

	cipher := testStoreCipher(t)
	if err := MigrateAndBackfill(ctx, ownerURL, cipher, testPublicTokenKey(t)); err != nil {
		t.Fatalf("MigrateAndBackfill() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT USAGE ON SCHEMA `+quotedSchema+` TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON `+quotedSchema+`.tenants, `+quotedSchema+`.tenant_accounts, `+quotedSchema+`.payment_intents, `+quotedSchema+`.inbound_messages, `+quotedSchema+`.gmail_confirmations, `+quotedSchema+`.outbox_events, `+quotedSchema+`.users, `+quotedSchema+`.memberships, `+quotedSchema+`.api_keys, `+quotedSchema+`.inbound_addresses, `+quotedSchema+`.account_verification_challenges, `+quotedSchema+`.webhook_endpoints, `+quotedSchema+`.webhook_deliveries, `+quotedSchema+`.tenant_silent_state, `+quotedSchema+`.tenant_api_rate_windows, `+quotedSchema+`.verification_requests, `+quotedSchema+`.receipt_hashes, `+quotedSchema+`.payment_intent_public_tokens, `+quotedSchema+`.otp_challenges, `+quotedSchema+`.person_sessions, `+quotedSchema+`.mail_outbox, `+quotedSchema+`.onboarding_wizard, `+quotedSchema+`.tenant_branding, `+quotedSchema+`.team_invitations, `+quotedSchema+`.notification_preferences, `+quotedSchema+`.notifications, `+quotedSchema+`.telegram_links, `+quotedSchema+`.telegram_link_tokens, `+quotedSchema+`.telegram_outbox, `+quotedSchema+`.notification_rate_windows, `+quotedSchema+`.tenant_notification_settings, `+quotedSchema+`.notification_events TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT DELETE ON `+quotedSchema+`.memberships TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT DELETE ON `+quotedSchema+`.tenant_branding TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	// Moving or disconnecting a Telegram chat deletes the link row; a new link
	// token deletes the person's previous unused tokens.
	if _, err := admin.Exec(ctx, `GRANT DELETE ON `+quotedSchema+`.telegram_links TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT DELETE ON `+quotedSchema+`.telegram_link_tokens TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT ON `+quotedSchema+`.audit_log TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON `+quotedSchema+`.risk_policies TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT ON `+quotedSchema+`.risk_assessments, `+quotedSchema+`.payment_reconciliations TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT ON `+quotedSchema+`.fraud_signal_network_config TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON `+quotedSchema+`.fraud_signal_consents, `+quotedSchema+`.fraud_signal_reports TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+quotedSchema+`.fraud_signal_threshold(text, bytea) TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+quotedSchema+`.ensure_public_payment_token(uuid, bytea, timestamptz) TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+quotedSchema+`.revoke_public_payment_token(uuid, bytea, timestamptz) TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+quotedSchema+`.resolve_public_payment(bytea) TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT ON `+quotedSchema+`.retention_plans TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, UPDATE ON `+quotedSchema+`.silent_tenant_metrics TO `+quotedRuntime); err != nil {
		t.Fatal(err)
	}

	repo, err := NewRuntime(ctx, runtimeURL, cipher, testPublicTokenKey(t))
	if err != nil {
		t.Fatalf("NewRuntime() error = %v", err)
	}
	defer repo.Close()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "split-runtime@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("runtime DML with non-owner role: %v", err)
	}
	// Onboarding saves without a logo DELETE the branding row and touch the
	// wizard, so the runtime role must be able to run that path.
	if _, err := admin.Exec(ctx, `INSERT INTO `+quotedSchema+`.tenant_branding (tenant_id, logo_content_type, logo_data) VALUES ($1, 'image/png', $2)`, tenant.ID, []byte{1, 2, 3}); err != nil {
		t.Fatalf("seed branding: %v", err)
	}
	if _, err := repo.SaveOnboardingBusiness(ctx, tenant.ID, "Runtime Business", domain.DocumentTypeNIT, "900123456", "", nil); err != nil {
		t.Fatalf("runtime onboarding business without logo: %v", err)
	}
	var brandingCount, wizardStep int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM `+quotedSchema+`.tenant_branding WHERE tenant_id=$1`, tenant.ID).Scan(&brandingCount); err != nil || brandingCount != 0 {
		t.Fatalf("branding rows after save without logo = %d, error:%v", brandingCount, err)
	}
	if err := admin.QueryRow(ctx, `SELECT current_step FROM `+quotedSchema+`.onboarding_wizard WHERE tenant_id=$1`, tenant.ID).Scan(&wizardStep); err != nil || wizardStep < 2 {
		t.Fatalf("wizard step after business save = %d, error:%v", wizardStep, err)
	}
	if _, err := repo.GetRiskPolicy(ctx, tenant.ID); err != nil {
		t.Fatalf("runtime risk policy read: %v", err)
	}
	if _, err := repo.UpdateRiskPolicy(ctx, tenant.ID, domain.DefaultRiskPolicy()); err != nil {
		t.Fatalf("runtime risk policy write: %v", err)
	}
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "runtime-risk-order", 100000, time.Hour)
	if err != nil {
		t.Fatalf("runtime payment intent write: %v", err)
	}
	verification, err := repo.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
		PaymentIntentID: intent.ID, AmountCents: intent.ExpectedAmountCents, PayerName: "Juan Garcia", TransferAt: time.Now().UTC(),
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil {
		t.Fatalf("runtime verification and risk assessment write: %v", err)
	}
	if _, err := repo.AcceptFraudSignalTerms(ctx, tenant.ID, "2026-11-30"); err != nil {
		t.Fatalf("runtime fraud signal consent write: %v", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE `+quotedSchema+`.fraud_signal_network_config SET enabled=true, hmac_salt=$1 WHERE singleton`, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ReportFraudSignal(ctx, tenant.ID, domain.FraudSignalReport{
		VerificationRequestID: verification.ID, Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	}); err != nil {
		t.Fatalf("runtime fraud signal report write: %v", err)
	}
	if summary, err := repo.LookupFraudSignal(ctx, tenant.ID, domain.FraudSignalPhone, "+573001234567", time.Now().UTC()); err != nil || summary != nil {
		t.Fatalf("runtime threshold function = %+v, %v, want no cross-tenant summary", summary, err)
	}
	// Team access revocation runs as the runtime role: memberships needs DELETE.
	ownerUser, err := repo.CreateUser(ctx, NewUser{TenantID: tenant.ID, Email: "runtime-owner@example.com", DisplayName: "Owner"})
	if err != nil {
		t.Fatalf("runtime owner user write: %v", err)
	}
	memberUser, err := repo.CreateUser(ctx, NewUser{TenantID: tenant.ID, Email: "runtime-member@example.com", DisplayName: "Member"})
	if err != nil {
		t.Fatalf("runtime member user write: %v", err)
	}
	memberMembership, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenant.ID, UserID: memberUser.ID, Role: domain.RoleViewer})
	if err != nil {
		t.Fatalf("runtime member membership write: %v", err)
	}
	if err := repo.RevokeMembership(ctx, tenant.ID, memberMembership.ID, domain.RoleOwner, ownerUser.ID); err != nil {
		t.Fatalf("runtime membership revoke: %v", err)
	}
	// Notification center: preferences, panel rows, Telegram link and outbox,
	// rate windows and the daily-summary settings all run as the runtime role.
	if err := repo.EnsureNotificationPreferences(ctx, tenant.ID, ownerUser.ID, domain.DefaultNotificationPreferences(domain.RoleOwner)); err != nil {
		t.Fatalf("runtime notification preferences: %v", err)
	}
	if err := repo.SaveNotificationPreferences(ctx, tenant.ID, ownerUser.ID, []domain.NotificationPreference{{
		Event: domain.NotificationEventDailySummary, Channel: domain.NotificationChannelEmail, Enabled: false,
	}}); err != nil {
		t.Fatalf("runtime save notification preferences: %v", err)
	}
	if _, err := repo.ListNotificationPreferences(ctx, tenant.ID, ownerUser.ID); err != nil {
		t.Fatalf("runtime list notification preferences: %v", err)
	}
	notification, _, err := repo.CreateNotification(ctx, domain.Notification{
		TenantID: tenant.ID, UserID: ownerUser.ID, Event: domain.NotificationEventPaymentConfirmed,
		Channel: domain.NotificationChannelTelegram, DedupeKey: "runtime-notify", Title: "Pago", Body: "Pago confirmado", CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("runtime create notification: %v", err)
	}
	if err := repo.EnqueueTelegramNotification(ctx, tenant.ID, notification.ID, 1234, "Pago confirmado", time.Now().UTC()); err != nil {
		t.Fatalf("runtime enqueue telegram: %v", err)
	}
	if _, _, err := repo.CreateNotificationWithDelivery(ctx, domain.Notification{
		TenantID: tenant.ID, UserID: ownerUser.ID, Event: domain.NotificationEventDailySummary,
		Channel: domain.NotificationChannelEmail, DedupeKey: "runtime-atomic", Title: "Resumen", Body: "Resumen diario", CreatedAt: time.Now().UTC(),
	}, &domain.NotificationDelivery{Mail: &domain.MailOutboxMessage{TenantID: tenant.ID, ToEmail: "owner@example.com", Subject: "Resumen", BodyText: "Resumen diario"}}); err != nil {
		t.Fatalf("runtime create notification with mail delivery: %v", err)
	}
	claims, err := repo.ClaimPendingTelegram(ctx, time.Now().UTC(), time.Minute, 10)
	if err != nil || len(claims) != 1 {
		t.Fatalf("runtime claim telegram = %d, %v", len(claims), err)
	}
	if err := repo.MarkTelegramSent(ctx, claims[0].ID, time.Now().UTC()); err != nil {
		t.Fatalf("runtime mark telegram sent: %v", err)
	}
	if allowed, err := repo.ReserveNotificationRateSlot(ctx, fmt.Sprintf("runtime:%d", time.Now().UnixNano()), 1, time.Second, time.Now().UTC()); err != nil || !allowed {
		t.Fatalf("runtime reserve notification slot = %t, %v", allowed, err)
	}
	if _, err := repo.NotificationSettings(ctx, tenant.ID); err != nil {
		t.Fatalf("runtime notification settings: %v", err)
	}
	if err := repo.SaveDailySummaryHour(ctx, tenant.ID, 9); err != nil {
		t.Fatalf("runtime save summary hour: %v", err)
	}
	if _, err := repo.DailySummaryStats(ctx, tenant.ID, time.Now().UTC().Add(-24*time.Hour), time.Now().UTC()); err != nil {
		t.Fatalf("runtime daily summary stats: %v", err)
	}
	linkHash := sha256.Sum256([]byte("runtime-telegram-token"))
	if err := repo.CreateTelegramLinkToken(ctx, ownerUser.ID, tenant.ID, linkHash, time.Now().UTC(), domain.TelegramLinkTokenTTL); err != nil {
		t.Fatalf("runtime create telegram token: %v", err)
	}
	if _, found, err := repo.ConsumeTelegramLinkToken(ctx, linkHash, time.Now().UTC()); err != nil || !found {
		t.Fatalf("runtime consume telegram token found=%t error=%v", found, err)
	}
	if err := repo.UpsertTelegramLink(ctx, ownerUser.ID, tenant.ID, 1234, time.Now().UTC()); err != nil {
		t.Fatalf("runtime upsert telegram link: %v", err)
	}
	if _, found, err := repo.TelegramLinkByUser(ctx, ownerUser.ID); err != nil || !found {
		t.Fatalf("runtime telegram link found=%t error=%v", found, err)
	}
	if err := repo.DeleteTelegramLink(ctx, ownerUser.ID); err != nil {
		t.Fatalf("runtime delete telegram link: %v", err)
	}
	if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
		return enqueueNotificationEventTx(ctx, tx, tenant.ID, domain.NotificationEventReviewRequired,
			"runtime-review", "Cobro requiere revisión", "Un cobro entró a la bandeja de revisión.", "/review")
	}); err != nil {
		t.Fatalf("runtime enqueue notification event: %v", err)
	}
	events, err := repo.ClaimPendingNotificationEvents(ctx, time.Now().UTC().Add(time.Minute), time.Minute, 10)
	if err != nil || len(events) == 0 {
		t.Fatalf("runtime claim notification events = %d, %v", len(events), err)
	}
	if err := repo.MarkNotificationEventProcessed(ctx, events[0].ID, time.Now().UTC()); err != nil {
		t.Fatalf("runtime mark notification event processed: %v", err)
	}

	_, err = repo.pool.Exec(ctx, `SELECT count(*) FROM schema_migrations`)
	assertRuntimePermissionDenied(t, err)
	_, err = repo.pool.Exec(ctx, `ALTER TABLE outbox_events NO FORCE ROW LEVEL SECURITY`)
	assertRuntimePermissionDenied(t, err)
	_, err = repo.pool.Exec(ctx, `ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update`)
	assertRuntimePermissionDenied(t, err)
	_, err = repo.pool.Exec(ctx, `ALTER TABLE audit_log DISABLE TRIGGER USER`)
	assertRuntimePermissionDenied(t, err)
	_, err = repo.pool.Exec(ctx, `UPDATE fraud_signal_network_config SET enabled=false WHERE singleton`)
	assertRuntimePermissionDenied(t, err)

	var forced bool
	if err := admin.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid=$1::regclass`, quotedSchema+".outbox_events").Scan(&forced); err != nil || !forced {
		t.Fatalf("outbox FORCE RLS after runtime DDL attempts = %t, error:%v", forced, err)
	}
	var triggerEnabled bool
	if err := admin.QueryRow(ctx, `SELECT tgenabled <> 'D' FROM pg_trigger WHERE tgrelid=$1::regclass AND tgname='audit_log_no_update'`, quotedSchema+".audit_log").Scan(&triggerEnabled); err != nil || !triggerEnabled {
		t.Fatalf("audit trigger enabled after runtime DDL attempt = %t, error:%v", triggerEnabled, err)
	}
	if _, err := NewRuntime(ctx, ownerURL, cipher, testPublicTokenKey(t)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "owns application tables") {
		t.Fatalf("NewRuntime() with migration owner error = %v, want table owner rejection", err)
	}
}

func assertRuntimePermissionDenied(t *testing.T, err error) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("runtime statement error = %v, want permission denied SQLSTATE 42501", err)
	}
}

type runtimeRoleFixture struct {
	role       string
	schema     string
	pool       *pgxpool.Pool
	extraRoles []string
}

func newRuntimeRoleFixture(t *testing.T, admin *pgxpool.Pool) *runtimeRoleFixture {
	t.Helper()
	ctx := context.Background()
	role := fmt.Sprintf("pagos_runtime_validation_%d", time.Now().UnixNano())
	password := role + "_password"
	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT`); err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("runtime_validation_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema+` AUTHORIZATION `+quotedRole); err != nil {
		t.Fatal(err)
	}
	var fixture *runtimeRoleFixture
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
		_, _ = admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+quotedRole)
		if fixture != nil {
			for i := len(fixture.extraRoles) - 1; i >= 0; i-- {
				_, _ = admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+pgx.Identifier{fixture.extraRoles[i]}.Sanitize())
			}
		}
	})
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 1
	cfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	fixture = &runtimeRoleFixture{role: role, schema: schema, pool: pool}
	return fixture
}

func runtimeRoleDatabaseURL(role, password, schema string) (string, error) {
	parsed, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		return "", err
	}
	parsed.User = url.UserPassword(role, password)
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}
