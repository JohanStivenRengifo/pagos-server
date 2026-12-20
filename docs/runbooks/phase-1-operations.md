# Runbook operativo — Fase 1/3

Este runbook acompaña la configuración de `README.md`. Describe identidad,
permisos, valores operativos, interfaz Fase 3 y verificaciones. La rama
`phase-3-interface` incluye la base aceptada de Fase 2.
No sustituye los procedimientos de despliegue, respaldo ni respuesta a incidentes
de la organización.

## Identidad y permisos

Hay tres controles independientes:

- `ADMIN_TOKEN` administra tenants y métricas globales; no es una API key de
  tenant y no pertenece a una membresía.
- El rol PostgreSQL determina qué puede hacer el proceso con la base de datos.
- Una API key de tenant tiene scopes y, opcionalmente, un usuario con membresía.
  El rol de la membresía no amplía los scopes.

### Matriz de API

| Operación | Scope | Rol de membresía |
|---|---|---|
| Crear intents | `intents:write` | Sin requisito adicional |
| Leer intents, mensajes, confirmación Gmail y cuentas | `intents:read` | Sin requisito adicional |
| Gestionar webhooks, eventos y replay | `webhooks:manage` | Sin requisito adicional |
| Crear desafío de cuenta | `admin` | `OWNER`/`ADMIN` si la key está vinculada |
| Gestionar usuarios, membresías, API keys y auditoría | `admin` | `OWNER`/`ADMIN` si la key está vinculada |
| Consentir, reportar, consultar, disputar o retirar señales | `admin` | `OWNER`/`ADMIN` si la key está vinculada |
| Borrar datos de pagador | `admin` | `OWNER`/`ADMIN` si la key está vinculada |
| Rutas `/v1/admin/*` | `ADMIN_TOKEN` | No aplica |

`admin` implica los demás scopes. Una key sin usuario conserva el rol vacío y se
admite para aprovisionamiento bootstrap, pero no debe ser la credencial permanente
de una persona. Para una key de trabajo:

1. Crea el usuario con `POST /v1/users`.
2. Crea su membresía con `POST /v1/memberships`.
3. Crea la key con `POST /v1/api-keys` y `created_by_user_id`.
4. Entrega el secreto una sola vez por un canal seguro y revoca la key bootstrap
   cuando exista una key administrativa vinculada y probada.

La API permite crear, listar, cambiar el rol y revocar membresías
(`POST`/`GET /v1/memberships`, `PATCH`/`DELETE /v1/memberships/{id}`), e invitar por
correo con `POST /v1/invitations` (un solo uso, vence en 72 horas). Solo un `OWNER`
puede asignar o modificar `OWNER`, y el último `OWNER` no puede degradarse ni
eliminarse: la aplicación lo rechaza y un trigger de PostgreSQL lo impide incluso
por SQL directo. Cambiar el rol o revocar el acceso cierra las sesiones de esa
persona en el negocio. La matriz completa de permisos está en
[docs/roles.md](../roles.md). El email es único dentro del tenant y cada usuario
tiene una sola membresía por tenant.

La rotación de API keys mantiene la anterior válida hasta que se revoca. La
revocación surte efecto en la siguiente autenticación. Los listados y la auditoría
nunca devuelven secretos ni hashes de keys.

## Rol PostgreSQL y migraciones

Producción usa dos roles distintos:

- `pagos_migration_owner`: propietario del esquema y de las tablas. Solo lo usa
  el flujo de migración y backfill al arrancar.
- `pagos_runtime`: rol DML sin propiedad de tablas. No puede cambiar RLS,
  desactivar triggers, crear roles o crear bases de datos.

El servidor aplica migraciones y backfill con `MIGRATION_DATABASE_URL`, cierra ese
pool, abre `DATABASE_URL` sin migraciones y valida el rol de ejecución. Si la
validación falla, no abre HTTP ni SMTP. Nunca configures la misma credencial en
las dos variables.

### Crear roles y esquema

Ejecutar como administrador de PostgreSQL, sustituyendo los placeholders por
secretos entregados por el gestor de credenciales. `CREATE DATABASE` se ejecuta
fuera de una transacción.

```sql
CREATE ROLE pagos_migration_owner LOGIN PASSWORD 'replace-migration-secret'
    NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT;
CREATE ROLE pagos_runtime LOGIN PASSWORD 'replace-runtime-secret'
    NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT;

CREATE DATABASE pagos OWNER pagos_migration_owner;
\connect pagos

ALTER SCHEMA public OWNER TO pagos_migration_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
```

No concedas membresías de `pagos_migration_owner` u otros roles privilegiados a
`pagos_runtime`. `NOINHERIT` no basta por sí solo: un miembro todavía puede usar
`SET ROLE`, y la validación rechaza membresías transitivas hacia propietarios de
tablas o roles con `SUPERUSER`, `BYPASSRLS`, `CREATEROLE` o `CREATEDB`.

### Grants DML del rol de ejecución

Después de aplicar las migraciones, el propietario concede exactamente estos
privilegios. En una base nueva, arranca el servicio detrás del firewall o en modo
de mantenimiento, aplica los grants y solo entonces habilita el tráfico. En una
actualización, applícalos antes de reiniciar los writers.

```sql
GRANT USAGE ON SCHEMA public TO pagos_runtime;

GRANT SELECT, INSERT, UPDATE ON
    tenants,
    tenant_accounts,
    payment_intents,
    payment_intent_public_tokens,
    inbound_messages,
    gmail_confirmations,
    outbox_events,
    users,
    memberships,
    api_keys,
    inbound_addresses,
    account_verification_challenges,
    webhook_endpoints,
    webhook_deliveries,
    tenant_silent_state,
    tenant_api_rate_windows,
    otp_challenges,
    person_sessions,
    mail_outbox,
    onboarding_wizard,
    tenant_branding,
    team_invitations,
    notification_preferences,
    notifications,
    telegram_links,
    telegram_link_tokens,
    telegram_outbox,
    notification_rate_windows,
    tenant_notification_settings,
    notification_events
TO pagos_runtime;

-- Revoking team access deletes the membership row; DELETE is needed only here.
GRANT DELETE ON memberships TO pagos_runtime;
-- Saving onboarding without a logo deletes the previous branding row.
GRANT DELETE ON tenant_branding TO pagos_runtime;
-- Moving a chat to another person or disconnecting Telegram deletes the link.
GRANT DELETE ON telegram_links TO pagos_runtime;
-- A new Telegram link token replaces the person's previous unused tokens.
GRANT DELETE ON telegram_link_tokens TO pagos_runtime;

GRANT SELECT, INSERT ON verification_requests, receipt_hashes TO pagos_runtime;
GRANT SELECT, INSERT, UPDATE ON risk_policies TO pagos_runtime;
GRANT SELECT, INSERT ON risk_assessments, payment_reconciliations TO pagos_runtime;
GRANT SELECT ON fraud_signal_network_config TO pagos_runtime;
GRANT SELECT, INSERT, UPDATE ON fraud_signal_consents, fraud_signal_reports TO pagos_runtime;
GRANT EXECUTE ON FUNCTION fraud_signal_threshold(text, bytea) TO pagos_runtime;
GRANT EXECUTE ON FUNCTION ensure_public_payment_token(uuid, bytea, timestamptz) TO pagos_runtime;
GRANT EXECUTE ON FUNCTION revoke_public_payment_token(uuid, bytea, timestamptz) TO pagos_runtime;
GRANT EXECUTE ON FUNCTION resolve_public_payment(bytea) TO pagos_runtime;

GRANT SELECT, INSERT ON audit_log TO pagos_runtime;
GRANT SELECT ON retention_plans TO pagos_runtime;
GRANT SELECT, UPDATE ON silent_tenant_metrics TO pagos_runtime;

REVOKE ALL ON schema_migrations FROM pagos_runtime;
REVOKE CREATE ON SCHEMA public FROM pagos_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM pagos_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON payment_reconciliations FROM pagos_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON fraud_signal_network_config FROM pagos_runtime;
REVOKE DELETE, TRUNCATE ON fraud_signal_consents, fraud_signal_reports FROM pagos_runtime;
```

`audit_log` y `payment_reconciliations` permanecen limitados a `SELECT` e
`INSERT`; sus triggers también rechazan mutaciones. El rol de ejecución no es
propietario de las tablas, por lo
que PostgreSQL le niega `ALTER TABLE ... NO FORCE ROW LEVEL SECURITY` y
`ALTER TABLE audit_log DISABLE TRIGGER ...` con SQLSTATE `42501`. Las pruebas de
integración verifican ambos rechazos y que RLS y los triggers siguen habilitados.

`fraud_signal_network_config` es global y el rol de ejecución solo puede leerla.
Las tablas de consentimiento y reportes tienen RLS forzada por tenant. La función
`fraud_signal_threshold` es `SECURITY DEFINER`, tiene `search_path` fijado al
esquema de la migración y devuelve solamente conteo y fechas cuando hay al menos
tres tenants reportantes distintos. El rol de ejecución no puede leer reportes
de otros tenants directamente ni modificar el flag global.

Antes de desplegar, conectado con `pagos_runtime`, comprueba:

```sql
SELECT current_user, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb
FROM pg_roles
WHERE rolname = current_user;

SELECT schemaname, tablename
FROM pg_tables
WHERE tableowner = current_user
  AND schemaname NOT IN ('pg_catalog', 'information_schema')
  AND schemaname NOT LIKE 'pg_toast%'
  AND schemaname NOT LIKE 'pg_temp_%';
```

La primera consulta debe devolver `false` en los cuatro atributos y la segunda no
debe devolver filas. No expongas PostgreSQL públicamente.

Las migraciones se aplican al iniciar y llevan checksum. Nunca edites una
migración ya aplicada: agrega una nueva. Haz respaldo y prueba la actualización en
un entorno dedicado. Al pasar de Phase 0, la migración 013 instala una barrera que
hace fallar las escrituras crudas sin metadatos de cifrado; detén o actualiza
todos los writers antiguos antes de reanudar tráfico.

## Configuración de proceso

`.env.example` contiene la lista completa. La aplicación no carga `.env`
automáticamente; exporta las variables en el supervisor o servicio systemd.

| Variable | Valor por defecto | Restricción / efecto |
|---|---:|---|
| `DATABASE_URL` | Obligatoria | PostgreSQL privado; pool DML de `pagos_runtime`, sin propiedad ni escalación |
| `MIGRATION_DATABASE_URL` | Obligatoria | Pool del propietario para migraciones y backfill; se cierra antes de abrir ejecución |
| `ADMIN_TOKEN` | Obligatorio | Al menos 32 bytes; secreto administrativo global |
| `HTTP_ADDR` | `:8080` | Escucha HTTP; terminar TLS en un proxy inverso |
| `SMTP_ADDR` | `:25` | Puerto entrante sin relay |
| `SMTP_DOMAIN` | `in.tudominio.co` | Dominio del servidor SMTP |
| `VERIFICATION_MIN_CENTS` | `100` | Rango inclusivo, positivo, en centavos |
| `VERIFICATION_MAX_CENTS` | `9999` | Debe ser mayor o igual al mínimo |
| `WEBHOOK_MAX_ATTEMPTS` | `5` | Entre 1 y 100 |
| `WEBHOOK_RETRY_BASE` | `1s` | Positivo |
| `WEBHOOK_RETRY_MAX` | `1m` | Mayor o igual al backoff base |
| `WEBHOOK_POLL_INTERVAL` | `1s` | Positivo |
| `WEBHOOK_REQUEST_TIMEOUT` | `10s` | Positivo |
| `SILENT_TENANT_HOURS` | `24` | Entre 1 y 8760 horas |
| `SILENT_TENANT_PARSE_FAILURE_PERCENT` | `20` | Mayor que 0 y como máximo 100; el incidente exige superarlo |
| `SILENT_TENANT_POLL_INTERVAL` | `5m` | Positivo |
| `RAW_MAIL_KEY` | Obligatoria | Exactamente 32 bytes, sin recortar espacios |
| `RAW_MAIL_KEY_VERSION` | `v1` | 1–64 letras, dígitos, guiones o guiones bajos |
| `RAW_MAIL_PREVIOUS_KEYS` | `{}` | JSON versión → clave anterior en base64 de 32 bytes |
| `RETENTION_POLL_INTERVAL` | `1h` | Positivo |
| `TELEGRAM_BOT_TOKEN` | Vacío | Si se define, exige `TELEGRAM_WEBHOOK_SECRET`; sin token el canal Telegram queda apagado |
| `TELEGRAM_BOT_USERNAME` | Vacío | Sin `@`; habilita el deep link "Conectar Telegram" |
| `TELEGRAM_WEBHOOK_SECRET` | Vacío | Se compara en tiempo constante contra `X-Telegram-Bot-Api-Secret-Token` |
| `TELEGRAM_API_BASE_URL` | `https://api.telegram.org` | Solo se cambia para pruebas con un servidor falso |
| `PANEL_BASE_URL` | Vacío | Origen absoluto del panel (`https://panel.tudominio.co`) para los enlaces en Telegram y correo; vacío deja los mensajes sin enlace |

Valores fijos que no se configuran por entorno:

- Desafío de verificación de cuenta: 15 minutos; un desafío activo por cuenta.
- Detector de silencio: mínimo 20 intentos de parseo en la ventana.
- Webhook: lotes de 50 entregas, 100 tenants por ciclo y lease de 2 minutos.
- Retención: lotes de 100 mensajes y 100 tenants por ciclo.
- SMTP: máximo 1 MiB por mensaje y 64 MiB de evidencia en revisión por tenant.
- Señales de fraude: flag global apagado, umbral de 3 tenants distintos y expiración de 180 días.

Entrega `RAW_MAIL_KEY`, `ADMIN_TOKEN`, API keys y secretos HMAC desde un gestor de
secretos. No los registres en logs ni los incluyas en tickets. Conserva las
versiones anteriores de cifrado hasta que todo el ciphertext pendiente se haya
rotado; los backups deben aplicar la misma retención que la base activa.

## Bot de Telegram y notificaciones

1. Crea el bot con **@BotFather** (`/newbot`), elige el nombre visible y guarda el
   token solo en el gestor de secretos. El token va en `TELEGRAM_BOT_TOKEN`; el
   usuario del bot (sin `@`) en `TELEGRAM_BOT_USERNAME`.
2. Genera un secreto aleatorio de al menos 32 bytes para
   `TELEGRAM_WEBHOOK_SECRET`. Telegram lo reenvía en
   `X-Telegram-Bot-Api-Secret-Token`; el servidor lo compara en tiempo constante y
   rechaza con `401` antes de procesar el update.
3. Registra el webhook apuntando al panel:

   ```sh
   curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/setWebhook" \
     -H "Content-Type: application/json" \
     -d '{"url":"https://panel.tudominio.co/webhooks/telegram","secret_token":"<TELEGRAM_WEBHOOK_SECRET>","allowed_updates":["message"]}'
   ```

4. Rotación: revoca el token en BotFather (`/revoke`), actualiza
   `TELEGRAM_BOT_TOKEN`, vuelve a ejecutar `setWebhook` con el nuevo token y el
   mismo secreto, y reinicia el servicio. Cambiar el secreto exige ambos lados a la
   vez; mientras no coincidan, Telegram recibe `401` y reintenta.
5. Límites: el worker respeta unos 30 mensajes por segundo globales y 1 por chat,
   con ventanas fijas persistidas en `notification_rate_windows`. Un `429` de
   Telegram respeta `retry_after` y los errores permanentes van a
   `DEAD_LETTER`.
6. Vinculación: el panel genera un token de un solo uso, válido 15 minutos y
   guardado solo como hash SHA-256. El bot lo consume con `/start <token>` y
   asocia el `chat_id` a la persona.
7. Resumen diario: un worker revisa cada minuto; si la hora configurada del
   negocio (America/Bogota) ya pasó, envía el resumen una vez por fecha. La
   deduplicación vive en `notifications (evento, persona, canal, dedupe_key)`.

## Configuración por tenant

`POST /v1/admin/tenants` acepta estos valores iniciales:

| Campo | Default | Rango / significado |
|---|---:|---|
| `intent_ttl_seconds` | `1800` | 1 segundo a 7 días; `0` usa el default |
| `grace_window_seconds` | `3600` | 0 a 30 días; `0` desactiva la gracia |
| `email_provider` | `GMAIL` | `GMAIL`, `OUTLOOK` o `OTHER` |
| `account_suffix` | Obligatorio | Últimos cuatro dígitos; no sustituyen la llave |
| `account_key` | Obligatorio | Llave Bancolombia normalizada |

Al crear el tenant se usan `plan=FREE`, `api_rate_limit=60`,
`api_rate_window_seconds=60` y `raw_retention_seconds=2592000`. El plan determina
la retención parseada: 30/90/365 días para `FREE`/`PRO`/`ENTERPRISE`. La cuota API
admite de 1 a 1.000.000 solicitudes por ventana de 1 a 86400 segundos; la retención
cruda admite de 1 segundo a 10 años.

`PATCH /v1/admin/tenants/{id}` cambia estado, plan, cuota API y retención cruda.
La rotación de dirección entrante acepta un overlap de 0 a 86400 segundos; sin
overlap, la dirección anterior deja de resolver inmediatamente.

La cuota API usa ventanas fijas persistidas en PostgreSQL y compartidas entre
instancias. Cuenta toda solicitud autenticada y autorizada, incluidas las que
terminan en `429`; no consume cuota un `401`, un `403` de lifecycle/scope/rol ni
las rutas con `ADMIN_TOKEN`. Un fallo de la base que impide contar produce `503`.
Los clientes deben leer `RateLimit-Limit`, `RateLimit-Remaining` y
`RateLimit-Reset` y aplicar reintento con jitter.

## Red de señales: activación y retiro

La migración 017 crea la red con `enabled=false`, sin sal y términos de borrador
`2026-11-30`. No la actives en producción hasta registrar la aprobación de
abogacía exigida en [docs/legal.md](../legal.md).

El propietario de la base debe provisionar una sal criptográfica de 32 bytes desde
el gestor de secretos y habilitar el flag en una ventana controlada. El siguiente
SQL es un esquema con un placeholder, no un secreto válido:

```sql
UPDATE fraud_signal_network_config
SET hmac_salt = decode('REPLACE_WITH_64_HEX_CHARS_FROM_SECRET_MANAGER', 'hex'),
    enabled = true,
    updated_at = now()
WHERE singleton;
```

No pegues la sal en logs, tickets ni historial de shell. Para desactivar la red
inmediatamente:

```sql
UPDATE fraud_signal_network_config SET enabled=false, updated_at=now()
WHERE singleton;
```

Los tenants aceptan términos mediante `PUT /v1/fraud-signals/consent` y los
retiran mediante `DELETE /v1/fraud-signals/consent`. Al cambiar `terms_version`,
los consentimientos anteriores dejan de ser válidos. Una rotación de sal invalida
todos los HMAC existentes: coordina antes retiro, purga y nuevo reporteo. Los
reportes vencen a los 180 días; disputa y retiro dejan de contribuir al umbral de
tres tenants y quedan auditados.

## Onboarding y operación

1. Crea el tenant y guarda la dirección entrante y la API key bootstrap; ambas se
   muestran una sola vez.
2. Configura Gmail, recibe el `Gmail Forwarding Confirmation` y obtén el código en
   `GET /v1/gmail-confirmation`. El código caduca a los 15 minutos.
3. Crea el filtro bancario y solicita un desafío en
   `POST /v1/accounts/{id}/verification-challenge`.
4. Recibe una transferencia A1 auténtica por el monto exacto. La cuenta pasa a
   `verified` sin confirmar intents; una cuenta sin verificar nunca concilia.
5. Crea el intent y entrega su monto exacto al pagador. La conciliación y el
   evento `payment_intent.matched` se escriben en la misma transacción.

Estados del tenant:

- `ACTIVE`: API, SMTP y worker de webhooks operativos.
- `SUSPENDED`: API devuelve `403`; SMTP registra `TENANT_SUSPENDED`; los eventos
  pendientes quedan ocultos y el worker no los reclama hasta reactivar.
- `DELETED`: terminal; la dirección entrante deja de resolver.

Supervisión y respuesta:

- Revisa `GET /v1/admin/mail-metrics` para autenticación/parseo y dominios DKIM.
- Revisa `GET /v1/admin/silent-tenants` para incidentes y contadores persistidos.
- Revisa `GET /v1/webhook-events?status=DEAD_LETTER` con una key
  `webhooks:manage`; usa replay solo después de corregir el receptor.
- Ante `429`, revisa la cuota del tenant. Ante `503`, revisa PostgreSQL y los
  privilegios de `tenant_api_rate_windows` antes de aumentar límites.
- El sender de webhooks bloquea loopback, redes privadas, CGNAT, metadatos de
  nube y redirects. No existe excepción de producción para alcanzar un receptor
  interno; publica el receptor en una dirección permitida.

El job de retención procesa un lote por tenant en cada ciclo. Un backlog grande
necesita varios ciclos; ajusta el intervalo y vigila la edad del crudo pendiente.
La purga conserva importes, estados, hashes, referencias, pseudónimos y auditoría.

## Interfaz Fase 3

La interfaz server-rendered usa `html/template` + `embed` y no requiere build
frontend. Todas las respuestas UI incluyen CSP estricta (`script-src 'self'`,
solo JS propio sin build), `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: same-origin` y
`Cache-Control: no-store`.

### Sesiones y CSRF

- Login crea sesión en cookie `pagos_session`: `HttpOnly; Secure; SameSite=Lax`.
- Los POST de UI requieren token CSRF válido (`csrf_token`/`_csrf`/`csrf`).
- Logout invalida la sesión del servidor y limpia la cookie.
- Los handlers autenticados de dashboard redirigen a `/login` cuando no hay sesión.

### Pantallas y roles

La matriz de [docs/roles.md](../roles.md) es la fuente única; cada pantalla y acción valida el mismo permiso en servidor y oculta el control en la UI.

- `/intents`: cualquier rol; crear y revocar links requiere `OWNER`/`ADMIN`/`CASHIER`.
- `/verifier`: `OWNER`/`ADMIN`/`CASHIER`.
- `/review`: solo `OWNER`/`ADMIN`; la conciliación manual exige motivo y queda auditada.
- `/onboarding`, `/keys`, `/webhooks`, `/audit`, `/team`: `OWNER`/`ADMIN` (webhooks requiere además `webhooks:manage`).

### Página pública

- `/p/{token}` y aliases `/pay|/payment|/public/{token}` son no autenticados.
- Muestran logo y nombre del negocio (de `tenant_branding`/`tenants`), monto exacto, llave con botón copiar, concepto, vencimiento y estado en vivo.
- No exponen datos de pagador, IDs internos, `tenant_id` ni otros cobros.
- Incluyen `noindex, nofollow` (meta robots y cabecera `X-Robots-Tag`).
- Incluye mensaje explícito: “No envíes pantallazo, el pago se confirma solo”.
- SSE público `/p/{token}/events` emite estado público y termina en `paid`/`expired`.

### Riesgos residuales Fase 3

- Login fallback sin cookie de sesión acepta token CSRF emitido por store hasta expirar.
- SSE público termina ante error transitorio de lectura; el cliente debe reconectar.
- El payload SSE público incluye `expires_at` del intent; la semántica de expiración usa grace.
- Replay idempotente de intent rota el token público e invalida URLs anteriores.
- Cierre total de fase pendiente de revisión whole-phase del controlador.

## Verificación

Requisitos: Go 1.26+, PostgreSQL 18+ y una base de pruebas vacía y dedicada. Las
pruebas crean y eliminan esquemas; nunca las apuntes a producción. `govulncheck`
debe estar instalado en el `PATH`.

```powershell
$env:TEST_DATABASE_URL = 'postgres://pagos:pagos_test_only@127.0.0.1:55432/pagos_test?sslmode=disable'
go test -count=1 ./...
go vet ./...
govulncheck ./...
go build ./...
```

La credencial anterior es exclusiva del entorno de pruebas local. Para la carrera
con detector de razas y cgo, ejecuta Go 1.26 dentro del contenedor. PostgreSQL
debe aceptar conexiones desde el contenedor.

Linux con red del host:

```sh
docker run --rm --network host \
  -e TEST_DATABASE_URL='postgres://pagos:pagos_test_only@127.0.0.1:55432/pagos_test?sslmode=disable' \
  -v "${PWD}:/src" -w /src golang:1.26 \
  sh -c 'CGO_ENABLED=1 go test -race -count=1 ./...'
```

Docker Desktop:

```powershell
docker run --rm `
  -e TEST_DATABASE_URL='postgres://pagos:pagos_test_only@host.docker.internal:55432/pagos_test?sslmode=disable' `
  -v "${PWD}:/src" -w /src golang:1.26 `
  sh -c 'CGO_ENABLED=1 go test -race -count=1 ./...'
```

La prueba de aceptación principal es
`TestHTTPPhaseOneLifecycleWithRealStoreAndSignedA1`: cubre tenant y cuenta,
confirmación Gmail, transferencia A1 firmada, cuenta verificada, intent,
conciliación, evento outbox y entrega reclamable por el endpoint webhook.
