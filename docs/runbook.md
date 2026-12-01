# Runbook operativo

Este archivo es el punto de entrada operativo solicitado por el plan de Fase 3.
El detalle operativo de Fase 1 (roles, grants PostgreSQL, migraciones, cuotas,
retención y verificación) está en
[`docs/runbooks/phase-1-operations.md`](runbooks/phase-1-operations.md).

## Interfaz Fase 3

- UI server-rendered con `html/template` + `embed`, sin build frontend.
- Autenticación de personas por correo + OTP (6 dígitos, TTL 10 min, un solo uso, máximo 5 intentos, invalidación de códigos anteriores). No hay login UI por API key; las API keys son solo para `/v1`.
- Sesiones persistentes en PostgreSQL, token aleatorio de 32 bytes guardado hasheado, cookie `__Host-session; HttpOnly; Secure; SameSite=Lax; Path=/`. Inactividad 7 días, absoluta 30 días. Rotación de token al iniciar sesión y al cambiar negocio activo.
- CSRF ligado a sesión persistente, validación de token y verificación de `Origin`/`Sec-Fetch-Site` en POST.
- CSP estricta en respuestas: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; ... frame-ancestors 'none'` (sin `unsafe-inline`).
- Dashboard autenticado por sesión: intents, revisión, verificador, onboarding, keys, webhooks y auditoría.
- Acciones sensibles por rol: reconciliación manual, verificación de cuenta, llaves, auditoría y webhooks quedan restringidas según rol/scope.
- SSE de intents en `/intents/events` requiere sesión y filtra por tenant; cierra al cancelar el contexto.
- Página pública `/p/{token}` no requiere autenticación. Solo expone monto, banco/llave/últimos 4, estado y expiración del intent asociado al token.
- El token público es determinista: `base64url(HMAC-SHA256(PUBLIC_TOKEN_KEY, intent_id || token_version))`; se almacena solo su hash SHA-256 y se resuelve por `resolve_public_payment`. No expone datos de pagador ni otros intents.
- Un replay idempotente de `CreatePaymentIntent` recalcula el mismo token (no lo rota). La rotación solo ocurre con la acción explícita "Revocar link", que incrementa `token_version` y queda auditada.
- SSE público en `/p/{token}/events` emite solo estado público, incluye `retry:`, `id:` por evento, soporta `Last-Event-ID`, envía heartbeat periódico y se detiene en estados terminales.

## Verificación requerida

```powershell
$env:TEST_DATABASE_URL='postgres://pagos:pagos_test_only@127.0.0.1:55432/pagos_test?sslmode=disable'
go test -count=1 ./...
go vet ./...
govulncheck ./...
go build ./...
docker run --rm -v "${PWD}:/src" -w /src -e CGO_ENABLED=1 -e TEST_DATABASE_URL="postgres://pagos:pagos_test_only@host.docker.internal:55432/pagos_test?sslmode=disable" golang:1.26 go test -race -count=1 ./...
```


## Correo saliente (SMTP) y SPF/DKIM/DMARC

- Configurar `MAIL_SMTP_HOST`, `MAIL_SMTP_PORT` (587), `MAIL_SMTP_USERNAME`, `MAIL_SMTP_PASSWORD`, `MAIL_FROM`.
- El adaptador usa `net/smtp` con STARTTLS en puerto 587 y autenticación SMTP.
- OTP se envía de forma síncrona con reintento corto; otros correos salen por outbox con reintentos.
- Publicar en DNS del dominio de envío:
  - **SPF**: registro TXT en el dominio remitente autorizando el proveedor transaccional, por ejemplo `v=spf1 include:<proveedor> ~all` (usar el include exacto del proveedor).
  - **DKIM**: publicar las claves CNAME/TXT que entregue el proveedor para el dominio de `MAIL_FROM` y verificar la firma antes de habilitar producción.
  - **DMARC**: registro TXT en `_dmarc.<dominio>`, por ejemplo `v=DMARC1; p=quarantine; rua=mailto:dmarc@<dominio>; adkim=s; aspf=s` ajustando política según madurez.
- Rotar credenciales SMTP en el gestor de secretos; no versionar secretos en `.env`.

## Riesgos residuales

- El login UI por API key fue eliminado; las API keys siguen activas solo para `/v1`. Tenants existentes deben contar con usuario OWNER con correo para entrar por OTP.
- El SSE público cierra el stream ante errores transitorios de store; el cliente reconecta solo usando `retry:` y `Last-Event-ID`.
- El SSE público reporta `expires_at` y `grace_until` con nombres explícitos. Antes de `ExpiresAt` hay cuenta regresiva; entre `ExpiresAt` y `GraceUntil` el estado visible es "Si ya transferiste, estamos verificando; no vuelvas a pagar"; después de `GraceUntil` el cobro está vencido.
- Rotación de `PUBLIC_TOKEN_KEY`: al rotar la llave, la recalculación determinista de tokens `v1+` produce hashes distintos a los almacenados. `ensure_public_payment_token` nunca sobrescribe `token_hash` existente; por eso un replay/idempotencia no "repara" links tras rotación. Los hashes ya almacenados siguen resolviendo en `/p/{token}` hasta revocación o expiración. Mitigación operativa: antes/después de rotar, revocar/reemitir links activos y comunicar a tenants; no depender de replay para regenerar el link viejo. Tokens legacy `v0` (aleatorios pre-019) no son recalculables y solo quedan inválidos si se revocan/expiran.
- La UI no reemplaza controles API: las rutas `/v1/*` siguen siendo la superficie programática y mantienen sus propias reglas de auth/scope/rate limit.
- La revisión de fase completa del controlador sigue pendiente antes de declarar cierre total de Fase 3.
