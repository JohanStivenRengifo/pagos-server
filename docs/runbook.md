# Runbook operativo

Este archivo es el punto de entrada operativo solicitado por el plan de Fase 3.
El detalle operativo de Fase 1 (roles, grants PostgreSQL, migraciones, cuotas,
retención y verificación) está en
[`docs/runbooks/phase-1-operations.md`](runbooks/phase-1-operations.md).

## Interfaz Fase 3

- UI server-rendered con `html/template` + `embed`, sin build frontend.
- Sesiones de navegador en cookie `pagos_session` con `HttpOnly; Secure; SameSite=Lax`.
- Todas las rutas POST de UI validan CSRF; los formularios incluyen token oculto.
- CSP estricta en respuestas: `default-src 'self'; script-src 'none'; ... frame-ancestors 'none'`.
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

## Riesgos residuales

- El fallback de login sin cookie de sesión acepta un token CSRF válido emitido por el store hasta su expiración; el flujo normal con cookie de sesión mantiene la atadura cookie/token.
- El SSE público cierra el stream ante errores transitorios de store; el cliente reconecta solo usando `retry:` y `Last-Event-ID`.
- El SSE público reporta `expires_at` y `grace_until` con nombres explícitos. Antes de `ExpiresAt` hay cuenta regresiva; entre `ExpiresAt` y `GraceUntil` el estado visible es "Si ya transferiste, estamos verificando; no vuelvas a pagar"; después de `GraceUntil` el cobro está vencido.
- Rotación de `PUBLIC_TOKEN_KEY`: al rotar la llave, la recalculación determinista de tokens `v1+` produce hashes distintos a los almacenados. `ensure_public_payment_token` nunca sobrescribe `token_hash` existente; por eso un replay/idempotencia no "repara" links tras rotación. Los hashes ya almacenados siguen resolviendo en `/p/{token}` hasta revocación o expiración. Mitigación operativa: antes/después de rotar, revocar/reemitir links activos y comunicar a tenants; no depender de replay para regenerar el link viejo. Tokens legacy `v0` (aleatorios pre-019) no son recalculables y solo quedan inválidos si se revocan/expiran.
- La UI no reemplaza controles API: las rutas `/v1/*` siguen siendo la superficie programática y mantienen sus propias reglas de auth/scope/rate limit.
- La revisión de fase completa del controlador sigue pendiente antes de declarar cierre total de Fase 3.
