# Especificación — Fase 1: multi-tenant operable

Rama: `phase-1-multi-tenant`
Base: `phase-0-reconciliation` (`cd4f731`)

## Objetivo

Añadir el plano de control multi-tenant: estados/cuentas verificadas, usuarios y membreships, API keys con scopes/rotación, auditoría append-only, RLS, onboarding verificable, webhooks salientes, detección de silencio, retención cifrada y límites de API.

## Requisitos vinculantes

- Dominio sin imports `net/http`, SMTP ni SQL; puertos en `internal/domain`.
- Doble aislamiento: `tenant_id` explícito y RLS PostgreSQL con `SET LOCAL app.tenant_id`.
- Rol de aplicación sin `BYPASSRLS`; prueba cross-tenant sin filtro.
- API keys: prefijo visible, secreto SHA-256 de alta entropía, múltiples scopes, rotación con solapamiento, revocación inmediata, `last_used_at`.
- Roles `OWNER|ADMIN|CASHIER|VIEWER`; suspensión API 403, SMTP `TENANT_SUSPENDED`, webhooks pausados.
- Auditoría append-only sin UPDATE/DELETE para el rol app.
- Onboarding: dirección entrante rotable, confirmación Gmail, transferencia de verificación y cuenta `verified`.
- Webhooks HMAC-SHA256 + timestamp, backoff+jitter, dead-letter, replay manual, idempotencia por `event_id`.
- Detector de tenant silencioso y métrica.
- Crudo AES-256-GCM con clave/versionado, TTL 30 días configurable, purga idempotente y borrado de datos de pagador.
- Rate limit/cuotas API con cabeceras `RateLimit-*`.
- Sin dependencias nuevas sin ADR; UI sigue fuera de Fase 1.

## Aceptación

1. RLS cross-tenant bloquea lectura/escritura aun sin filtro.
2. Dos API keys válidas tras rotación; revocación inmediata.
3. Tenant suspendido no concilia ni permite API.
4. Webhook firmado y reintentado contra receptor de prueba.
5. Purga elimina crudo vencido y es idempotente.
6. Onboarding completo de extremo a extremo.
7. Suite, vet, vulnerabilidades, build y race en contenedor pasan.

## Decisiones

- SHA-256 con tokens de 256 bits basta por alta entropía y evita Argon2id sin dependencia nueva; documentar ADR.
- RLS se aplica a tablas tenant-owned; la resolución de credenciales global usa funciones/consultas controladas antes de fijar tenant.
- Las pruebas RLS usan un rol PostgreSQL dedicado sin `BYPASSRLS`.
