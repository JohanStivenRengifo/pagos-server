# Especificación — Fase 0: corrección de conciliación Bancolombia

Fecha: 2026-11-29
Rama: `phase-0-reconciliation`
Baseline: `9afaa47 chore: baseline`

## Objetivo

Corregir la conciliación existente para tolerar latencia real, admitir la migración de remitentes/DKIM sin recompilar, parsear la plantilla real `recibida-llave/v1`, rechazar cuentas ajenas y completar los menores de seguridad/API pendientes.

## Alcance

1. Ventana por tenant: TTL por defecto 1800 s y gracia por defecto 3600 s. El monto sigue reservado mientras `status='PENDING'`; solo expira cuando `now >= grace_until`. Una coincidencia auténtica después de `expires_at` pasa a `LATE_MATCHED` y emite `payment.late_matched`.
2. Allowlist por tenant de pares `(from_domain, dkim_domain)`. Defaults: dominio raíz histórico, `an.notificacionesbancolombia.com` y `ayn.notificacionesbancolombia.com`, todos contra `notificacionesbancolombia.com`. Administrable por API.
3. Parser `bancolombia/recibida-llave/v1` para A1–A11, con HTML real sintético, clasificación explícita y monto propio con coma miles/punto decimal.
4. Cuentas registradas por tenant (`tenant_accounts`) con banco, últimos cuatro y llave. La coincidencia exige ambos campos.
5. Resultados `IGNORED`, `REJECTED_FOREIGN_ACCOUNT`, `REJECTED_AUTH` y `DKIM_BODY_MODIFIED`.
6. Advertencia Outlook/Hotmail en la respuesta de onboarding.
7. UUID/dominio inválido → 400; MIME transfer-encoding case-insensitive; `Cache-Control: no-store`; pruebas HTTP reales por endpoint.
8. Observabilidad del `d=` observado en logs y contadores administrativos.

## Fuera de alcance en esta fase

RLS, usuarios/memberships, nuevas API keys, suspensión, webhooks salientes, cifrado/retención, verificador de comprobantes, antifraude y UI. Se implementarán en fases posteriores y no se anticipan migraciones completas de esas fases.

## Decisiones

- `expires_in_seconds=0` o ausente usa el TTL del tenant; un valor positivo explícito lo sobrescribe.
- Un match es tardío si llega después de `expires_at` o la fecha del correo cae después de `expires_at`, siempre dentro de `grace_until`.
- `tenant_accounts` no tiene verificación todavía; se añadirá en Fase 1. En Fase 0 “registrada” es suficiente.
- La llave se normaliza a minúsculas con una gramática compartida entre registro y parser.
- `grace_window_seconds: 0` explícito desactiva la gracia; ausente usa 3600 s.
- Tenants migrados con llave vacía fallan cerrado hasta poblarla con `PUT /v1/admin/tenants/{id}/account`.
- Outlook/Hotmail se detecta por `email_provider` del tenant y se expone `outlook_warning` en onboarding; no se relaja DKIM.
- La métrica es un contador en proceso protegido por atomic, expuesto solo a administración. No se añade dependencia de métricas.

## Aceptación

- A1–A9 parsean/clasifican según el anexo; A10 es `REJECTED_FOREIGN_ACCOUNT`; A11 es `REJECTED_AUTH`.
- Un pago auténtico a 31 min con TTL 30 min y gracia 60 min produce `LATE_MATCHED` y un evento.
- El monto no se reutiliza dentro de la gracia y sí se libera al terminarla.
- Allowlist nueva funciona sin recompilar; un par no permitido se rechaza.
- Body hash modificado produce `DKIM_BODY_MODIFIED`, no `REJECTED_AUTH` genérico.
- Todos los endpoints HTTP tienen prueba contra PostgreSQL real.
- Verificación final: tests, vet, govulncheck, build y race en contenedor con cgo.
