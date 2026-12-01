# Producto Web para Negocios Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Entregar un producto web usable por dueños y cajeros (personas, no API keys): registro/inicio con OTP por correo, onboarding guiado, equipo/roles, cobros/verificador/notificaciones, sobre la base existente de Fase 0-3.

**Architecture:** Delta sobre `feat/producto-web` (desde `main` con Fase 0-3 integradas). UI server-rendered con `html/template`+`embed`, CSS propio, JS mínimo sin build. La UI llama servicios de aplicación del dominio; no duplica lógica ni llama al API HTTP interno. Casos de uso nuevos van en dominio con pruebas; HTTP/UI/API los comparten. Toda petición autenticada fija `app.tenant_id` para RLS según membership activa.

**Tech Stack:** Go stdlib + deps existentes (`go-smtp`, `go-msgauth`, Postgres driver). PostgreSQL 14+. `net/smtp` para envío saliente autenticado. `crypto/hmac`, `crypto/sha256`, `crypto/rand`, `encoding/base64`. Sin dependencias nuevas de runtime; excepción en pruebas: `golang.org/x/net/html` solo si se justifica en ADR.

**Spec:** Mensaje de usuario "Goal: producto web para negocios..." (2026-11-30) en esta sesión; este plan debe respetarlo literalmente.

## Global Constraints

- Rama `feat/producto-web`, un commit por tarea, mensajes convencionales. Cada tarea pasa por revisión independiente antes de la siguiente (implementador → revisor).
- TDD. Pruebas HTTP con `httptest` contra store real PostgreSQL. Pruebas de autorización por rol en cada pantalla y acción.
- Sin dependencias nuevas de runtime. UI `html/template`+`embed`, CSS propio, JS mínimo sin build (solo SSE, copiar al portapapeles, mejoras progresivas). Todo funciona sin JS salvo estado en vivo. Excepción pruebas: `golang.org/x/net/html` solo con ADR.
- La UI llama servicios de aplicación del dominio, no al propio API HTTP, ni duplica lógica. Si falta caso de uso, se crea en dominio con pruebas y UI/API lo comparten.
- Aislamiento: toda petición autenticada fija `app.tenant_id` para RLS según membership activa. Usuario con varios negocios elige negocio activo; cambiarlo queda auditado.
- Idioma es-CO, montos formato colombiano (`$50.037`), horas `America/Bogota`. Diseño mobile-first.
- Verificación por tarea: `go test -count=1 ./...`, `go vet ./...`, `govulncheck ./...`, `go build`, `go test -race ./...` en contenedor con cgo. Sin evidencia no hay "terminado".
- Antes de cada tarea, leer código actual de `internal/httpapi` y plantillas; escribir en el reporte/plan qué se modifica, reemplaza o elimina.

## Review Focus

- Aislamiento tenant/RLS: cualquier ruta/sesión/acción UI debe fijar `app.tenant_id` de la membership activa; no puede leer/escribir datos de otro tenant.
- CSRF/sesión/origen: todo POST UI valida CSRF ligado a sesión persistente y verifica `Origin`/`Sec-Fetch-Site`; cookies `__Host-session` seguras.
- Tokens públicos: no enumerables, no exponen pagador/otros intents/tenant_id; replay idempotente no rota token; revocación explícita auditada.
- OTP/correo saliente: sin enumeración de usuarios, rate limit por correo/IP, hash+TTL+uso único+intentos máximos, comparación constante; mailer por outbox excepto OTP síncrono con reintento corto.
- SSE: solo tenant autenticado o token público propio; `retry`, `id`, `Last-Event-ID`, heartbeat; cierre limpio en error transitorio.

## Task 0: Cierre de deuda de Fase 3 (bloqueante)

**Files:**
- Modify: `.gitignore` or create `docs/sdd/README.md` (decisión ledger)
- Modify: `internal/store/migrations/018_public_payment_tokens.sql` or add new migration for grants/function hardening (prefer new migration; no editar migraciones aplicadas si ya existen en ambientes - documentar)
- Modify: `internal/store/payments.go`, `internal/domain/payment.go`
- Modify: `internal/httpapi/ui_dashboard.go`, `internal/httpapi/public_payment_test.go`, `internal/store/*public*test*.go`
- Modify: `internal/ui/templates/public_payment.html`, `internal/ui/static/app.css`
- Create: `docs/security/db-grants.md`, ADR para token público determinista/clave, runbook actualización
- Test: store/httpapi integration tests con roles Postgres reales

- [ ] **Step 0.1 Git/integración:** confirmar `main` ff a `phase-3-interface`, tag `v0.3.0`, rama `feat/producto-web` desde `main`. Decidir ledger `.superpowers/sdd/`: ya está en `.gitignore`; registrar decisión en plan/reporte y mantener sin trackear.
- [ ] **Step 0.2 Grants críticos:** escribir prueba de integración que, con rol sin privilegios y con rol runtime en contexto de otro tenant, no puede crear token público para intent ajeno. Implementar nueva migración para endurecer `resolve_public_payment`/tokens: `REVOKE EXECUTE ... FROM PUBLIC`, `GRANT EXECUTE` solo a rol runtime; `REVOKE INSERT ON payment_intent_public_tokens FROM PUBLIC`; función `SECURITY DEFINER` con `SET search_path = pg_catalog, pg_temp`, objetos calificados, owner no superusuario sin BYPASSRLS, verificación interna de pertenencia tenant/intent. Auditar migraciones con consulta de grants PUBLIC, SECURITY DEFINER sin search_path, tablas sin RLS/FORCE RLS; reporte en `docs/security/db-grants.md`.
- [ ] **Step 0.3 Token público determinista:** prueba primero: replay idempotente devuelve mismo token/URL; revocar link invalida anterior. Implementar `token = base64url(HMAC-SHA256(PUBLIC_TOKEN_KEY, intent_id || token_version))`, guardar solo hash en BD; replay recalcula mismo token sin guardar claro. Agregar `token_version`/revocación explícita auditada. Documentar rotación `PUBLIC_TOKEN_KEY`.
- [ ] **Step 0.4 Semántica tiempo página pública:** pruebas para tres tramos: antes ExpiresAt cuenta regresiva; entre ExpiresAt y GraceUntil "Si ya transferiste..." no vencido; después GraceUntil "Este cobro venció...". SSE payload expone ambos campos con nombres explícitos.
- [ ] **Step 0.5 SSE resiliente:** prueba `retry:`, `id`, `Last-Event-ID` reanuda sin perder transición paid; heartbeat; error transitorio cierra y cliente reconecta. Aplicar a SSE dashboard y público según corresponda.
- [ ] **Step 0.6 Verificación:** `go test -count=1 ./...`, `go vet ./...`, `govulncheck ./...`, `go build`, `go test -race ./...` en contenedor cgo. Evidencia en reporte.
- [ ] **Step 0.7 Revisión independiente y commit `fix: close phase 3 security and public-link debt`.**

## Task 1: Autenticación de personas (correo + OTP)

**Files:**
- Create: `internal/domain/auth_otp.go` (o paquete auth), `internal/store/auth.go`, `internal/store/migrations/019_auth_sessions_otp.sql` (nombre tentativo)
- Create: `internal/mail/outbound.go` / adaptador SMTP envío autenticado + in-memory
- Modify: `internal/httpapi/ui.go`, `internal/httpapi/server.go`, templates login/home
- Modify: `internal/config/config.go`, `.env.example`, runbook
- Remove/replace: login UI por API key; fallback CSRF login sin cookie
- Test: store + httpapi + mail adaptadores

- [ ] **Step 1.1 Mailer port:** definir `Mailer` en dominio; adaptador SMTP 587 STARTTLS `net/smtp`; adaptador memoria pruebas. OTP síncrono con reintento corto; resto por outbox existente. Documentar SPF/DKIM/DMARC.
- [ ] **Step 1.2 OTP/registro-login:** correo -> código 6 dígitos; crea usuario si no existe y continúa onboarding. OTP hasheado, TTL 10 min, un solo uso, máx 5 intentos por código, invalidar anteriores. Rate limit por correo e IP. Respuesta idéntica exista/no exista; tiempo constante razonable. Comparación constante.
- [ ] **Step 1.3 Eliminar login UI por API key:** quitar formulario/handler API key para personas. API keys solo `/v1`, gestionadas desde UI. Tenants existentes con OWNER entran por OTP (migración/compatibilidad documentada).
- [ ] **Step 1.4 Sesiones persistentes PG:** tabla sesiones hash token 32 bytes; cookie `__Host-session; HttpOnly; Secure; SameSite=Lax; Path=/`. Inactividad 7 días, absoluta 30 días. Rotación token al login y cambio de negocio activo. Cerrar sesión, cerrar todas, listar sesiones activas.
- [ ] **Step 1.5 CSRF + cabeceras:** CSRF ligado a sesión persistente; verificar `Origin`/`Sec-Fetch-Site`. CSP estricta sin unsafe-inline (nonces si hace falta), `X-Content-Type-Options`, `Referrer-Policy: same-origin`, `frame-ancestors 'none'`, `Cache-Control: no-store` en autenticadas.
- [ ] **Step 1.6 Auditoría:** inicio sesión, fallos OTP repetidos, cierre sesiones, cambio negocio activo.
- [ ] **Step 1.7 Verificación + revisión independiente + commit.**

## Task 2: Onboarding guiado (5 pasos con progreso guardado)

**Files:**
- Modify/replace: `internal/ui/templates/onboarding.html`, handlers onboarding en `internal/httpapi/ui_dashboard.go` o nuevo archivo UI
- Modify: `internal/store/onboarding.go`, dominio/casos de uso onboarding
- Create: assets `embed` para capturas Gmail
- Test: integración end-to-end con DKIM válido/inválido confirmación Gmail y transferencia prueba

- [ ] **Step 2.1 Asistente con progreso guardado:** reemplaza sección onboarding Fase 3; retoma paso pendiente; validación y mensajes simples.
- [ ] **Step 2.2 Paso negocio:** nombre, tipo/número documento NIT/cédula, logo opcional (validar tipo real, tamaño máx, re-encodear con `image/*` stdlib).
- [ ] **Step 2.3 Paso cuenta Bancolombia:** últimos 4 y llaves Bre-B (celular, cédula, correo, `@alias`) con validación por tipo. Estado inicial sin verificar.
- [ ] **Step 2.4 Paso correo alertas:** Gmail continúa; Outlook/Hotmail/Live advertencia clara y riesgo `DKIM_BODY_MODIFIED` si continúa; Otro mismo riesgo.
- [ ] **Step 2.5 Paso conectar reenvío Gmail:** dirección privada + copiar; instrucciones con capturas embed; nota solo Gmail web/desktop en celular. Confirmación Gmail: validar DKIM `d=google.com` y remitente esperado; extraer código; mostrar en vivo SSE "Pega este código en Gmail"; nunca procesar como pago. DKIM inválido descartar/auditar. Sub-paso filtro `from:(notificacionesbancolombia.com)`.
- [ ] **Step 2.6 Paso prueba verificación:** monto aleatorio pequeño único entre verificaciones pendientes ($1.001-$1.099); espera en vivo; match monto+últimos4+llave => cuenta verified; timeout da diagnóstico causa correcta.
- [ ] **Step 2.7 Verificación + revisión independiente + commit.**

## Task 3: Equipo y roles

**Files:**
- Modify: `internal/domain/identity.go`, `internal/store/identity.go`, handlers UI/API
- Create: templates equipo/invitaciones
- Create: `docs/roles.md`
- Test: matriz permisos por pantalla/acción, último OWNER

- [ ] **Step 3.1 Invitación por correo:** token un solo uso, expira 72h, rol ADMIN/CASHIER/VIEWER. Aceptar crea usuario si no existe via OTP.
- [ ] **Step 3.2 Gestión equipo:** cambiar rol, revocar acceso (invalida sesiones en tenant). Último OWNER no puede eliminarse ni degradarse.
- [ ] **Step 3.3 Matriz permisos:** `docs/roles.md` y pruebas por pantalla. CASHIER: crear/ver cobros, verificador; no conciliación manual, cuentas, equipo, keys, webhooks, auditoría. VIEWER: solo lectura cobros. ADMIN: todo menos transferir propiedad/eliminar negocio. 403 + control oculto en UI.
- [ ] **Step 3.4 Verificación + revisión independiente + commit.**

## Task 4: Operación diaria: cobros y verificador

**Files:**
- Modify: templates/handlers de intents, review, verifier, public payment
- Modify: servicios dominio para concepto/datos pagador visibles en UI
- Test: httpapi UI, public page leak test, SSE

- [ ] **Step 4.1 Auditar existente vs nuevo:** marcar cada punto `existe/ajustar/nuevo` en reporte.
- [ ] **Step 4.2 Nuevo cobro:** monto/concepto y opcional nombre/teléfono cliente. Resultado: monto único con explicación breve; link público; botón WhatsApp `https://wa.me/?text=` con texto codificado (monto exacto, llave, link, "No envíes pantallazo, el pago se confirma solo"); copiar texto/link.
- [ ] **Step 4.3 Lista cobros viva:** SSE, filtros `esperando, verificando, pagado, pagado tarde, revisar, vencido`, datos pagador de alerta, hora real transferencia. Ajustar lenguaje es-CO no técnico.
- [ ] **Step 4.4 Bandeja Revisar:** solo ADMIN/OWNER; transferencias sin conciliar/en revisión, reglas riesgo, sugerencia intent, conciliación manual con motivo obligatorio auditado.
- [ ] **Step 4.5 Verificador UI:** subida pantallazo o monto/hora/nombre; respuestas `VERIFICADO, AÚN NO LLEGA, NO EXISTE, YA USADO, NO COINCIDE: <campo>` con recomendación.
- [ ] **Step 4.6 Página pública:** logo/nombre negocio, monto grande, llave copiar, concepto, cuenta regresiva, estado vivo. Sin datos pagador/otros cobros/ids internos. `noindex`.
- [ ] **Step 4.7 Verificación + revisión independiente + commit.**

## Task 5: Notificaciones

**Files:**
- Create: `internal/domain/notifications.go`, `internal/store/notifications.go`, migrations
- Create: `internal/notify/telegram.go` (adaptador), mail summary via Mailer
- Modify: UI centro notificaciones, preferencias
- Test: webhook telegram secret, token vencido/válido, preferencias, resumen diario, idempotencia

- [ ] **Step 5.1 Modelo preferencias:** por usuario, eventos (`pago confirmado`, `pago tarde`, `requiere revisión`, `alertas silenciosas / reenvío roto`, `resumen diario`) x canales (`panel`, `telegram`, `correo`), defaults por rol.
- [ ] **Step 5.2 Panel:** centro notificaciones, contador no leídas, SSE.
- [ ] **Step 5.3 Telegram:** bot plataforma token env; vinculación deep link `https://t.me/<bot>?start=<token un solo uso 15 min>`; webhook verifica `X-Telegram-Bot-Api-Secret-Token`; comandos `/estado`, `/desconectar`; envío por outbox con reintentos y limitador global/por chat; mensajes cortos con enlace.
- [ ] **Step 5.4 Correo:** resumen diario hora configurada por negocio; alertas críticas inmediatas (reenvío roto).
- [ ] **Step 5.5 Reenvío roto:** notificación accionable con enlace directo al paso 4 onboarding.
- [ ] **Step 5.6 Idempotencia:** `(evento, usuario, canal)`; prueba no duplica ante reintentos.
- [ ] **Step 5.7 Verificación + revisión independiente + commit.**

## Entregable final

- Código, migraciones, plantillas, assets.
- `README.md` actualizado; `docs/roles.md`; ADRs; runbook con SMTP saliente (SPF/DKIM/DMARC), bot Telegram (creación, webhook, rotación token), rotación claves sesión.
- Capturas de pantalla (app corriendo localmente) de cada paso onboarding, panel, página pública y mensaje Telegram, para revisión UX.
- Resumen por tarea con salida de verificación, riesgos residuales y pendientes con motivo.
