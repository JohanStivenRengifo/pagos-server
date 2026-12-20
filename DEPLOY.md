# Deploy — pagos-server (pasos que ejecutas tú)

Este documento resume lo que ya quedó configurado en el repo y lo que falta por tu lado (infraestructura externa).

## Estado del repo

- Rama `main` actualizada a `1eb59f7` (incluye Fases 0–5 + CI/CD).
- Repo GitHub público: `https://github.com/JohanStivenRengifo/pagos-server`
- Rama por defecto: `main`.
- Protección de `main`: PR + 1 aprobación + checks `test (go 1.27.5)` y `race` obligatorios. Admins sujetos a las mismas reglas.
- CI/CD: `.github/workflows/ci.yml` con jobs `test` y `race` (Go 1.27.5, Postgres 18, rol runtime sin privilegios).
- Tag `v0.4.0` publicado.

## Secrets de GitHub (ya creados)

`DATABASE_URL`, `MIGRATION_DATABASE_URL`, `ADMIN_TOKEN`, `RAW_MAIL_KEY`, `RAW_MAIL_KEY_VERSION`, `PUBLIC_TOKEN_KEY`, `MAIL_SMTP_HOST`, `MAIL_SMTP_PORT`, `MAIL_SMTP_USERNAME`, `MAIL_SMTP_PASSWORD`, `MAIL_FROM`, `SILENT_TENANT_HOURS`, `SILENT_TENANT_PARSE_FAILURE_PERCENT`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `PANEL_BASE_URL`.

## Lo que tienes que hacer tú

### 1. Base de datos PostgreSQL 18 (producción)

1. Crea un Postgres 18 (Coolify, Railway, Neon, Supabase o tu VPS).
2. Crea los roles siguiendo `docs/runbooks/phase-1-operations.md`:
   - `pagos_migration_owner` (propietario del esquema, NOSUPERUSER NOBYPASSRLS).
   - `pagos_runtime` (DML, NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT, sin tablas propias).
3. Crea la base de datos `pagos` con owner `pagos_migration_owner`.
4. Ejecuta los grants DML del runbook sobre el esquema ya migrado.
5. Toma nota de las dos URLs:
   - `MIGRATION_DATABASE_URL=postgres://pagos_migration_owner:<secret>@host:5432/pagos?sslmode=disable`
   - `DATABASE_URL=postgres://pagos_runtime:<secret>@host:5432/pagos?sslmode=disable`
6. Actualiza los secrets `DATABASE_URL` y `MIGRATION_DATABASE_URL` en GitHub con esas URLs.

### 2. Servidor SMTP saliente (correo OTP + resúmenes)

1. Configura un proveedor transaccional (Resend, SES, Mailgun, Postmark) con dominio propio.
2. Publica registros SPF/DKIM/DMARC del dominio de envío (ver runbook).
3. Actualiza los secrets `MAIL_SMTP_HOST`, `MAIL_SMTP_PORT`, `MAIL_SMTP_USERNAME`, `MAIL_SMTP_PASSWORD`, `MAIL_FROM` con las credenciales reales.

### 3. Bot de Telegram (opcional pero recomendado)

1. Crea el bot con @BotFather; guarda el token en `TELEGRAM_BOT_TOKEN`.
2. Configura el webhook apuntando a `https://<tu-dominio>/v1/telegram/webhook` con el secret `TELEGRAM_WEBHOOK_SECRET`.
3. Documenta la rotación en el runbook.

### 4. Coolify / VPS — desplegar la app

1. En Coolify: crear aplicación desde el repo `JohanStivenRengifo/pagos-server`, rama `main`.
2. Build pack: Dockerfile o Nixpacks (Go 1.27.5). El Dockerfile aún no existe en el repo; créalo o usa el comando `go build -o /app/pagos-server ./cmd/server`.
3. Puerto: 8080. Variables de entorno: todas las del `.env.example` + las secretas.
4. `SMTP_ADDR` puede quedar en `:25` si el puerto 25 está libre; si no, usa otro puerto y actualiza MX/PTR.
5. Domain: asigna `pagos.tudominio.co` (o el que elijas) con TLS.
6. Crea un webhook de deploy en Coolify y pégalo en el secret `COOLIFY_DEPLOY_WEBHOOK` de GitHub (ya creado).
7. El CI no despliega automáticamente todavía; si quieres CD, añade un job `deploy` en `.github/workflows/ci.yml` que llame a `$COOLIFY_DEPLOY_WEBHOOK` cuando `main` pasa los checks.

### 5. DNS / dominio

1. MX apuntando al servidor (o al relay) para recibir alertas de Bancolombia.
2. PTR (reverse DNS) para el IP del servidor SMTP.
3. SPF/DKIM/DMARC para el dominio de envío de correos OTP/resúmenes.

### 6. Verificación post-deploy

1. `curl https://<tu-dominio>/v1/health` debe responder `{"status":"ok"}`.
2. Crear un tenant con `ADMIN_TOKEN` y probar login OTP por correo.
3. Completar onboarding (5 pasos) con una cuenta Bancolombia real.
4. Enviar un cobro y verificar que la página pública `/p/{token}` carga.
5. Revisar logs: `docker logs pagos-server` o los de Coolify.

### 7. Pendientes técnicos (no bloqueantes para producción inicial)

- `internal/ui/session.go` legacy/unused; puede eliminarse en limpieza.
- Unos 14 Minor diferidos del ledger (ver `.superpowers/sdd/2026-11-30-producto-web/progress.md`).
- Tests de integración nuevos deberían usar el store real (algunos usan fake); el brief lo exige pero no bloquea build.
- `go test -cover` falla por BOM en 9 archivos `.go` (arreglar quitando BOM).
- Cobertura baja en `retention` (40%) y plantillas UI (0%).
- Revisar con abogado los términos y la política de datos (Ley 1581) antes de vender.

## Notas de seguridad

- Nunca expongas `MIGRATION_DATABASE_URL` ni `DATABASE_URL` en el frontend ni en logs.
- `ADMIN_TOKEN` debe tener al menos 32 bytes.
- `RAW_MAIL_KEY` y `PUBLIC_TOKEN_KEY` deben tener exactamente 32 bytes; rotación documentada en runbook.
- El rol runtime (`pagos_runtime`) debe ser NOSUPERUSER NOBYPASSRLS; el servidor lo valida al arrancar.
- La red de señales de fraude sigue apagada (`fraud_signal_network_config.enabled=false`) hasta revisión legal.
## Opción Fly.io

El repo trae `Dockerfile`, `fly.toml` y `.github/workflows/fly-deploy.yml`.

1. `fly auth login` (o `fly auth signup`) en tu computador.
2. `fly launch --no-deploy --copy-config --org johan-stiven-rengifo` (usa el `fly.toml` del repo; cambia `app` si el nombre está tomado).
3. Base de datos: Postgres 18 con los roles `pagos_migration_owner` y `pagos_runtime` (sección 1). En Fly: `fly mpg create --plan developer --name pagos-db --region iad --org johan-stiven-rengifo`, o usa un Postgres que ya tengas con SSL.
4. Secretos: `fly secrets set DATABASE_URL=... MIGRATION_DATABASE_URL=... ADMIN_TOKEN=... RAW_MAIL_KEY=... RAW_MAIL_KEY_VERSION=... PUBLIC_TOKEN_KEY=... PANEL_BASE_URL=https://pagos-server.fly.dev` y los de SMTP/Telegram.
5. SMTP entrante en el puerto 25: `fly ips allocate-v4` (IPv4 dedicada, con costo) y apunta el MX a esa IP.
6. `fly deploy --ha=false` (una sola máquina). Para desplegar desde GitHub: `fly tokens create deploy -a pagos-server`, guárdalo como secret `FLY_API_TOKEN` y corre el workflow `fly-deploy`.
7. Verifica: `curl https://pagos-server.fly.dev/v1/health`.

Sin tarjeta registrada en Fly.io, las máquinas se detienen a los 5 minutos de arrancar.
