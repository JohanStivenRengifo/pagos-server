# Pagos — API v1 y SMTP entrante

Servicio Go que recibe alertas de Bancolombia reenviadas por Gmail, autentica el mensaje original con DKIM y confirma un `PaymentIntent` solo cuando monto, cuenta y ventana temporal coinciden.

## Componentes

- API HTTP `/v1` con autenticación por API key de tenant.
- Servidor SMTP sin relay en el puerto 25.
- Extracción del original desde adjuntos `message/rfc822` o bloques de reenvío inline.
- DKIM estricto de `notificacionesbancolombia.com`; SPF no se usa.
- Rechazo de cabeceras críticas duplicadas y límites de tiempo para DNS/Postgres.
- Rate limit SMTP y cuota de 64 MiB de correos en revisión por tenant.
- Parser versionado `bancolombia/1`.
- Dedupe, matching transaccional y outbox en PostgreSQL.
- Captura del código de confirmación de reenvío de Gmail.

## Requisitos

- Go 1.26 o superior.
- PostgreSQL 14 o superior.
- En producción: dominio/MX propio, puerto 25 accesible, PTR y salida DNS UDP/TCP 53.

## Configuración

Copia `.env.example` a `.env` y ajusta los valores. La aplicación no carga `.env` automáticamente; exporta las variables o usa tu supervisor/servicio systemd.

```powershell
$env:DATABASE_URL = 'postgres://pagos:change-me@127.0.0.1:5432/pagos?sslmode=disable'
$env:ADMIN_TOKEN = 'un-token-administrativo-de-al-menos-32-bytes'
$env:HTTP_ADDR = ':8080'
$env:SMTP_ADDR = ':25'
$env:SMTP_DOMAIN = 'in.tudominio.co'
```

Las migraciones se aplican automáticamente al iniciar. No expongas PostgreSQL públicamente.

## Ejecutar

```powershell
go run ./cmd/server
```

Compilar:

```powershell
go build -o bin/pagos-server ./cmd/server
```

## Crear un tenant

Usa el `ADMIN_TOKEN` como Bearer. La respuesta devuelve la dirección entrante y la API key **una sola vez**; solo se guardan hashes SHA-256.

```http
POST /v1/admin/tenants
Authorization: Bearer <ADMIN_TOKEN>
Content-Type: application/json

{
  "registered_email": "tenant@example.com",
  "account_suffix": "4321",
  "inbound_domain": "in.tudominio.co"
}
```

Respuesta `201`:

```json
{
  "id": "uuid",
  "registered_email": "tenant@example.com",
  "account_suffix": "4321",
  "inbound_address": "t_<secreto>@in.tudominio.co",
  "api_key": "<secreto>"
}
```

## Crear un intent de pago

El monto base está en centavos. El servicio asigna `base+1` hasta `base+99`; si no hay uno libre, devuelve `409` y no crea el intent. `Idempotency-Key` es obligatorio: reintentos idénticos devuelven el mismo intent y parámetros distintos con la misma clave devuelven `409`.

```http
POST /v1/payment-intents
Authorization: Bearer <TENANT_API_KEY>
Idempotency-Key: order-123
Content-Type: application/json

{
  "base_amount_cents": 100000,
  "expires_in_seconds": 3600
}
```

## Endpoints del tenant

- `GET /v1/payment-intents`
- `GET /v1/payment-intents/{id}`
- `GET /v1/inbound-messages?status=REVIEW&limit=50&offset=0`
- `GET /v1/inbound-messages/{id}`
- `GET /v1/gmail-confirmation`

Todas las consultas filtran por el tenant autenticado. La lista de mensajes devuelve resúmenes sin el correo crudo; `GET /v1/inbound-messages/{id}` incluye la evidencia completa. No hay endpoint público para aprobar revisiones.

## Configurar Gmail

1. Crea el tenant y copia su `inbound_address`.
2. En Gmail, agrega esa dirección como destino de reenvío.
3. Gmail envía un correo `Gmail Forwarding Confirmation` al SMTP.
4. Consulta `GET /v1/gmail-confirmation` con la API key del tenant e introduce el código en Gmail.
5. Crea un filtro con `from:alertasynotificaciones@notificacionesbancolombia.com` y acción “Reenviar a” la dirección secreta.
6. Activa el reenvío de una copia.

El código de Gmail caduca a los 15 minutos. Solo se acepta si el mensaje directo tiene DKIM válido de `gmail.com`, remitente `forwarding-noreply@google.com` y los encabezados requeridos firmados.

## Reglas de confirmación

Un correo se confirma automáticamente solo si:

- El RCPT secreto existe.
- El mensaje original tiene DKIM válido del dominio bancario.
- `From`, `To`, `Date` y `Message-ID` están firmados.
- El remitente es exactamente `alertasynotificaciones@notificacionesbancolombia.com`.
- El `To` original contiene exactamente el correo registrado del tenant.
- El sufijo de cuenta destino coincide.
- El monto y la fecha caen dentro de un intent pendiente no vencido.
- El mensaje no es duplicado.

Si Gmail modifica el cuerpo, el DKIM falla y el correo queda en `REVIEW`. Los duplicados no crean otro evento. Los correos auténticos sin coincidencia quedan `UNMATCHED`. Un fallo temporal de DNS devuelve `451` para permitir reintento, sin crear una revisión permanente.

El SMTP limita la ingesta a 10 mensajes por minuto por tenant y 30 por minuto por IP. La evidencia `REVIEW` tiene una cuota de 64 MiB por tenant; al superarla, el SMTP responde `552`.

El outbox se escribe en la misma transacción que el cambio a `PAID`. Esta versión no implementa el dispatcher hacia webhook/WhatsApp; esos consumidores pueden leer la tabla `outbox_events`.

## Pruebas

```powershell
go test ./...
go vet ./...
go build -o bin/pagos-server ./cmd/server
```

Para ejecutar las pruebas de integración, apunta `TEST_DATABASE_URL` a una base PostgreSQL vacía y dedicada:

```powershell
$env:TEST_DATABASE_URL = 'postgres://pagos:test@127.0.0.1:5432/pagos_test?sslmode=disable'
go test ./...
```

## Pendientes antes de producción

- Probar `bancolombia/1` con una muestra real redactada de la plantilla del banco. El parser es conservador y no reconoce formatos no etiquetados.
- Definir e implementar retención/eliminación de correos originales. Esta versión no borra correos automáticamente.
- Terminar TLS en un proxy inverso para HTTP y configurar MX/PTR/firewall para SMTP.
- Añadir el flujo de resolución manual y los consumidores del outbox.
