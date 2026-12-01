# Pagos — API v1 y SMTP entrante

Servicio Go que recibe alertas de Bancolombia reenviadas por Gmail, autentica el mensaje original con DKIM y confirma un `PaymentIntent` solo cuando monto, cuenta y ventana temporal coinciden.

## Componentes

- API HTTP `/v1` con autenticación por API key de tenant.
- Servidor SMTP sin relay en el puerto 25.
- Extracción del original desde adjuntos `message/rfc822` o bloques de reenvío inline.
- DKIM estricto con allowlist configurable de pares `(dominio From, dominio DKIM d=)`; SPF no se usa.
- Parser `bancolombia/recibida-llave/v1` con fixtures HTML y clasificación explícita de plantillas ignoradas.
- Ventana de gracia por tenant para pagos tardíos auténticos.
- Rechazo de cabeceras críticas duplicadas y límites de tiempo para DNS/Postgres.
- Rate limit SMTP y cuota de 64 MiB de correos en revisión por tenant.
- Parser versionado `bancolombia/1`.
- Dedupe, matching transaccional y outbox en PostgreSQL.
- Webhooks salientes firmados con HMAC-SHA256, reintentos acotados, dead-letter y replay manual.
- Captura del código de confirmación de reenvío de Gmail.

## Requisitos

- Go 1.26 o superior.
- PostgreSQL 14 o superior.
- En producción: dominio/MX propio, puerto 25 accesible, PTR y salida DNS UDP/TCP 53.

## Configuración

Copia `.env.example` a `.env` y ajusta los valores. La aplicación no carga `.env` automáticamente; exporta las variables o usa tu supervisor/servicio systemd.

```powershell
$env:DATABASE_URL = 'postgres://pagos_runtime:change-me@127.0.0.1:5432/pagos?sslmode=disable'
$env:MIGRATION_DATABASE_URL = 'postgres://pagos_migration_owner:change-me@127.0.0.1:5432/pagos?sslmode=disable'
$env:ADMIN_TOKEN = 'un-token-administrativo-de-al-menos-32-bytes'
$env:HTTP_ADDR = ':8080'
$env:SMTP_ADDR = ':25'
$env:SMTP_DOMAIN = 'in.tudominio.co'
$env:VERIFICATION_MIN_CENTS = '100'
$env:VERIFICATION_MAX_CENTS = '9999'
$env:VERIFICATION_WINDOW_MINUTES = '15'
$env:WEBHOOK_MAX_ATTEMPTS = '5'
$env:WEBHOOK_RETRY_BASE = '1s'
$env:WEBHOOK_RETRY_MAX = '1m'
$env:WEBHOOK_POLL_INTERVAL = '1s'
$env:WEBHOOK_REQUEST_TIMEOUT = '10s'
$env:SILENT_TENANT_HOURS = '24'
$env:SILENT_TENANT_PARSE_FAILURE_PERCENT = '20'
$env:SILENT_TENANT_POLL_INTERVAL = '5m'
$env:RAW_MAIL_KEY = '<clave-de-exactamente-32-bytes>'
$env:RAW_MAIL_KEY_VERSION = 'v1'
$env:RAW_MAIL_PREVIOUS_KEYS = '{}'
$env:RETENTION_POLL_INTERVAL = '1h'
```

El rango de verificación está en centavos, es inclusivo y debe ser positivo. El desafío dura 15 minutos.

`RAW_MAIL_KEY` es obligatoria y debe contener exactamente 32 bytes; no se recortan
espacios. Entrégala desde un gestor de secretos. Para rotar, cambia
`RAW_MAIL_KEY` y `RAW_MAIL_KEY_VERSION`, y conserva las versiones anteriores en
`RAW_MAIL_PREVIOUS_KEYS` como JSON `{"v1":"<base64 de 32 bytes>"}` hasta que el
job termine. Las claves y el correo plano nunca se registran en logs.

Las migraciones y el backfill de correo legacy se aplican automáticamente al iniciar con `MIGRATION_DATABASE_URL`, cuyo rol es propietario del esquema. Ese pool se cierra antes de abrir `DATABASE_URL`, el pool de ejecución, que no ejecuta migraciones. El rol de ejecución debe ser `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB`, no poseer tablas de aplicación ni heredar privilegios de un propietario; el servidor lo valida antes de abrir los listeners. No uses el mismo rol para ambas URLs. No expongas PostgreSQL públicamente. Los roles de membresía (`OWNER|ADMIN|CASHIER|VIEWER`), los scopes de API key y el `ADMIN_TOKEN` son controles distintos; consulta la matriz, los grants y los procedimientos en [el runbook operativo](docs/runbooks/phase-1-operations.md).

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
  "account_key": "3000000000",
  "inbound_domain": "in.tudominio.co",
  "email_provider": "GMAIL",
  "intent_ttl_seconds": 1800,
  "grace_window_seconds": 3600
}
```

Respuesta `201`:

```json
{
  "id": "uuid",
  "registered_email": "tenant@example.com",
  "account_suffix": "4321",
  "inbound_address": "t_<secreto>@in.tudominio.co",
  "api_key": "<secreto>",
  "outlook_warning": false
}
```

## Crear un intent de pago

El monto base está en centavos. El servicio asigna `base+1` hasta `base+99`; si no hay uno libre, devuelve `409` y no crea el intent. `Idempotency-Key` es obligatorio: reintentos idénticos devuelven el mismo intent y parámetros distintos con la misma clave devuelven `409`. Si `expires_in_seconds` se omite o es `0`, se usa el TTL del tenant (30 min por defecto).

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

## Verificar un comprobante

`POST /v1/verifications` exige scope `intents:write`. Compara la declaración del
cliente con transferencias entrantes auténticas, sin conciliar ni cambiar el
estado del intent. La ventana temporal es simétrica y se configura con
`VERIFICATION_WINDOW_MINUTES` (15 minutos por defecto). La transferencia también
debe caer entre la creación del intent y el fin de su gracia.

```http
POST /v1/verifications
Authorization: Bearer <TENANT_API_KEY>
Content-Type: application/json

{
  "payment_intent_id": "uuid",
  "amount_cents": 100001,
  "payer_name": "Juan García",
  "transfer_at": "2026-11-29T12:00:00Z",
  "receipt_image_base64": "opcional"
}
```

Responde `201` con `VERIFIED`, `PENDING`, `NOT_FOUND`, `ALREADY_USED` o
`MISMATCH`. `mismatch_fields` identifica importe, hora o pagador incompatibles.
La imagen es opcional y se procesa en memoria: solo se conservan SHA-256 y dHash
de 64 bits, nunca OCR ni bytes de la imagen. Un hash igual, o distancia Hamming
menor o igual a 6, en otro intent del mismo tenant marca `review_required` con
`RECEIPT_REUSED`.

Cada verificación guarda una evaluación de riesgo inmutable con los IDs de las
reglas disparadas, sus pesos, el puntaje, el umbral y una explicación. Las reglas
son `AMOUNT_MISMATCH`, `PAYER_MISMATCH`, `REPEATED_NOT_FOUND`,
`ANOMALOUS_VELOCITY`, `SELF_TRANSFER` y `RECEIPT_REUSED`. Un tenant administra
pesos y umbrales con `GET|PUT /v1/risk-policy`; el endpoint exige scope `admin`
y rol `OWNER|ADMIN` cuando la key pertenece a un usuario. Al alcanzar el umbral,
el intent queda `PENDING` con `review_required=true`; la verificación nunca lo
marca como pagado.

Una transferencia auténtica parcial o excedente con un único intento pendiente
compatible en la ventana temporal queda `REVIEW` con `PARTIAL_PAYMENT` o
`EXCESS_PAYMENT` y una sugerencia que identifica el intento. Si la transferencia
llegó antes que el intento, `POST /v1/verifications` puede producir la misma
sugerencia sin cambiar el estado de pago.

## Endpoints del tenant

- `GET /v1/payment-intents`
- `GET /v1/payment-intents/{id}`
- `GET /v1/inbound-messages?status=REVIEW&limit=50&offset=0`
- `GET /v1/inbound-messages/{id}`
- `POST /v1/verifications`
- `GET|PUT /v1/risk-policy`
- `POST /v1/payment-intents/{id}/reconciliations`
- `GET /v1/fraud-signals/status`
- `PUT|DELETE /v1/fraud-signals/consent`
- `POST /v1/fraud-signals`
- `POST /v1/fraud-signals/lookup`
- `POST /v1/fraud-signals/{id}/dispute`
- `DELETE /v1/fraud-signals/{id}`
- `GET /v1/gmail-confirmation`
- `GET /v1/accounts`
- `POST /v1/accounts/{id}/verification-challenge`
- `GET|POST /v1/webhooks`
- `GET /v1/webhooks/{id}`
- `GET /v1/webhook-events?status=DEAD_LETTER`
- `GET /v1/webhook-events/{id}`
- `POST /v1/webhook-events/{id}/replay`
- `DELETE /v1/payers/{payer_id}` (scope `admin`, rol `OWNER|ADMIN` o key bootstrap)

Administración:

- `PUT /v1/admin/tenants/{id}/mail-policy`
- `PUT /v1/admin/tenants/{id}/account`
- `PATCH /v1/admin/tenants/{id}` (`status`, `plan`, `api_rate_limit`, `api_rate_window_seconds`, `raw_retention_seconds`)
- `POST /v1/admin/tenants/{id}/inbound-address/rotate` (`overlap_seconds`, 0 por defecto)
- `GET /v1/admin/mail-metrics`
- `GET /v1/admin/silent-tenants`

Todas las consultas filtran por el tenant autenticado. La lista de mensajes devuelve resúmenes sin el correo crudo; `GET /v1/inbound-messages/{id}` incluye la evidencia completa mientras no haya vencido.

## Interfaz web (Fase 3)

Panel server-rendered (`html/template` + `embed`, sin build frontend) con sesión
`HttpOnly; Secure; SameSite=Lax`, CSRF en POST y CSP estricta.

Rutas autenticadas:

- `GET /login`, `POST /login`, `POST /logout`
- `GET /`, `/dashboard`, `/home`
- `GET|POST /intents` y `GET /intents/events` (SSE por tenant)
- `GET|POST /review`
- `GET|POST /verifier`
- `GET|POST /onboarding`
- `GET|POST /keys` (OWNER/ADMIN)
- `GET|POST /webhooks` (`webhooks:manage` o OWNER/ADMIN)
- `GET /audit` (OWNER/ADMIN)

Página pública no autenticada:

- `GET /p/{token}` (aliases `/pay`, `/payment`, `/public`)
- `GET /p/{token}/events` (SSE de estado público)

La página pública solo muestra monto, banco, llave/cuenta enmascarada, estado y
expiración. No expone datos de pagador ni otros intents. Incluye el aviso:
“No envíes pantallazos; el pago se confirma solo”.

## Conciliación manual

Un administrador del tenant puede asignar una transferencia auténtica `UNMATCHED`
o `REVIEW` a un intento `PENDING`. Las transferencias `REVIEW` incluyen pagos
parciales o excedentes con sugerencia. La operación exige scope `admin`, rol `OWNER|ADMIN` para
keys vinculadas a usuarios y un motivo no vacío; `CASHIER` queda denegado aunque
su key tenga scope `admin`.

```http
POST /v1/payment-intents/{id}/reconciliations
Authorization: Bearer <TENANT_ADMIN_API_KEY>
Content-Type: application/json

{
  "inbound_message_id": "uuid",
  "reason": "Evidencia bancaria revisada por un administrador"
}
```

La transferencia debe seguir teniendo evidencia bancaria auténtica, cabeceras
firmadas requeridas y cuenta verificada. La conciliación marca el intento
`PAID` o `LATE_MATCHED`, la transferencia `MATCHED` o `LATE_MATCHED`, emite el
webhook correspondiente y guarda un registro append-only más `audit_log` con
actor, IP, IDs, monto, estado y motivo. Una segunda asignación sobre el mismo
intento o transferencia devuelve `409`.

## Red de señales de fraude opt-in

La red nace apagada. Su flag global, la versión de términos y la sal HMAC viven en
`fraud_signal_network_config`; solo el propietario de la base puede cambiarlos.
No hay variable de entorno que la active por accidente. La activación en
producción está bloqueada operativamente hasta completar el TODO de revisión de
abogacía en [docs/legal.md](docs/legal.md).

Todos los endpoints de señales exigen scope `admin` y rol `OWNER|ADMIN` cuando la
key está vinculada a un usuario. `GET /v1/fraud-signals/status` devuelve el flag,
la versión vigente y el consentimiento del tenant. `PUT /v1/fraud-signals/consent`
acepta esa versión exacta. `DELETE /v1/fraud-signals/consent` retira el
consentimiento, excluye al tenant y retira sus reportes activos; requiere un
`reason` de 1 a 500 bytes.

`POST /v1/fraud-signals` reporta un `PHONE`, `WHATSAPP` o `RECEIPT_HASH` asociado
a un `verification_request_id` del mismo tenant:

```json
{
  "verification_request_id": "uuid",
  "kind": "PHONE",
  "identifier": "+573001234567"
}
```

Teléfono y WhatsApp usan E.164 con prefijo de país. `RECEIPT_HASH` usa el SHA-256
hexadecimal de un comprobante ya persistido para esa verificación; un hash de
otro tenant se rechaza. La aplicación guarda solo HMAC-SHA-256 con sal global.
Nunca acepta nombres como tipo de señal ni comparte teléfonos, WhatsApp, hashes
de comprobantes sin cifrar, imágenes o evidencia entre tenants.

`POST /v1/fraud-signals/lookup` recibe `kind` e `identifier`. Devuelve
`{"visible":false}` hasta que existan al menos tres tenants reportantes distintos,
excluyendo al consultor. Cuando es visible, devuelve `reporting_tenants`,
`first_reported_at`, `last_reported_at` y `age_seconds`, sin HMAC, veredicto ni
identidad de reportantes. Los reportes vencen a los 180 días. El reportante puede
disputarlos o retirarlos con `POST /v1/fraud-signals/{id}/dispute` o
`DELETE /v1/fraud-signals/{id}` y un motivo obligatorio. Cada cambio queda
auditado y deja de contar para el umbral.

## Identidad, scopes y API keys

La API key bootstrap devuelta al crear el tenant tiene scope `admin`. Los scopes
disponibles son `intents:write`, `intents:read`, `webhooks:manage` y `admin`;
`admin` implica todos los demás. Crear intents exige `intents:write`; leer
intents, mensajes y confirmación de Gmail exige `intents:read`.

Endpoints autenticados con una API key del tenant:

- `GET|POST /v1/api-keys`
- `DELETE /v1/api-keys/{id}`
- `POST /v1/api-keys/{id}/rotate`
- `GET|POST /v1/users`
- `GET|POST /v1/memberships`
- `GET /v1/audit?limit=50&offset=0`

La administración de identidad y keys exige scope `admin` y rol `OWNER|ADMIN`
cuando la key está vinculada a un usuario. Los roles válidos de una membresía son
`OWNER|ADMIN|CASHIER|VIEWER`; el email de usuario es único dentro del tenant y cada
usuario tiene como máximo una membresía por tenant.

Roles y scopes se evalúan por separado: un rol no concede scopes y un scope no
concede un rol administrativo.

| Operación | Scope requerido | Rol adicional |
|---|---|---|
| Crear intents | `intents:write` | Ninguno |
| Leer intents, mensajes, Gmail y cuentas | `intents:read` | Ninguno |
| Gestionar webhooks, eventos y replay | `webhooks:manage` | Ninguno |
| Desafíos de cuenta, identidad, keys, auditoría, borrado de pagador, política de riesgo, conciliación manual y señales de fraude | `admin` | `OWNER` o `ADMIN` si la key tiene usuario |
| Administración global de tenants y métricas | `ADMIN_TOKEN` | No usa membresías |

La key bootstrap devuelta al crear el tenant tiene scope `admin` y no está
vinculada a un usuario; se admite para completar el aprovisionamiento inicial.
Para keys de trabajo, crea usuarios y membresías y enlaza la key con
`created_by_user_id`. La API actual no expone edición de membresías; el runbook
describe el límite y el procedimiento recomendado.

`POST /v1/api-keys` acepta `name`, `scopes` y, opcionalmente,
`created_by_user_id` para aprovisionar una key vinculada a un miembro existente.
El secreto de 256 bits se devuelve **una sola vez** en creación/rotación; el
listado solo muestra prefijo, scopes, fechas y revocación. La rotación deja la
key anterior válida hasta que se revoca explícitamente. La revocación surte
efecto en la siguiente autenticación.

La auditoría es append-only y registra actor, tenant, acción, objetivo, IP y un
diff mínimo. Nunca incluye secretos ni hashes de API keys. El diseño de hashing
está documentado en `docs/decisions/0001-api-key-hashing.md`.

## Webhooks

La gestión de webhooks exige una API key del tenant con scope `webhooks:manage` o `admin`.
`POST /v1/webhooks` acepta `url`, un `secret` HMAC de 32–256 bytes y `event_types`
opcional; una lista vacía recibe todos los eventos. El secret se devuelve **una sola vez**
como `signing_secret`; los listados, eventos y auditorías nunca lo incluyen.

Eventos emitidos en la misma transacción que el cambio de negocio:

- `payment_intent.matched`
- `payment_intent.late_matched`
- `payment_intent.expired`
- `payment_intent.review_required`
- `inbound.rejected`
- `tenant.silent`

Cada solicitud `POST` contiene el sobre `event_id`, `tenant_id`, `type`, `occurred_at` y
`payload`, junto con las cabeceras `X-Pagos-Event-Id`, `X-Pagos-Timestamp` (Unix nanoseconds) y
`X-Pagos-Signature` (hex HMAC-SHA256 de `timestamp + "." + raw_body`). La precisión de
nanosegundos evita firmas idénticas en reintentos rápidos. El receptor debe validar la firma,
rechazar timestamps fuera de su ventana o firmas repetidas y ser idempotente por `event_id`.

El worker reintenta errores de red, HTTP 408/429 y 5xx con backoff exponencial acotado y
jitter. Los demás 4xx y redirects son permanentes. Tras `WEBHOOK_MAX_ATTEMPTS`, la entrega
queda `DEAD_LETTER`. `POST /v1/webhook-events/{id}/replay` crea una nueva generación de
entrega para el mismo `event_id` y audita el actor. Los tenants `SUSPENDED` pausan tanto la
selección como el envío; el worker enumera tenants activos y vuelve a comprobar el estado
inmediatamente antes de cada petición HTTP.

El resolver de red del worker valida todas las direcciones DNS antes de marcar y bloquea
loopback, redes privadas, CGNAT, benchmark, documentación, reservadas, link-local,
multicast y metadatos de nube; también desactiva proxies y redirects para evitar saltos de
egress. No existe una excepción de configuración de producción; solo las pruebas pueden
habilitar loopback mediante una opción explícita del sender de pruebas.

## Detección de tenants silenciosos

El detector se ejecuta en `cmd/server` cada `SILENT_TENANT_POLL_INTERVAL` (5 min por
defecto), en páginas de hasta 100 tenants, y se cancela junto con el worker de
webhooks durante el apagado. Solo evalúa tenants `ACTIVE` con al menos un correo
bancario que el parser haya aceptado históricamente. Un correo autenticado que no
coincide con un intent, queda en revisión o es una plantilla ignorada también
prueba que el parser está funcionando.

Un tenant entra en incidente cuando se cumple alguna de estas condiciones en la
ventana de `SILENT_TENANT_HOURS` (24 h por defecto):

- No hay un parseo exitoso posterior al inicio de la ventana.
- Hay al menos 20 intentos de parseo y más del
  `SILENT_TENANT_PARSE_FAILURE_PERCENT` (20% por defecto) terminan en
  `PARSE_FAILED`. El umbral es estricto: exactamente 20% no abre incidente.

`PARSE_FAILED` identifica un correo bancario autenticado que el parser no reconoce;
no incluye fallos de DKIM, remitente no confiable ni tenants suspendidos. El
estado queda persistido por tenant y cada incidente emite un único
`tenant.silent` mediante el outbox. Una recuperación cierra el incidente; si el
tenant vuelve a degradarse se abre uno nuevo con otro `event_id`.

`GET /v1/admin/silent-tenants`, autenticado con `ADMIN_TOKEN`, devuelve los
umbrales vigentes y los contadores persistidos `evaluations`, `incidents_opened`,
`recoveries`, `silent_tenants` y `last_evaluated_at`.

## Retención cifrada y borrado de pagador

El correo crudo se cifra con AES-256-GCM usando un nonce nuevo de 96 bits por
mensaje. `raw_message` guarda ciphertext y tag; `raw_key_version` y `raw_nonce`
permiten descifrar y rotar sin ambigüedad. La versión también se autentica como
associated data. Al arrancar, cualquier evidencia legacy se cifra antes de abrir
los listeners. La migración 013 rechaza escrituras que dejen crudo no nulo sin
versión o nonce. Durante una actualización rolling, quiesce o actualiza todos los
writers antes de reanudar tráfico: los writers antiguos fallan cerrados hasta que
se retiran. El backfill actualiza ciphertext, versión y nonce en una sola sentencia
y sí es permitido.

El TTL crudo por defecto es 30 días y se ajusta por tenant con
`raw_retention_seconds`. El job de `cmd/server` rota claves pendientes, purga crudo
vencido y anonimiza campos parseados vencidos inmediatamente y después cada
`RETENTION_POLL_INTERVAL`. Los lotes son acotados, transaccionales por tenant,
idempotentes y se cancelan durante el apagado graceful. La purga cruda conserva
importes, estados, hashes, referencias y auditoría.

Los campos parseados siguen el plan: `FREE` 30 días, `PRO` 90 días y `ENTERPRISE`
365 días; un plan sin entrada usa 30 días. Después se anonimizan nombre, llave,
sufijo de cuenta, remitente, destinatarios y Message-ID. La fila mínima y el
pseudónimo `payer_id` se conservan para dedupe, auditoría e idempotencia.

Para borrar a un pagador identificado por su llave, usa el `payer_id` devuelto en
los mensajes:

```http
DELETE /v1/payers/<payer_id>
Authorization: Bearer <TENANT_API_KEY_ADMIN>
```

La respuesta indica `deleted_messages` y `raw_bytes`; una segunda solicitud es
idempotente. El crudo y los campos parseados identificables se eliminan en la
misma transacción y se audita `payer.delete` sin datos personales. Los mensajes
sin llave de pagador no tienen un `payer_id` estable y se eliminan por TTL o
revisión manual. Los backups deben aplicar la misma retención. El diseño completo
está en `docs/decisions/0002-raw-mail-encryption.md`.

## Configurar Gmail

1. Crea el tenant y copia su `inbound_address`.
2. En Gmail, agrega esa dirección como destino de reenvío.
3. Gmail envía un correo `Gmail Forwarding Confirmation` al SMTP.
4. Consulta `GET /v1/gmail-confirmation` con la API key del tenant e introduce el código en Gmail.
5. Crea un filtro con `from:alertasynotificaciones@notificacionesbancolombia.com` y acción “Reenviar a” la dirección secreta.
6. Activa el reenvío de una copia.
7. Solicita `POST /v1/accounts/{id}/verification-challenge` y realiza una transferencia auténtica por el monto exacto devuelto en centavos. La cuenta pasa a `verified` y el desafío se consume sin confirmar intents.

El código de Gmail caduca a los 15 minutos. Solo se acepta si el mensaje directo tiene DKIM válido de `gmail.com`, remitente `forwarding-noreply@google.com` y los encabezados requeridos firmados.

La allowlist bancaria por defecto admite los dominios `notificacionesbancolombia.com`, `an.notificacionesbancolombia.com` y `ayn.notificacionesbancolombia.com`, emparejados con DKIM `notificacionesbancolombia.com`. Se cambia sin recompilar con `PUT /v1/admin/tenants/{id}/mail-policy`. El dominio `d=` observado se registra en logs y en `/v1/admin/mail-metrics`.

Las llaves aceptan letras, dígitos, guion bajo y un `@` inicial opcional; se normalizan a minúsculas. Las cuentas nuevas empiezan sin verificar; las existentes al aplicar la migración 007 quedan explícitamente confiables. Cambiar la llave de una cuenta exige una nueva verificación. No hay fallback de conciliación solo por últimos cuatro dígitos.

## Reglas de confirmación

Un correo se confirma automáticamente solo si:

- El RCPT secreto existe.
- El mensaje original tiene DKIM válido del dominio bancario.
- `From`, `To`, `Date` y `Message-ID` están firmados.
- El remitente es exactamente `alertasynotificaciones@notificacionesbancolombia.com`.
- El `To` original contiene exactamente el correo registrado del tenant.
- El sufijo de cuenta y la llave coinciden con una cuenta registrada y verificada del tenant.
- El monto y la fecha caen dentro de un intent pendiente.
- El mensaje no es duplicado.
- La plantilla es `RECEIVED_TRANSFER`; compras, retiros, transferencias salientes y cambios de clave son `IGNORED`.

Si Gmail modifica el cuerpo, el resultado es `DKIM_BODY_MODIFIED` y nunca se confirma automáticamente. Los tenants Outlook/Hotmail reciben `outlook_warning` durante el onboarding. Los duplicados no crean otro evento. Los correos auténticos sin coincidencia quedan `UNMATCHED`, salvo los pagos parciales o excedentes con un único intento pendiente compatible, que quedan `REVIEW` con sugerencia. Una cuenta o llave no registrada queda `REJECTED_FOREIGN_ACCOUNT`; una cuenta sin verificar queda `ACCOUNT_UNVERIFIED` y nunca confirma un pago. Un fallo temporal de DNS devuelve `451` para permitir reintento, sin crear una revisión permanente.

Un tenant `SUSPENDED` recibe `403` en toda la API de tenant. El SMTP acepta el destinatario conocido, registra el correo como `TENANT_SUSPENDED` y no concilia. Los eventos pendientes de webhook quedan ocultos para el rol de aplicación hasta reactivar el tenant. `DELETED` es terminal y su dirección entrante deja de resolver.

La rotación de dirección devuelve un nuevo secreto una sola vez y audita el cambio. Sin `overlap_seconds`, la anterior deja de resolver inmediatamente; un overlap explícito mantiene las anteriores válidas solo durante ese plazo. Los planes y cuotas por defecto son `FREE`, 60 solicitudes por 60 segundos.

Las rutas de tenant aplican una ventana fija persistida en PostgreSQL, aislada por tenant y por instancia. `PATCH /v1/admin/tenants/{id}` configura `api_rate_limit` y `api_rate_window_seconds`. Las respuestas autorizadas incluyen `RateLimit-Limit`, `RateLimit-Remaining` y `RateLimit-Reset` (segundos hasta el reinicio); al agotarse devuelven `429`. Las solicitudes `401`, los `403` de lifecycle/scope/rol y las rutas administrativas con `ADMIN_TOKEN` no consumen la cuota del tenant.

Después de `expires_at`, el intent permanece `PENDING` y reserva su monto durante `grace_window` (60 min por defecto). Una alerta auténtica dentro de esa gracia produce `LATE_MATCHED` y el evento `payment_intent.late_matched`. Al terminar la gracia, el intent pasa a `EXPIRED` y el monto puede reasignarse. Un tenant puede configurar `grace_window_seconds: 0` explícitamente para desactivar la gracia.

El SMTP limita la ingesta a 10 mensajes por minuto por tenant y 30 por minuto por IP. La evidencia `REVIEW` tiene una cuota de 64 MiB por tenant; al superarla, el SMTP responde `552`.

El outbox se escribe en la misma transacción que el cambio de negocio. El worker de `cmd/server` entrega los eventos a webhooks firmados; otros consumidores futuros pueden leer `outbox_events`.

## Pruebas

```powershell
go test -count=1 ./...
go vet ./...
govulncheck ./...
go build ./...
```

Para ejecutar las pruebas de integración, apunta `TEST_DATABASE_URL` a una base PostgreSQL vacía y dedicada:

```powershell
$env:TEST_DATABASE_URL = 'postgres://pagos:test@127.0.0.1:5432/pagos_test?sslmode=disable'
go test -count=1 ./...
```

`TestHTTPPhaseOneLifecycleWithRealStoreAndSignedA1` recorre onboarding, Gmail,
transferencia A1 firmada, verificación de cuenta, intent, conciliación y outbox.
La aceptación de Fase 1 también exige `CGO_ENABLED=1 go test -race -count=1 ./...`
en `golang:1.26` contra PostgreSQL real; los comandos para Linux y Docker Desktop
están en [el runbook de verificación](docs/runbooks/phase-1-operations.md#verificación).

## Pendientes antes de producción

- Probar `bancolombia/1` con una muestra real redactada de la plantilla del banco. El parser es conservador y no reconoce formatos no etiquetados.
- Terminar TLS en un proxy inverso para HTTP y configurar MX/PTR/firewall para SMTP.
- Endurecer el flujo manual de revisión en UI (filtros, paginación, contexto adicional y trazabilidad operativa más rica).
