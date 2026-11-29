# Diseño: confirmación de pagos por correo Bancolombia

Fecha: 2026-11-29
Estado: aprobado como alcance de implementación por la solicitud del usuario.

## Intención

Recibir correos de Alertas y Notificaciones de Bancolombia en un SMTP propio, autenticar el mensaje original y confirmar automáticamente un `PaymentIntent` solo cuando exista una coincidencia inequívoca. Cualquier duda queda en revisión manual; nunca se confirma un pago por remitente, asunto o monto aislado.

El directorio está vacío. Go 1.27.4 está disponible. Se crea el módulo `pagos` con API HTTP `/v1` y servidor SMTP.

## Objetivos

- SMTP sin relay abierto, con un destinatario secreto por tenant y límite de 1 MiB.
- DKIM válido de `notificacionesbancolombia.com` sobre el mensaje original.
- `From`, `To`, `Date` y `Message-ID` firmados; `To` debe coincidir exactamente con el correo registrado del tenant.
- Los últimos cuatro dígitos de la cuenta destino deben coincidir con los registrados.
- Parser Bancolombia versionado, con fallo cerrado ante formatos desconocidos.
- Deduplicación por `Message-ID` y por hash del cuerpo normalizado.
- Coincidencia por monto y ventana temporal del intent; creación de montos únicos garantizada por Postgres.
- Persistencia transaccional del resultado y de un evento `payment.confirmed` en outbox.
- Captura del código de confirmación de reenvío de Gmail y exposición autenticada al tenant.
- API `/v1` para salud, aprovisionamiento administrativo, intents y consulta de revisión/confirmación.

## No objetivos

- Implementar una interfaz web, WhatsApp o proveedores de pago.
- Implementar entrega externa del outbox; queda como fuente para webhook/WhatsApp/UI.
- Confirmar pagos mediante SPF. SPF se ignora para Bancolombia porque el reenvío cambia la IP emisora.
- Aceptar correos no reconocidos o formatos de banco adicionales.
- Auto-resolver revisiones manualmente.
- Configurar DNS, MX, Gmail, TLS o el firewall del VPS desde la aplicación.

## Corrección importante: el correo que verifica DKIM

El ejemplo original verifica el correo recibido directamente. En un reenvío de Gmail, lo habitual es que Google cree un mensaje externo nuevo y conserve el original como adjunto `message/rfc822` o como bloque de encabezados en el cuerpo. Verificar solamente el contenedor externo rechazaría mensajes legítimos y, peor, podría confundir el `To` del contenedor con el `To` original.

El ingreso intentará verificar, en este orden:

1. El mensaje recibido directamente.
2. Adjuntos `message/rfc822`, con límites de cantidad y tamaño.
3. El bloque original posterior a `---------- Forwarded message ---------`.

Solo se procesa el mensaje original cuya firma DKIM sea válida. El `From`/`To`/`Date`/`Message-ID` usados para decidir pertenecen a ese mensaje. Si no puede extraerse un original verificable, se registra `REVIEW` y no se confirma nada.

## Arquitectura

```text
Gmail -> SMTP :25 -> extracción del original -> verificación DKIM
      -> tenant por RCPT secreto -> parser bancolombia/1
      -> dedupe/replay -> match transaccional -> outbox
      -> API HTTP /v1 para el tenant
```

Paquetes:

- `cmd/server`: configuración, conexión, arranque y cierre gracioso de HTTP/SMTP.
- `internal/config`: variables de entorno obligatorias y valores por defecto.
- `internal/store`: migraciones SQL, repositorios Postgres y transacciones.
- `internal/mail`: extracción MIME, normalización, DKIM y parser versionado.
- `internal/inbound`: backend SMTP y coordinación del ingreso.
- `internal/payments`: creación y matching de intents.
- `internal/httpapi`: middleware de API keys y rutas `/v1`.
- `internal/outbox`: registro transaccional de eventos; sin dispatcher externo.

## Modelo de datos

- `tenants`: correo registrado canónico, sufijo de cuenta de cuatro dígitos, hash del token de dirección entrante, hash de API key, dominio entrante y bytes acumulados de revisión. La dirección completa se deriva del dominio y el token; no se almacena en texto plano.
- `payment_intents`: tenant, monto entero en centavos, estado, creación, expiración, mensaje coincidente, clave de idempotencia y hash de la solicitud.
  - Índice único parcial `(tenant_id, expected_amount_cents) WHERE status = 'PENDING'`.
  - Índice único `(tenant_id, idempotency_key)`.
  - Al crear se intenta `base+1` hasta `base+99`; si todos chocan, `409`, sin crear el intent.
  - Antes de allocar o buscar coincidencias, los intents `PENDING` vencidos del tenant pasan a `EXPIRED` de forma perezosa; no hay worker programado en este alcance.
- `inbound_messages`: tenant, origen, `Message-ID`, hash normalizado, DKIM, datos parseados, estado, motivo y correo original para revisión.
  - Único `(source, message_id)` cuando existe ID.
  - Único `(source, body_hash)`.
- `gmail_confirmations`: tenant, código, remitente, asunto y fecha; solo se aceptan mensajes autenticados de Gmail.
- `outbox_events`: tenant, intent, tipo, payload JSON, estado y único `(payment_intent_id, type)`.
- `schema_migrations`: versión y checksum de cada migración aplicada.

El dinero se guarda en centavos (`BIGINT`) para evitar errores de coma flotante. Los correos y tokens se normalizan a minúsculas antes de comparar. Las API keys y los tokens entrantes se guardan como SHA-256; el valor plano se devuelve una sola vez al aprovisionar. El resolver entrante extrae el token local, lo hashea y compara también el dominio configurado.

## Matching y estados

Un mensaje pasa a `MATCHED` y el intent a `PAID` solo si:

- El tenant del RCPT existe.
- El original tiene DKIM válido del dominio bancario y firma `from`, `to`, `date` y `message-id`.
- El remitente es exactamente `alertasynotificaciones@notificacionesbancolombia.com`.
- El `To` original contiene exactamente el correo registrado del tenant.
- La fecha del mensaje está entre `created_at` y `expires_at` del intent, y el intent no ha expirado al procesarlo.
- El monto y los últimos cuatro dígitos de cuenta coinciden.
- Existe exactamente un intent pendiente para ese monto.

La actualización del intent, el cambio de estado del mensaje y el insert en outbox ocurren en una transacción. Un duplicado devuelve éxito sin crear otro evento. Un mensaje auténtico sin coincidencia queda `UNMATCHED`; uno no autenticado o no parseable queda `REVIEW`.

## API v1

- `GET /v1/health`: salud del proceso y comprobación simple de base de datos.
- `POST /v1/admin/tenants`: protegida por `ADMIN_TOKEN`; crea tenant y devuelve una sola vez dirección entrante y API key.
- `POST /v1/payment-intents`: API key del tenant; exige `Idempotency-Key` (1–128 caracteres), recibe monto base en centavos y duración, y devuelve el mismo intent si se repite la misma solicitud. Reutilizar la clave con parámetros distintos devuelve `409`.
- `GET /v1/payment-intents` y `GET /v1/payment-intents/{id}`: consulta aislada por tenant.
- `GET /v1/inbound-messages` y `GET /v1/inbound-messages/{id}`: evidencia de revisión, sin exponer datos de otros tenants.
- `GET /v1/gmail-confirmation`: último código válido de Gmail para el tenant.

No hay endpoint público para aprobar revisiones. La resolución manual se añadirá cuando exista el flujo/UI y sus reglas de autorización.

## Parser `bancolombia/1`

Se extrae texto de `text/plain`; si no existe, se convierte el HTML a texto. Se buscan etiquetas explícitas de monto/valor y cuenta destino. Se admite formato colombiano con separadores de miles y decimales, y decimales con punto. Un valor ambiguo, ausente o con sufijo de cuenta diferente produce revisión.

No se encontró una muestra pública fiable del correo real. Por eso `bancolombia/1` es conservador: cubre etiquetas explícitas y pruebas con correos sintéticos firmados, pero no se afirmará compatibilidad productiva hasta probar una muestra real redactada. Añadir otra plantilla exige una nueva versión y fixtures, no ampliar silenciosamente la versión 1.

## Confirmación de reenvío de Gmail

El tenant se asocia exclusivamente por el RCPT secreto. Se acepta un mensaje directo de `forwarding-noreply@google.com` con DKIM válido de `gmail.com`, sujeto que contiene `Gmail Forwarding Confirmation` y firmas `from`, `to`, `date` y `message-id`. El código es un número independiente de 6 a 12 dígitos en el texto normalizado; se almacena como dato sensible de vida corta, se devuelve solo al tenant autenticado y caduca a los 15 minutos. No se marca como consumido porque Gmail no informa al servicio si el usuario lo usó.

## Retención

Esta implementación no borra correos automáticamente. Los códigos de Gmail dejan de ser válidos a los 15 minutos, pero el correo original y la evidencia de revisión permanecen en Postgres hasta que un operador defina e implemente la política de retención/eliminación. Esta es una tarea obligatoria antes de producción; no se debe desplegar con datos reales sin ella.

## Seguridad y operación

- SMTP rechaza RCPT desconocidos con `550`; no implementa AUTH ni relay saliente.
- Máximo un destinatario y 1 MiB por mensaje, con timeouts de lectura/escritura y procesamiento.
- Límites de 10 mensajes/minuto por tenant, 30/minuto por IP y 64 MiB de revisión por tenant.
- Las cabeceras críticas `From`, `To`, `Date` y `Message-ID` deben aparecer exactamente una vez; DKIM firma la última ocurrencia, por lo que duplicados se rechazan.
- Un fallo temporal de base de datos o DNS responde `451` para permitir reintento; un problema permanente de contenido se registra y responde `250` para evitar rebotes.
- DKIM usa DNS real con `MaxVerifications=3`; las pruebas inyectan `LookupTXT`.
- No se registran tokens, API keys, cuerpos completos ni códigos de Gmail en logs.
- CORS no se habilita. HTTPS debe terminarse en un proxy inverso; el puerto SMTP sigue siendo 25.
- Producción requiere MX, PTR, firewall y conexión saliente DNS/UDP+TCP 53. El servicio no debe exponer Postgres públicamente.
- Los correos originales contienen datos personales: acceso restringido y retención definida antes de producción.

## Criterios de aceptación

1. `go test ./...` y `go vet ./...` pasan.
2. RCPT desconocido no llega al sink y no hay relay.
3. Un original bancario firmado con `To` correcto, cuenta y monto confirma un intent y crea un solo evento.
4. DKIM inválido, dominio distinto, `To` sin firma, correo registrado distinto, sufijo distinto, fecha fuera de ventana o duplicado nunca confirma automáticamente.
5. Dos intents pendientes del tenant no pueden compartir monto; el allocation agota 99 posibilidades y devuelve `409`. Un intent vencido libera su monto.
6. Reintentar la creación con la misma `Idempotency-Key` y parámetros devuelve el mismo intent; cambiar parámetros con la misma clave devuelve `409`.
7. Un código de Gmail firmado aparece solo para su tenant; uno falsificado no se acepta.
8. Toda consulta HTTP aplica autorización y aislamiento por tenant.
