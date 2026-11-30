# ADR 0002 — Cifrado, retención y borrado del correo crudo

- **Fecha:** 2026-11-29
- **Estado:** Aceptada
- **Ámbito:** evidencia inbound, metadatos parseados y eliminación de datos de pagador

## Contexto

El correo original puede contener nombre, dirección, cuenta o llave del pagador.
Guardarlo en texto plano hace que una filtración de PostgreSQL exponga esos datos.
La evidencia debe seguir disponible para revisión autorizada durante un plazo
limitado, sin conservarla indefinidamente ni impedir la conciliación y la
auditoría después de purgarla.

La rotación de claves debe poder leer mensajes cifrados con versiones anteriores.
La purga y el borrado por solicitud deben ser idempotentes, estar aislados por
tenant y no dejar cambios parciales si falla una operación.

## Decisión

1. Usar AES-256-GCM de la biblioteca estándar de Go. La clave de entorno
   `RAW_MAIL_KEY` debe tener exactamente 32 bytes; no se recorta ni se normaliza.
2. Generar un nonce aleatorio de 96 bits con `crypto/rand` para cada cifrado.
   Guardar el ciphertext y tag GCM en `inbound_messages.raw_message`, la versión
   en `raw_key_version` y el nonce en `raw_nonce`. La versión se usa también como
   associated data para impedir que se intercambien versiones.
3. `RAW_MAIL_KEY_VERSION` identifica la versión activa. Durante una rotación,
   `RAW_MAIL_PREVIOUS_KEYS` es un objeto JSON que asocia versiones anteriores a
   claves de 32 bytes codificadas en base64. El job descifra con la versión de
   cada fila y reescribe todas las filas de un tenant en una transacción con la
   versión activa. Si un descifrado falla, la transacción completa revierte.
4. Al abrir el store, cifrar cualquier fila legacy con `raw_message` no nulo y
   `raw_key_version` nulo. Se conserva el plano sin reescribirlo como si fuera
   ciphertext y se usa `FOR UPDATE` sin `SKIP LOCKED`: otro proceso no puede
   terminar el arranque dejando una fila legacy bloqueada sin cifrar. La migración
   012 solo permite el estado transitorio legacy; el constructor lo elimina antes
   de abrir listeners. La migración 013 instala una barrera `BEFORE INSERT OR
    UPDATE`: cualquier escritura que deje `raw_message` no nulo sin versión o nonce
    falla con SQLSTATE `23514`. Las filas legacy existentes quedan para el backfill
    porque la barrera solo evalúa escrituras nuevas. En una actualización rolling
    se deben quiescer o actualizar todos los writers antes de reanudar tráfico:
    los writers antiguos fallan cerrados hasta que se retiran. El UPDATE atómico
    del backfill sí establece ciphertext, versión y nonce juntos y es permitido.
5. El TTL crudo por defecto es 30 días y se configura por tenant con
   `raw_retention_seconds` en `PATCH /v1/admin/tenants/{id}`. El job de retención se
   ejecuta inmediatamente y después cada `RETENTION_POLL_INTERVAL` (1 h por
   defecto), en lotes acotados y con el mismo patrón de cancelación graceful que
   los workers existentes.
6. La purga cruda se ejecuta en una transacción RLS por tenant. Solo borra
   ciphertext, nonce y versión cuando `received_at` supera el TTL; conserva los
   campos parseados, hashes, importes, estados, referencias de intents y auditoría.
   `raw_purged_at` la hace idempotente. `raw_quota_bytes` libera exactamente la
   cuota de revisión de las filas nuevas; las filas legacy no intentan adivinar su
   cuota histórica.
7. El TTL de campos parseados sale de `retention_plans`: `FREE` 30 días, `PRO` 90
   días y `ENTERPRISE` 365 días. Un plan sin entrada usa 30 días. Al cambiar el
   plan se actualiza `parsed_retention_seconds`. Al vencer, se anonimizan nombre,
   llave, sufijo de cuenta, remitente, destinatarios y Message-ID; se conservan
    importe, fecha,
   clasificación, parser, estado, hash y referencias necesarias para auditoría y
   deduplicación.
8. El pagador identificable se representa con `payer_id =
   SHA-256(tenant_id || NUL || account_key_normalizado)`. Es un pseudónimo con
   alcance de tenant, no una clave recuperable. `DELETE /v1/payers/{payer_id}`
   exige scope `admin` y rol `OWNER|ADMIN` (o key bootstrap), borra el crudo y
   anonimiza los mismos campos parseados en una transacción. `payer_id` se
   conserva como marcador de borrado para idempotencia y auditoría; la respuesta
    nunca incluye
   datos personales. Los mensajes sin llave de pagador no tienen un identificador
   estable y se eliminan por TTL o revisión manual.
9. Toda purga, rotación, backfill y borrado con cambios audita únicamente tenant,
   versiones, contadores y bytes. Nunca se registran plano, claves, nonces ni
   ciphertext en logs, errores o auditoría.

## Alternativas consideradas

- **Cifrado de disco o TDE:** protege discos robados, pero no consultas, backups
  lógicos ni conexiones SQL legítimas; no ofrece versionado por fila.
- **AES-GCM sin versión:** sería más corto, pero impediría rotar sin descifrar
  todas las filas con una clave ambigua.
- **Borrar filas completas al vencer:** rompería referencias de intents, dedupe y
  evidencia auditada. Se conserva una fila mínima no identificable.
- **Reescribir plano legacy como ciphertext en la migración SQL:** produciría
  evidencia ilegible o falsamente etiquetada porque SQL no dispone de la clave.
  El backfill del constructor conserva los datos y verifica el cifrado.

## Consecuencias

- No se agregan dependencias. La clave activa y las anteriores deben entregarse
  mediante un gestor de secretos; quien obtenga ambas la clave y la base puede
  descifrar el correo.
- Una rotación despliega la nueva versión activa junto con las anteriores, reinicia
  el servicio y retira las versiones antiguas solo después de confirmar que el job
  no deja filas pendientes. Los backups deben aplicar la misma política de
  retención o destruirse conforme al TTL.
- El endpoint de borrado cubre al pagador identificado por su llave. No promete
  inferir identidad entre llaves distintas ni borrar datos que el parser no pudo
  asociar a un pagador.
- El detalle autorizado de un mensaje devuelve plano solo mientras existe
  evidencia; después de purgar omite `raw_message`. Los listados nunca incluyen
  crudo.
