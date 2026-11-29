# ADR 0001 — SHA-256 for high-entropy API keys

- **Fecha:** 2026-11-29
- **Estado:** Aceptada
- **Ámbito:** API keys de tenant y credenciales bootstrap migradas

## Contexto

Las API keys son credenciales máquina generadas por el servicio, no contraseñas
elegidas por personas. Un ataque de diccionario no es aplicable cuando cada clave
contiene 256 bits criptográficos aleatorios. Argon2id añadiría una dependencia y
coste de CPU/LRAM por autenticación sin mejorar materialmente la resistencia a
fuerza bruta de secretos con esa entropía.

La base de datos no debe contener el bearer token. Tampoco deben registrarse
secretos o hashes completos en logs, respuestas de listado o auditoría.

## Decisión

1. Generar el secreto con `crypto/rand.Read` usando 32 bytes (256 bits).
2. Codificarlo como 64 caracteres hexadecimal. El token completo tiene el formato
   `pag_<prefijo>_<secreto>`; el prefijo visible de 8 hexadecimales se genera de
   forma independiente y no reduce la entropía del secreto.
3. Almacenar únicamente `SHA-256(token completo)` como `bytea` de 32 bytes. El
   prefijo se guarda separado para identificar la llave sin divulgar el secreto.
4. Devolver el secreto una sola vez al crear o rotar la llave. Las respuestas de
   listado nunca incluyen secreto ni hash.
5. Resolver la credencial globalmente por hash exacto antes de conocer el tenant.
   Una política RLS de `SELECT` permite exclusivamente la fila cuyo hash coincide
   con `app.api_key_hash`; después, la actualización de `last_used_at` y las
   operaciones de tenant usan `withTenantTx`, filtro explícito y RLS.
6. La rotación inserta una llave nueva y no modifica ni revoca la anterior. La
   revocación establece `revoked_at`; toda resolución posterior ignora la llave y
   una revocación concurrente invalida el segundo paso de la resolución.
7. Las claves legacy de `tenants.api_key_hash` se migran a `api_keys` con un
   prefijo `legacy_`, scope `admin` y el mismo hash. La columna legacy se mantiene
   como espejo del bootstrap para compatibilidad, pero no es autoritativa.

## Alternativas consideradas

- **Argon2id:** apropiado para contraseñas humanas; aquí agrega dependencia,
  parámetros de memoria/CPU y latencia sin compensación para secretos aleatorios
  de 256 bits.
- **HMAC con clave de servidor:** protegería hashes ante verificación sin límites,
  pero introduce gestión y rotación de otra clave maestra. SHA-256 es suficiente
  para el modelo de entropía elegido.
- **Guardar el token plano:** permitiría mostrarlo después; se rechaza por el
  impacto de una filtración de base de datos.

## Consecuencias

- No se agregan dependencias.
- Un robo del bearer token sigue siendo suficiente hasta su revocación; por eso
  la rotación con solapamiento y la revocación inmediata son parte del contrato.
- La auditoría registra ID, prefijo, scopes y resultados de create/rotate/revoke,
  nunca el secreto ni su hash.
- Un superusuario de PostgreSQL conserva acceso de emergencia para tareas de
  mantenimiento. El rol de aplicación no puede actualizar, borrar ni truncar
  `audit_log`, aunque reciba privilegios SQL directos, porque los triggers lo
  rechazan.
