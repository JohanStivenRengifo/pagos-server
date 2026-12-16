# Roles y permisos

Este documento es la matriz de permisos del panel web. La fuente de verdad en
código es `domain.RoleCan` (`internal/domain/identity.go`); toda página y acción
de la UI pasa por `Server.uiCan`, y las plantillas solo muestran controles que
`domain.PermissionsFor` permite. Si cambias la matriz, cambia la función, este
documento y las pruebas.

## Roles

| Rol | Para quién |
|---|---|
| `OWNER` | Dueño del negocio. Puede todo, incluida la transferencia de propiedad y (cuando exista) eliminar el negocio. |
| `ADMIN` | Administra el negocio. Todo menos transferir la propiedad o eliminar el negocio. |
| `CASHIER` | Cajero. Crea y ve cobros y usa el verificador. |
| `VIEWER` | Solo lectura de cobros. |

## Matriz de capacidades

| Capacidad | OWNER | ADMIN | CASHIER | VIEWER |
|---|:---:|:---:|:---:|:---:|
| `intents.view` (ver cobros) | Sí | Sí | Sí | Sí |
| `intents.create` (crear cobros, revocar link) | Sí | Sí | Sí | No |
| `verifier.use` (verificador de comprobantes) | Sí | Sí | Sí | No |
| `review.reconcile` (revisión y conciliación manual) | Sí | Sí | No | No |
| `accounts.manage` (cuentas bancarias / onboarding) | Sí | Sí | No | No |
| `team.manage` (equipo e invitaciones) | Sí | Sí | No | No |
| `keys.manage` (llaves API) | Sí | Sí | No | No |
| `webhooks.manage` (webhooks) | Sí | Sí | No | No |
| `audit.view` (auditoría) | Sí | Sí | No | No |
| `settings.manage` (datos del negocio y cuenta) | Sí | Sí | No | No |
| `ownership.transfer` (asignar/cambiar OWNER) | Sí | No | No | No |
| `business.delete` (eliminar el negocio) | Sí | No | No | No |

## Pantallas y acciones

Cada fila se prueba con las cuatro roles: la página devuelve `200` si el rol
tiene la capacidad y `403` si no. Las acciones denegadas devuelven `403` y el
control no se renderiza.

| Pantalla | Ruta | Capacidad | CASHIER | VIEWER |
|---|---|---|---|---|
| Cobros | `GET /intents` | `intents.view` | Ve la lista; crea cobros | Solo ve la lista |
| Crear/revocar cobro | `POST /intents` | `intents.create` | Permitido | `403` |
| Verificador | `GET/POST /verifier` | `verifier.use` | Permitido | `403` |
| Revisión | `GET/POST /review` | `review.reconcile` | `403` | `403` |
| Onboarding / cuentas | `GET/POST /onboarding` | `settings.manage` | `403` | `403` |
| Equipo | `GET/POST /team` | `team.manage` | `403` | `403` |
| Llaves API | `GET/POST /keys` | `keys.manage` | `403` | `403` |
| Webhooks | `GET/POST /webhooks` | `webhooks.manage` | `403` | `403` |
| Auditoría | `GET /audit` | `audit.view` | `403` | `403` |
| Notificaciones | `GET/POST /notifications*` | Autenticado (propias); hora del resumen: `settings.manage` | Permitido | Permitido |
| Sesiones propias | `GET /sessions` | Autenticado | Permitido | Permitido |

La navegación del panel (`home.html`) solo muestra los enlaces permitidos. Un
`VIEWER` no ve el formulario de creación ni los botones de revocar link en
`/intents`.

## Notificaciones

Cada persona elige qué eventos recibe por canal (`PANEL`, `TELEGRAM`,
`CORREO`). La fuente de verdad de los valores iniciales es
`domain.DefaultNotificationPreferences` (`internal/domain/notifications.go`):

| Rol | Valores por defecto |
|---|---|
| `OWNER` / `ADMIN` | Todos los eventos en todos los canales. |
| `CASHIER` | Pago confirmado y pago tarde en panel y Telegram; resumen diario solo en panel. Sin revisión, reenvío roto ni correo. |
| `VIEWER` | Solo panel, para pago confirmado, pago tarde, revisión y resumen diario. Sin Telegram, correo ni reenvío roto. |

Eventos: `PAYMENT_CONFIRMED`, `PAYMENT_LATE`, `REVIEW_REQUIRED`,
`FORWARDING_BROKEN` (alertas silenciosas / reenvío roto) y `DAILY_SUMMARY`.
Cambiar preferencias es siempre sobre la propia persona; la hora del resumen
diario es configuración del negocio y exige `settings.manage`. El enlace de
vinculación de Telegram es de un solo uso, vence a los 15 minutos y solo se
guarda su hash.

## Invariantes

### Último OWNER

Un negocio siempre conserva al menos un `OWNER`. No se puede degradar ni
eliminar al último `OWNER`:

- La capa de aplicación devuelve `ErrLastOwner` (`UpdateMembershipRole`,
  `RevokeMembership`).
- La migración `024_team_invitations.sql` instala el trigger
  `memberships_last_owner_guard`, que rechaza el `UPDATE`/`DELETE` directo con
  SQLSTATE `23514` aunque se salte la aplicación.

Para degradar o eliminar a un `OWNER` primero debe existir otro `OWNER`.

### Transferencia de propiedad

Solo un `OWNER` puede asignar el rol `OWNER` o modificar a alguien que ya es
`OWNER` (`domain.CanAssignRole`). Un `ADMIN` puede gestionar `ADMIN`,
`CASHIER` y `VIEWER`, pero nunca `OWNER`.

Una llave API con scope `admin` sin usuario vinculado se trata como el
`OWNER` de arranque, para conservar el aprovisionamiento inicial documentado en
el runbook. En la UI, una sesión sin persona pero con scope admin se trata como
`ADMIN`, no como `OWNER`.

### Invitaciones

- Se invita por correo con rol `ADMIN`, `CASHIER` o `VIEWER`; nunca `OWNER`.
- El enlace es de un solo uso y vence a las 72 horas. Solo se guarda el hash
  SHA-256 del token; el token viaja una vez en el correo (outbox de correo).
- Aceptar: si el correo no tiene usuario en ese negocio se crea, y se agrega la
  membresía con el rol invitado. Si ya existía membresía, se conserva su rol
  actual (aceptar nunca degrada ni eleva).
- La aceptación exige confirmar el correo con el mismo flujo OTP del login.
- Crear una nueva invitación revoca la pendiente anterior del mismo correo.
- Una invitación aceptada, revocada o vencida no se puede reutilizar.

### Sesiones

La sesión guarda una foto del rol al elegir negocio. Por eso:

- Cambiar el rol de un miembro revoca sus sesiones de ese negocio.
- Revocar su acceso elimina la membresía y revoca sus sesiones de ese negocio
  únicamente; sus sesiones en otros negocios siguen válidas.
- El miembro deberá ingresar de nuevo y elegir el negocio para tener el rol
  actualizado.

### Llaves API

Revocar el acceso de una persona cierra sus sesiones de ese negocio, pero **no**
revoca las llaves API que haya creado. Las llaves son credenciales de máquina
separadas: una llave con scope `intents:write` sigue operando aunque su creador
ya no tenga membresía (su rol queda vacío, así que las rutas administrativas la
rechazan, pero los scopes de escritura siguen vigentes). Al revocar a alguien,
revisa y revoca sus llaves en **Llaves API**.

## Roles y scopes de API

Las llaves API se autorizan por scopes (`intents:read`, `intents:write`,
`webhooks:manage`, `admin`). Cuando la llave está vinculada a una persona, el
rol de su membresía también acota las rutas administrativas
(`tenantAdminOnly`). La matriz de este documento aplica a la UI de personas;
los scopes no amplían un rol en la UI: un `VIEWER` con scope de escritura sigue
siendo solo lectura.

## Pruebas

- `internal/domain/roles_test.go`: matriz completa de capacidades,
  `CanAssignRole` y generación del token de invitación.
- `internal/store/team_integration_test.go`: ciclo de invitación, un solo uso,
  expiración, revocación, último OWNER (aplicación y trigger), y revocación de
  sesiones solo en el negocio afectado.
- `internal/httpapi/roles_integration_test.go`: cada pantalla y acción con
  `OWNER`, `ADMIN`, `CASHIER` y `VIEWER` contra PostgreSQL real, `403` en lo
  denegado y controles ocultos en la UI.
- `internal/httpapi/team_integration_test.go`: invitación por correo de punta a
  punta (OTP incluido), último OWNER por la UI y la API de membresías e
  invitaciones.
