# Red de señales de fraude: borrador legal

> **TODO (attorney review required):** Antes de activar la red en producción,
> abogacía debe revisar y aprobar este documento, los términos de consentimiento,
> los avisos de privacidad, las cláusulas contractuales con tenants y los
> procedimientos de disputa, retiro y retención. La activación de producción
> permanece prohibida hasta que esa revisión quede registrada.

Este documento es un borrador técnico para revisión legal. No constituye asesoría
jurídica ni una afirmación de cumplimiento normativo.

## Datios que participan

La red acepta únicamente tres categorías:

- Teléfono en formato E.164 (`PHONE`).
- Número de WhatsApp en formato E.164 (`WHATSAPP`).
- SHA-256 de un comprobante que ya existe en `receipt_hashes` y pertenece a la
  verificación del mismo tenant (`RECEIPT_HASH`).

La aplicación normaliza el identificador y calcula HMAC-SHA-256 con una sal
secreta global. El valor persistido es solo el HMAC. No se comparten nombres,
teléfonos en texto plano, identificadores de WhatsApp en texto plano, hashes de
comprobantes sin cifrar, imágenes, OCR ni veredictos entre tenants.

La sal global es sensible. Debe entregarse desde un gestor de secretos al rol
propietario de la base, no incluirse en el repositorio ni en tickets y no
exponerse mediante la API. El rol de ejecución puede leerla para calcular los
HMAC; por ello la base y sus respaldos deben tener controles equivalentes a los
del secreto.

## Consentimiento y activación

- El flag global `fraud_signal_network_config.enabled` nace en `false`.
- Un tenant debe aceptar explícitamente la versión vigente de términos antes de
  reportar o consultar señales.
- Cambiar `terms_version` invalida los consentimientos anteriores.
- Retirar el consentimiento excluye al tenant y marca sus reportes activos como
  retirados. Volver a aceptar no reactiva reportes anteriores.
- La activación global requiere dos decisiones del propietario: aprobación legal
  registrada y cambio explícito del flag a `true` con una sal de 32 bytes.

## Umbral, edad y expiración

Una consulta solo devuelve señales corroboradas por al menos tres tenants
reportantes distintos, excluyendo al tenant consultor. La respuesta contiene
exclusivamente tipo, cantidad de tenants reportantes, primera y última fecha, y
antigüedad en segundos. No devuelve identidad de reportantes, HMAC, evidencia,
texto libre ni veredicto.

Cada reporte vence a los 180 días. Los reportes vencidos, disputados o retirados
no contribuyen al umbral. Una señal es una entrada para revisión humana, no una
decisión automática de rechazo, bloqueo o responsabilidad.

## Disputa y retiro

El tenant reportante puede disputar o retirar su propio reporte con un motivo.
La operación queda en `audit_log` con actor, IP, ID de reporte, estado y motivo.
Los motivos no deben contener datos personales innecesarios. Un tenant no puede
disputar o retirar reportes de otro tenant.

## Retención, seguridad y derechos

**TODO (attorney review required):** Definir y aprobar:

1. Base jurídica, finalidad, responsables y encargados del tratamiento.
2. Texto final del consentimiento y evidencia exigible por jurisdicción.
3. Plazo de conservación de HMAC, auditoría y respaldos, incluido el tratamiento
   de reportes vencidos, disputados o retirados.
4. Procedimientos y tiempos para acceso, rectificación, oposición, supresión y
   disputa de señales.
5. Evaluación de impacto, transferencias internacionales, acuerdos entre tenants
   y obligaciones de notificación de incidentes.
6. Límites de uso de las señales y prohibición de perfilado o decisiones
   automatizadas que causen efectos jurídicos o significativos.
7. Procedimiento de rotación de la sal. La rotación invalida los HMAC existentes
   y requiere coordinar retiro, purga y nuevo reporteo.

## Control de activación

No habilitar `enabled=true` en producción hasta que abogacía firme la revisión,
el operador registre la aprobación, los términos vigentes coincidan con
`terms_version`, la sal se haya provisionado de forma segura y las pruebas de
consentimiento, umbral, expiración, disputa y retiro se hayan ejecutado en el
entorno de despliegue.

## Página pública de pago (Fase 3)

La página pública `/p/{token}` muestra únicamente instrucciones de pago del intent
asociado (monto, banco, llave/cuenta enmascarada, estado y expiración) y un aviso
de no enviar pantallazos. No expone datos de pagador, mensajes inbound, otros
intents ni información de tenant. El token público es impredecible y se almacena
solo como hash. Cualquier cambio futuro que agregue datos personales a esta
superficie debe pasar por revisión legal/privacidad antes de desplegarse.
