# ADR 0003 — Interfaz server-rendered segura y token público de pago

- **Fecha:** 2026-11-29
- **Estado:** Aceptada
- **Ámbito:** dashboard autenticado, página pública `/p/{token}`, sesiones, CSRF, CSP y SSE

## Contexto

Fase 3 requiere una interfaz operativa por tenant y una página pública de pago sin
framework frontend. La superficie debe mantener aislamiento por tenant, protección
CSRF en POST, cookies de sesión seguras, CSP estricta y accesibilidad básica. La
página pública debe exponer solo el intent asociado a un token impredecible.

## Decisión

1. Renderizar con `html/template` + `embed` y CSS estático; sin JS de build.
2. Sesiones de navegador en memoria del proceso (`ui.SessionStore`) con cookie
   `pagos_session`: `HttpOnly`, `Secure`, `SameSite=Lax`, TTL 8h. CSRF por sesión
   con comparación constant-time.
3. Login emite tokens CSRF de un solo uso en store para el flujo sin sesión previa;
   el flujo normal usa cookie de sesión + token CSRF de sesión.
4. Todas las respuestas reciben CSP estricta (`script-src 'none'`), `nosniff`,
   `DENY` frame, `same-origin` referrer y `no-store`.
5. Los handlers de dashboard validan sesión y rol/scope antes de acciones sensibles
   (reconciliación, verificación de cuenta, llaves, auditoría, webhooks).
6. SSE de dashboard requiere sesión autenticada y lista intents solo del tenant de
   la sesión; el stream termina al cancelar el contexto.
7. Los tokens públicos se generan con 32 bytes aleatorios; solo el hash SHA-256 se
   persiste en `payment_intent_public_tokens`. La resolución usa
   `resolve_public_payment` con `SECURITY DEFINER` y fija `app.tenant_id` al tenant
   del intent.
8. La página pública y su SSE exponen únicamente estado público, monto, banco,
   llave/cuenta enmascarada y expiración. No incluyen datos de pagador, IDs de
   mensajes inbound ni otros intents.
9. El replay idempotente de creación de intent rota el token público para evitar
   recuperar un token previamente emitido; la URL anterior deja de resolver.

## Consecuencias

- No se agregan dependencias ni build frontend.
- Las sesiones en memoria se pierden al reiniciar el proceso; los usuarios deben
  volver a autenticarse.
- El token público es un bearer URL: quien lo obtiene puede ver el estado público
  de ese intent. La entropía y el hash en DB reducen enumeración y exposición.
- Riesgos residuales aceptados por ahora: fallback CSRF de login sin cookie,
  errores transitorios en SSE público terminan el stream, y `expires_at` en SSE
  público refleja el intent mientras el estado usa grace. Se documentan en runbook
  y reporte de verificación.
