# Especificación — Fase 3: interfaz server-rendered

Rama: `phase-3-interface`
Base: Fase 2 aceptada.

## Objetivo

Panel por tenant y página pública de pago con `html/template`+`embed`, sesiones seguras, CSRF, CSP, SSE y diseño móvil accesible.

## Requisitos

- Cookie `HttpOnly; Secure; SameSite=Lax`, CSRF token, CSP estricta.
- Panel: intents SSE, UNMATCHED/REVIEW con acciones por rol, verificador, onboarding, keys/webhooks, auditoría.
- Página `/p/{token}` no autenticada con token impredecible, monto/llave/cuenta regresiva/SSE y mensaje “no envíes pantallazos”.
- No filtrar datos de pagador ni otros intents.
- Accesibilidad: contraste, etiquetas, foco, móvil.

## Aceptación

Pruebas HTTP de cada pantalla por rol, CSRF rechaza POST sin token, página pública aislada.
