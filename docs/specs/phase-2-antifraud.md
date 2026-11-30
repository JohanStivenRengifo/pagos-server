# Especificación — Fase 2: antifraude

Rama: `phase-2-antifraud`
Base: Fase 1 aceptada.

## Objetivo

Verificar declaraciones de clientes contra transferencias auténticas, detectar reutilización de comprobantes, puntuar riesgo explicable, permitir conciliación manual auditada y compartir señales hasheadas opt-in con umbral mínimo.

## Requisitos

- `POST /v1/verifications`: `VERIFIED|PENDING|NOT_FOUND|ALREADY_USED|MISMATCH`.
- Solo alertas auténticas confirman; imágenes nunca son OCR/fuente de verdad.
- Hash SHA-256 exacto y dHash perceptual stdlib; reutilización → `RECEIPT_REUSED`.
- Score por reglas configurables, explicaciones persistidas y umbral de revisión.
- Pagos parciales/excedentes → `REVIEW` con sugerencia.
- Conciliación manual solo `ADMIN`, motivo obligatorio y auditoría.
- Red de señales: opt-in+términos, HMAC con sal global, umbral ≥3 tenants, contador/antigüedad, expiración 180 días, disputa/retiro, flag apagado.
- `docs/legal.md` con TODO de revisión legal.

## Aceptación

Respuestas del verificador, reutilización, score explicable, CASHIER bloqueado y señal invisible con 2/visible con 3.
