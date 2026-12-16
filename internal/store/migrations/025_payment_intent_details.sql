-- 025_payment_intent_details.sql: business-facing cobro details.
-- Additive: concept and the optional customer name/phone a cashier enters.
-- Kept as a new migration because earlier migrations are already applied.

ALTER TABLE payment_intents
    ADD COLUMN IF NOT EXISTS concept text NOT NULL DEFAULT ''
        CHECK (char_length(concept) <= 200),
    ADD COLUMN IF NOT EXISTS customer_name text NOT NULL DEFAULT ''
        CHECK (char_length(customer_name) <= 120),
    ADD COLUMN IF NOT EXISTS customer_phone text NOT NULL DEFAULT ''
        CHECK (customer_phone = '' OR customer_phone ~ '^[0-9+() -]{7,20}$');

COMMENT ON COLUMN payment_intents.concept IS 'What the cobro is for, written by the business.';
COMMENT ON COLUMN payment_intents.customer_name IS 'Optional customer name for the business, never shown on the public page.';
COMMENT ON COLUMN payment_intents.customer_phone IS 'Optional customer phone for the business, never shown on the public page.';
