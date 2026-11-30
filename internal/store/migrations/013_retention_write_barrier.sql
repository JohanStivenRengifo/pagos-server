-- Rolling upgrade: install the barrier before the new store backfills legacy
-- rows. Existing unversioned rows remain readable by the backfill because this
-- trigger only guards NEW writes. Old writers that still INSERT plaintext or
-- clear version/nonce while retaining raw_message now fail closed; quiesce or
-- upgrade every writer before reopening traffic. The backfill's single UPDATE
-- sets raw_message, raw_key_version and raw_nonce together and is allowed.
CREATE FUNCTION reject_unversioned_raw_mail() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.raw_message IS NOT NULL
        AND (NEW.raw_key_version IS NULL OR NEW.raw_nonce IS NULL) THEN
        RAISE EXCEPTION 'raw_message requires raw_key_version and raw_nonce'
            USING ERRCODE = '23514', CONSTRAINT = 'inbound_messages_versioned_raw_write';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER inbound_messages_versioned_raw_write
    BEFORE INSERT OR UPDATE ON inbound_messages
    FOR EACH ROW
    EXECUTE FUNCTION reject_unversioned_raw_mail();

COMMENT ON FUNCTION reject_unversioned_raw_mail() IS
    'Fail closed on raw-mail writes without complete encryption metadata; permits atomic legacy backfill.';
