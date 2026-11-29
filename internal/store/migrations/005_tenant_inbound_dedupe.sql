DROP INDEX uq_inbound_message_id;
CREATE UNIQUE INDEX uq_inbound_message_id
    ON inbound_messages (tenant_id, source, message_id)
    WHERE message_id IS NOT NULL;

DROP INDEX uq_inbound_body_hash;
CREATE UNIQUE INDEX uq_inbound_body_hash
    ON inbound_messages (tenant_id, source, body_hash);
